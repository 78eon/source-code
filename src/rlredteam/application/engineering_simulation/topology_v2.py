"""Opt-in engineering v2: immutable inventory and independently keyed overlays.

This module never imports registered generators, policy execution, or live adapters.
Candidate links are synthetic configured relationships, not observed attack paths.
Monitoring remains descriptive: this adapter does not manufacture detection events.
"""

import hashlib
import json
from dataclasses import dataclass, replace

from rlredteam.enterprise.model import (
    EdgeType,
    EnterpriseEdge,
    EnterpriseNode,
    NodeType,
    TrueTopology,
    Vulnerability,
)
from rlredteam.storage.analytical_identity import digest

from .models import Controls, SimulationSpec


def _draw(seed, stream, identity):
    """Independent deterministic uniform draw; no shared mutable RNG state."""
    payload = json.dumps(
        ["engineering-generator-v2", seed, stream, identity], separators=(",", ":")
    )
    return int.from_bytes(hashlib.sha256(payload.encode()).digest()[:8], "big") / 2**64


@dataclass(frozen=True)
class BaseTopologyV2:
    """Bytes prevent callers/overlays from mutating the reproducible base snapshot."""

    topology_json: bytes
    assignments_json: bytes
    catalogue_snapshot_sha256: str | None

    @property
    def topology_sha256(self):
        return digest(json.loads(self.topology_json))

    def materialize(self):
        value = json.loads(self.topology_json)
        return TrueTopology(
            value["name"],
            {
                n["id"]: EnterpriseNode(n["id"], NodeType(n["type"]), n["name"], n["attributes"])
                for n in value["nodes"]
            },
            [
                EnterpriseEdge(e["source"], e["target"], EdgeType(e["type"]), e["attributes"])
                for e in value["edges"]
            ],
            {
                v["id"]: Vulnerability(**{**v, "affected_versions": tuple(v["affected_versions"])})
                for v in value["vulnerabilities"]
            },
            tuple(value["entry_points"]),
            tuple(value["crown_jewels"]),
        )


def build_base(spec: SimulationSpec, catalogue=None):
    from .topology import generate_v1

    # These values are constant, never derived from the selected control settings.
    neutral = spec.model_copy(
        update={
            "generator_version": "v1",
            "controls": Controls(firewall_segmentation=False),
            "segmentation": "low",
        }
    )
    topology, assignments, catalogue_hash = generate_v1(neutral, catalogue)
    hosts = sorted(n.id for n in topology.nodes.values() if n.type.value == "host")
    zones = {}
    for host in hosts:
        zones.setdefault(topology.nodes[host].attributes["subnet"], []).append(host)
    # Bounded local rings plus a representative inter-zone backbone augment the
    # legacy chain. These are explicit synthetic candidate links, not inferred
    # real enterprise connectivity. Overlays may restrict them, never add links.
    candidates = {(e.source, e.target, e.type) for e in topology.edges}
    for members in zones.values():
        if len(members) > 1:
            candidates.update(
                (a, b, EdgeType.PIVOTS_TO)
                for a, b in zip(members, members[1:] + members[:1], strict=True)
            )
    representatives = [zones[z][0] for z in sorted(zones)]
    for a, b in zip(representatives, representatives[1:], strict=False):
        candidates.add((a, b, EdgeType.PIVOTS_TO))
        candidates.add((b, a, EdgeType.PIVOTS_TO))
    topology.edges = [
        EnterpriseEdge(a, b, kind)
        for a, b, kind in sorted(candidates, key=lambda e: (e[0], e[1], e[2].value))
    ]
    topology.validate()
    return BaseTopologyV2(
        json.dumps(topology.to_dict(), sort_keys=True, separators=(",", ":")).encode(),
        json.dumps(assignments, sort_keys=True, separators=(",", ":")).encode(),
        catalogue_hash,
    )


def apply_overlays(spec: SimulationSpec, base: BaseTopologyV2):
    topology = base.materialize()
    controls = spec.controls
    retained = {}
    for identifier, vulnerability in topology.vulnerabilities.items():
        if _draw(spec.seed, "patching", identifier) < controls.patch_coverage:
            continue
        if controls.service_hardening and _draw(spec.seed, "hardening", identifier) < 0.5:
            continue
        retained[identifier] = replace(
            vulnerability,
            exploit_probability=vulnerability.exploit_probability
            * (0.6 if controls.endpoint_protection else 1),
            privilege="user" if controls.restricted_administration else vulnerability.privilege,
        )
    topology.vulnerabilities = retained
    identity_hosts = {
        e.target: e.source for e in topology.edges if e.type == EdgeType.YIELDS_CREDENTIAL
    }
    container_hosts = {
        e.target: e.source
        for e in topology.edges
        if e.type == EdgeType.HOSTS and topology.nodes[e.source].type.value == "host"
    }

    def allowed(edge):
        if edge.type not in {EdgeType.PIVOTS_TO, EdgeType.HAS_ACCESS}:
            return True
        if controls.mfa and edge.type == EdgeType.HAS_ACCESS:
            return False
        source = identity_hosts.get(edge.source, edge.source)
        target = container_hosts.get(edge.target, edge.target)
        a = topology.nodes[source].attributes.get("subnet")
        b = topology.nodes[target].attributes.get("subnet")
        if a is None or b is None:
            raise ValueError("V2 access relationship requires configured host/zone membership")
        if a == b or not controls.firewall_segmentation:
            return True
        if spec.segmentation == "strict" or spec.subnets[b].role == "isolated critical":
            return False
        return (
            spec.segmentation == "low"
            or _draw(spec.seed, "segmentation", [edge.source, edge.target, edge.type.value]) < 0.6
        )

    topology.edges = [e for e in topology.edges if allowed(e)]
    topology.validate()
    assignments = [a for a in json.loads(base.assignments_json) if a["id"] in retained]
    return topology, assignments, base.catalogue_snapshot_sha256


def _firewall_denials(spec, base, effective):
    """Describe configured pivot edges removed by the firewall, not episode events."""
    if not spec.controls.firewall_segmentation:
        return []
    topology = json.loads(base.topology_json)
    nodes = {node["id"]: node for node in topology["nodes"]}
    permitted = {
        (edge.source, edge.target) for edge in effective.edges if edge.type == EdgeType.PIVOTS_TO
    }
    denials = []
    for edge in topology["edges"]:
        source, target = edge["source"], edge["target"]
        if edge["type"] != EdgeType.PIVOTS_TO or (source, target) in permitted:
            continue
        source_zone = spec.subnets[nodes[source]["attributes"]["subnet"]].label
        destination_zone = spec.subnets[nodes[target]["attributes"]["subnet"]].label
        denials.append(
            {
                "control_model_version": "v2",
                "control": "firewall_segmentation",
                "effect": "blocked_reachability",
                "source_zone": source_zone,
                "destination_zone": destination_zone,
                "source_entity": source,
                "destination_entity": target,
                "relationship": edge["type"],
                "reason": "cross_zone_policy",
            }
        )
    return denials


def generation_metadata(spec, base, effective):
    return {
        "generator_version": "v2",
        "control_model_version": "v2",
        "firewall_denials": _firewall_denials(spec, base, effective),
        "base_topology_sha256": base.topology_sha256,
        "control_overlays": spec.controls.model_dump(),
        "segmentation_policy": spec.segmentation,
        "monitoring_effect": "Descriptive only; detection is not synthesized",
        "connectivity_basis": "Configured synthetic candidate links restricted by control overlays",
    }


def generate_v2(spec, catalogue=None):
    return apply_overlays(spec, build_base(spec, catalogue))
