"""Check configured firewall denial and action availability without running a policy."""

import json

import pytest

from rlredteam.application.engineering_simulation.models import SimulationSpec
from rlredteam.application.engineering_simulation.service import SimulationService
from rlredteam.application.engineering_simulation.topology_v2 import apply_overlays, build_base
from rlredteam.enterprise.environment import EnterpriseActionType, EnterpriseCyberEnv
from rlredteam.enterprise.model import EdgeType


def pivot_availability(topology, seed):
    env = EnterpriseCyberEnv(
        topology,
        max_nodes=len(topology.nodes),
        max_vulnerabilities=max(1, len(topology.vulnerabilities)),
    )
    env.reset(seed=seed)
    # Set up the boundary state directly and expose only the effective relationships.
    for name in ("host-1", "host-2", "host-3"):
        env.knowledge.discover(name, topology.nodes[name].type, reachable=True)
    env.knowledge.access["host-1"] = "user"
    for edge in topology.outgoing("host-1", EdgeType.PIVOTS_TO):
        env.knowledge.learn_edge(edge.source, edge.target, edge.type)
    mask = env.action_masks()
    assert env.events == []
    return tuple(
        bool(mask[env.action_index(EnterpriseActionType.PIVOT, target)])
        for target in ("host-2", "host-3")
    )


@pytest.mark.parametrize("seed", [7, 11, 19])
def test_firewall_preserves_base_and_masks_only_denied_relation(tmp_path, seed):
    enabled = SimulationSpec(
        name="Defensive firewall fixture",
        generator_version="v2",
        seed=seed,
        hosts=3,
        segmentation="strict",
        subnets=[{"label": "Zone A", "size": 2}, {"label": "Zone B", "size": 1}],
        devices=[
            {"category": "test workstation", "count": 2, "subnet": 0},
            {"category": "test server", "count": 1, "subnet": 1},
        ],
        services=[{"name": "test service", "port": 443}],
        identity_roles=[],
    )
    disabled = enabled.model_copy(
        update={"controls": enabled.controls.model_copy(update={"firewall_segmentation": False})}
    )
    base = build_base(enabled)
    assert base == build_base(disabled)
    off, _, _ = apply_overlays(disabled, base)
    on, _, _ = apply_overlays(enabled, base)
    assert off.to_dict() == base.materialize().to_dict()
    assert pivot_availability(off, seed) == (True, True)
    assert pivot_availability(on, seed) == (True, False)

    service = SimulationService(tmp_path / "engineering-simulations")
    permissive, restricted, repeated = (
        service.create(spec) for spec in (disabled, enabled, enabled)
    )
    assert service.get(restricted["simulation_id"]) == restricted
    assert restricted["topology"] == json.loads(json.dumps(on.to_dict()))
    assert permissive["topology"] == json.loads(base.topology_json)
    for field in ("simulation_id", "created_at"):
        restricted.pop(field)
        repeated.pop(field)
    assert json.dumps(restricted, sort_keys=True) == json.dumps(repeated, sort_keys=True)

    on_topology, off_topology = restricted["topology"], permissive["topology"]
    assert {k: v for k, v in on_topology.items() if k != "edges"} == {
        k: v for k, v in off_topology.items() if k != "edges"
    }
    assert restricted["vulnerability_assignments"] == permissive["vulnerability_assignments"]
    effective_edges = [
        edge
        for edge in off_topology["edges"]
        if not (edge["type"] == "pivots_to" and {edge["source"], edge["target"]} & {"host-3"})
    ]
    assert on_topology["edges"] == effective_edges
    assert len(effective_edges) < len(off_topology["edges"])
    on_meta, off_meta = restricted["generation"], permissive["generation"]
    assert on_meta["control_model_version"] == off_meta["control_model_version"] == "v2"
    assert off_meta["firewall_denials"] == []
    assert {(e["source_entity"], e["destination_entity"]) for e in on_meta["firewall_denials"]} == {
        (e["source"], e["target"]) for e in off_topology["edges"] if e not in effective_edges
    }
    assert {
        "control_model_version": "v2",
        "control": "firewall_segmentation",
        "effect": "blocked_reachability",
        "source_zone": "Zone A",
        "destination_zone": "Zone B",
        "source_entity": "host-1",
        "destination_entity": "host-3",
        "relationship": "pivots_to",
        "reason": "cross_zone_policy",
    } in on_meta["firewall_denials"]
    assert on_meta["control_overlays"] == off_meta["control_overlays"] | {
        "firewall_segmentation": True
    }
    assert {
        k: v for k, v in on_meta.items() if k not in {"firewall_denials", "control_overlays"}
    } == {k: v for k, v in off_meta.items() if k not in {"firewall_denials", "control_overlays"}}
