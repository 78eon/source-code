"""Generation-only checks. Execution RNG can diverge when action order changes."""

import hashlib
import json

import pytest

from rlredteam.application.engineering_simulation import topology_v2
from rlredteam.application.engineering_simulation.examples import examples
from rlredteam.application.engineering_simulation.models import SimulationSpec
from rlredteam.application.engineering_simulation.service import SimulationService

PRESETS = {item["preset_id"]: item["specification"] for item in examples()["items"]}
SEEDS = (7, 11, 19, 23, 31)
BASELINE = dict(
    patch_coverage=0.0,
    service_hardening=False,
    mfa=False,
    firewall_segmentation=True,
    endpoint_protection=False,
    restricted_administration=False,
    monitoring=True,
)
VARIANTS = {
    "patch03": {"patch_coverage": 0.3},
    "patch06": {"patch_coverage": 0.6},
    "hardening": {"service_hardening": True},
    "mfa": {"mfa": True},
    "firewall": {"firewall_segmentation": False},
    "endpoint": {"endpoint_protection": True},
    "admin": {"restricted_administration": True},
    "monitoring": {"monitoring": False},
}
PAIRS = (("patch03", "hardening"), ("mfa", "firewall"), ("endpoint", "admin"))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def spec_for(preset, seed, controls, version="v2"):
    return SimulationSpec.model_validate(
        PRESETS[preset]
        | {"seed": seed, "generator_version": version, "controls": BASELINE | controls}
    )


def edges(topology):
    return {canonical(edge) for edge in topology["edges"]}


def records(topology, assignments):
    metadata = {item["id"]: item for item in assignments}
    values = {item["id"]: (item, metadata[item["id"]]) for item in topology["vulnerabilities"]}
    assert values.keys() == metadata.keys()
    return values


@pytest.mark.parametrize("preset", PRESETS)
@pytest.mark.parametrize("seed", SEEDS)
def test_v2_service_controls_preserve_base(monkeypatch, tmp_path, preset, seed):
    service = SimulationService(tmp_path / "engineering-simulations")
    captured = []
    original = topology_v2.apply_overlays

    def observe(spec, base):
        topology = json.loads(base.topology_json)
        assignments = json.loads(base.assignments_json)
        captured.append((topology, assignments, base.catalogue_snapshot_sha256))
        return original(spec, base)

    monkeypatch.setattr(topology_v2, "apply_overlays", observe)

    def create(controls):
        record = service.create(spec_for(preset, seed, controls))
        assert service.get(record["simulation_id"]) == record
        base = captured[-1]
        fingerprint = hashlib.sha256(canonical(base)).hexdigest()
        assert (
            hashlib.sha256(canonical(base[0])).hexdigest()
            == record["generation"]["base_topology_sha256"]
        )
        deterministic = {
            key: value
            for key, value in record.items()
            if key not in {"simulation_id", "created_at"}
        }
        return base, fingerprint, deterministic

    reference_base, reference_hash, baseline = create({})
    base_topology, base_assignments, _ = reference_base
    base_vulns = records(base_topology, base_assignments)
    baseline_topology = baseline["topology"]
    baseline_edges = edges(baseline_topology)
    assert records(baseline_topology, baseline["vulnerability_assignments"]) == base_vulns

    def compare(controls):
        first = create(controls)
        second = create(controls)
        for base, fingerprint, _ in (first, second):
            # Full node attributes and host/service edges include service placement.
            assert base == reference_base
            assert fingerprint == reference_hash
        assert canonical(first) == canonical(second)
        return first[2]

    assert compare({}) == baseline
    variants = {}
    for name, controls in VARIANTS.items():
        record = compare(controls)
        topology = record["topology"]
        vuln = records(topology, record["vulnerability_assignments"])
        effective_edges = edges(topology)
        assert {k: v for k, v in topology.items() if k not in {"edges", "vulnerabilities"}} == {
            k: v for k, v in baseline_topology.items() if k not in {"edges", "vulnerabilities"}
        }
        if name == "firewall":
            assert baseline_edges <= effective_edges == edges(base_topology)
            nodes = {node["id"]: node for node in base_topology["nodes"]}
            parents = {
                edge["target"]: edge["source"]
                for edge in base_topology["edges"]
                if edge["type"] in {"hosts", "yields_credential"}
            }
            for raw in effective_edges - baseline_edges:
                edge = json.loads(raw)
                assert edge["type"] in {"has_access", "pivots_to"}
                source, target = (
                    nodes[parents.get(edge[k], edge[k])] for k in ("source", "target")
                )
                assert source["attributes"]["subnet"] != target["attributes"]["subnet"]
        elif name == "mfa":
            assert effective_edges == {
                e for e in baseline_edges if json.loads(e)["type"] != "has_access"
            }
        else:
            assert effective_edges == baseline_edges

        if name in {"patch03", "patch06", "hardening"}:
            # Removal only, including byte-for-byte preservation of survivor metadata.
            assert vuln.keys() <= base_vulns.keys()
            assert canonical(vuln) == canonical({key: base_vulns[key] for key in vuln})
        else:
            expected = {}
            for key, (fields, metadata) in base_vulns.items():
                fields = fields.copy()
                if name == "endpoint":
                    fields["exploit_probability"] *= 0.6
                if name == "admin":
                    fields["privilege"] = "user"
                expected[key] = (fields, metadata)
            assert vuln == expected
        if name == "monitoring":
            assert topology == baseline_topology
        variants[name] = (effective_edges, vuln)

    assert variants["patch06"][1].keys() <= variants["patch03"][1].keys()
    for a, b in PAIRS:
        first = compare(VARIANTS[a] | VARIANTS[b])
        second = compare(VARIANTS[b] | VARIANTS[a])
        assert first == second
        combined = records(first["topology"], first["vulnerability_assignments"])
        if a == "patch03":
            survivors = variants[a][1].keys() & variants[b][1].keys()
            assert combined == {key: base_vulns[key] for key in survivors}
            assert edges(first["topology"]) == baseline_edges
        elif a == "mfa":
            assert edges(first["topology"]) == {
                edge for edge in variants[b][0] if json.loads(edge)["type"] != "has_access"
            }
            assert combined == base_vulns
        else:
            assert edges(first["topology"]) == baseline_edges
            assert combined == {
                key: (
                    variants[a][1][key][0] | {"privilege": variants[b][1][key][0]["privilege"]},
                    metadata,
                )
                for key, (_, metadata) in base_vulns.items()
            }


@pytest.mark.parametrize("variant", ("patch03", "hardening"))
def test_v1_legacy_control_changes_unrelated_edges(tmp_path, variant):
    service = SimulationService(tmp_path / "engineering-simulations")
    differences = []
    for seed in SEEDS:
        baseline = service.create(spec_for("large-enterprise", seed, {}, "v1"))
        changed = service.create(spec_for("large-enterprise", seed, VARIANTS[variant], "v1"))
        differences.append(edges(baseline["topology"]) != edges(changed["topology"]))
    assert any(differences), "Negative control must expose v1 connectivity confounding"
