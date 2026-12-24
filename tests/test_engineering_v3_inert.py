"""Static generation and mask-boundary checks. No simulator steps or policy calls."""
import json
from pathlib import Path

import pytest

from rlredteam.application.engineering_simulation import topology_v2, topology_v3
from rlredteam.application.engineering_simulation.examples import SOURCE, examples
from rlredteam.application.engineering_simulation.models import SimulationSpec
from rlredteam.enterprise.environment import EnterpriseCyberEnv

GOLDEN = json.loads(Path(__file__).with_name("engineering_v3_golden.json").read_text())
GATEWAY = "v3-inert-gateway"
SESSION = "v3-inert-session"
INERT = {GATEWAY, SESSION}


def without_placeholders(document):
    return document | {"nodes": [n for n in document["nodes"] if n["id"] not in INERT]}


def without_probabilities(document):
    # P4a changes exactly this declared v3 field; retain all other comparisons.
    return document | {"vulnerabilities": [
        {key: value for key, value in v.items() if key != "exploit_probability"}
        for v in document["vulnerabilities"]
    ]}


def check_masks(topology):
    env = EnterpriseCyberEnv(topology, max_nodes=len(topology.nodes),
                             max_vulnerabilities=max(1, len(topology.vulnerabilities)))
    env.reset(seed=7)
    # Slot indices are discovery-order indices, not indices of true topology nodes.
    # Neither inert node is an entry, an edge endpoint, or a vulnerability target
    # or grant. Hence no discovery update can append either ID, in any reachable
    # state. All discovery orders have at most len(nodes)-2 entries.
    for full in (False, True):
        if full:
            for node in topology.nodes.values():
                if node.id not in INERT:
                    env.knowledge.discover(node.id, node.type, reachable=True)
        mask = env.valid_action_mask()
        assert INERT.isdisjoint(env.knowledge.discovery_order)
        spare = {f"{env._NODE_SLOT_PREFIX}{i}" for i in range(env.max_nodes - 2, env.max_nodes)}
        positions = [index for index, action in enumerate(env.actions) if action.target in spare]
        assert len(positions) == 20
        assert not mask[positions].any()
        assert env.action_space.n == 10 * len(topology.nodes) + max(1, len(topology.vulnerabilities))


@pytest.mark.parametrize("seed", [7, 11, 19, 23, 31])
@pytest.mark.parametrize("preset", sorted(GOLDEN["presets"]))
def test_inert_generation_and_control_matrix(preset, seed):
    if not SOURCE.is_file():
        pytest.skip("local engineering preset catalogue is unavailable")
    document = next(p["specification"] for p in examples()["items"] if p["preset_id"] == preset)
    spec = SimulationSpec.model_validate(document | {
        "seed": seed, "generator_version": "v3", "control_model_version": "v3",
        "controls": document["controls"] | {"mfa": False},
    })
    v2 = topology_v2.build_base(spec)
    base = topology_v3.build_base(spec)
    raw = json.loads(base.topology_json)
    assert base.topology_sha256 == GOLDEN["presets"][preset][str(seed)]
    assert without_probabilities(without_placeholders(raw)) == without_probabilities(json.loads(v2.topology_json))
    assert base.assignments_json == v2.assignments_json
    assert base.catalogue_snapshot_sha256 == v2.catalogue_snapshot_sha256
    extra = {n["id"]: n for n in raw["nodes"] if n["id"] in INERT}
    assert {key: n["type"] for key, n in extra.items()} == {GATEWAY: "network_device", SESSION: "identity"}
    assert all(n["attributes"]["synthetic"] for n in extra.values())
    assert INERT.isdisjoint(raw["entry_points"] + raw["crown_jewels"])
    assert all(INERT.isdisjoint((e["source"], e["target"])) for e in raw["edges"])
    assert all(INERT.isdisjoint((v["target"], v["grants_access_to"])) for v in raw["vulnerabilities"])
    assert sum(n["type"] == "host" for n in raw["nodes"]) == spec.hosts
    check_masks(base.materialize())

    neutral = dict(patch_coverage=0.0, service_hardening=False, mfa=False,
                   firewall_segmentation=True, endpoint_protection=False,
                   restricted_administration=False, monitoring=True)
    variants = [{}, {"patch_coverage": 0.3}, {"patch_coverage": 0.6}, {"service_hardening": True},
                {"firewall_segmentation": False}, {"endpoint_protection": True},
                {"restricted_administration": True}, {"monitoring": False},
                {"patch_coverage": 0.3, "service_hardening": True},
                {"endpoint_protection": True, "restricted_administration": True}]
    cases = [("balanced", overrides) for overrides in variants] + [("low", {}), ("strict", {})]
    for profile, overrides in cases:
        controls = spec.controls.model_copy(update=neutral | overrides)
        variant = spec.model_copy(update={"controls": controls, "segmentation": profile})
        assert topology_v3.build_base(variant) == base
        old, expected_assignments, expected_catalogue = topology_v2.apply_overlays(variant, v2)
        generated = topology_v3.generate_with_metadata(variant)
        new, assignments, catalogue, metadata = generated
        assert without_probabilities(without_placeholders(new.to_dict())) == without_probabilities(old.to_dict())
        assert len(new.nodes) == len(old.nodes) + 2
        assert len(new.vulnerabilities) == len(old.vulnerabilities)
        assert assignments == expected_assignments and catalogue == expected_catalogue
        assert metadata["base_topology_sha256"] == base.topology_sha256
    on = spec.model_copy(update={"controls": spec.controls.model_copy(update={"mfa": True})})
    assert topology_v3.build_base(on) == base
    first = topology_v3.generate_with_metadata(spec)
    second = topology_v3.generate_with_metadata(spec)
    assert first[0].to_dict() == second[0].to_dict()
    assert first[1:] == second[1:]
