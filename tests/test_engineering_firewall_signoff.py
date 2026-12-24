"""Verify defensive policy from configured graphs and static action masks."""

import json
from pathlib import Path

import pytest

from rlredteam.application.engineering_simulation.topology_v2 import (
    apply_overlays,
    build_base,
    generation_metadata,
)
from rlredteam.enterprise.environment import EnterpriseActionType, EnterpriseCyberEnv
from rlredteam.enterprise.model import EdgeType
from rlredteam.application.engineering_simulation.examples import SOURCE

if not Path(SOURCE).is_file():
    pytest.skip("local engineering preset catalogue is unavailable", allow_module_level=True)

from tests.test_engineering_control_confounding import PRESETS, SEEDS, VARIANTS, canonical, spec_for


def pivot_pairs(topology):
    return {(e.source, e.target) for e in topology.edges if e.type == EdgeType.PIVOTS_TO}


def mask_for_pair(env, topology, pair, seed):
    source, target = pair
    env.reset(seed=seed)
    for node in pair:
        env.knowledge.discover(node, topology.nodes[node].type, reachable=True)
    env.knowledge.access[source] = "user"
    if pair in pivot_pairs(topology):
        env.knowledge.learn_edge(source, target, EdgeType.PIVOTS_TO)
    return bool(env.action_masks()[env.action_index(EnterpriseActionType.PIVOT, target)])


def environment(topology):
    return EnterpriseCyberEnv(
        topology,
        max_nodes=len(topology.nodes),
        max_vulnerabilities=max(1, len(topology.vulnerabilities)),
    )


@pytest.mark.parametrize("preset", PRESETS)
@pytest.mark.parametrize("seed", SEEDS)
def test_firewall_modes(preset, seed):
    original = spec_for(preset, seed, {})
    base = build_base(original)
    configured = base.materialize()
    cross_zone = {
        (a, b)
        for a, b in pivot_pairs(configured)
        if configured.nodes[a].attributes["subnet"] != configured.nodes[b].attributes["subnet"]
    }
    assert cross_zone
    isolated = {
        pair
        for pair in cross_zone
        if original.subnets[configured.nodes[pair[1]].attributes["subnet"]].role
        == "isolated critical"
    }
    off, _, _ = apply_overlays(spec_for(preset, seed, VARIANTS["firewall"]), base)
    assert off.to_dict() == configured.to_dict()
    off_env = environment(off)
    counts = {}
    for mode in ("low", "balanced", "strict"):
        spec = original.model_copy(update={"segmentation": mode})
        assert build_base(spec) == base
        effective, _, _ = apply_overlays(spec, base)
        before, after = off.to_dict(), effective.to_dict()
        assert {k: v for k, v in before.items() if k != "edges"} == {
            k: v for k, v in after.items() if k != "edges"
        }
        assert set(map(canonical, after["edges"])) <= set(map(canonical, before["edges"]))
        denied = pivot_pairs(off) - pivot_pairs(effective)
        assert isolated <= denied <= cross_zone
        if mode == "low":
            assert denied == isolated
        if mode == "strict":
            assert denied == cross_zone
        effective_env = environment(effective)
        for pair in sorted(denied):
            assert mask_for_pair(off_env, off, pair, seed)
            assert not mask_for_pair(effective_env, effective, pair, seed)
        evidence = generation_metadata(spec, base, effective)["firewall_denials"]
        assert {(e["source_entity"], e["destination_entity"]) for e in evidence} == denied
        if mode == "balanced":
            for name in (
                "patch03",
                "patch06",
                "hardening",
                "mfa",
                "endpoint",
                "admin",
                "monitoring",
            ):
                changed = spec_for(preset, seed, VARIANTS[name]).model_copy(
                    update={"segmentation": mode}
                )
                assert build_base(changed) == base
                variant, _, _ = apply_overlays(changed, base)
                assert canonical(
                    generation_metadata(changed, base, variant)["firewall_denials"]
                ) == canonical(evidence)
        counts[mode] = len(denied)
    print("FIREWALL_SIGNOFF " + json.dumps({
        "preset": preset, "seed": seed, "cross_zone_candidates": len(cross_zone),
        "isolated_critical_supported": bool(isolated),
        "isolated_critical_cases": len(isolated), "denied": counts,
        "mask_valid_before_denial": sum(counts.values()),
    }, sort_keys=True))
