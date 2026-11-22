"""Engineering-only generation compatibility and controlled-overlay invariants."""

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from rlredteam.application.engineering_simulation.models import SimulationSpec
from rlredteam.application.engineering_simulation.service import SimulationService
from rlredteam.application.engineering_simulation.topology import generate, generate_v1
from rlredteam.application.engineering_simulation.topology_v2 import apply_overlays, build_base
from rlredteam.storage.analytical_identity import digest

FIXTURES = json.loads((Path(__file__).parent / "engineering_generator_v1_golden.json").read_text())


def specification(**changes):
    return SimulationSpec.model_validate({**FIXTURES[0]["specification"], **changes})


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda f: f["preset_id"])
def test_v1_prechange_golden_topology_and_specification(fixture):
    for version in ({}, {"generator_version": "v1"}):
        spec = SimulationSpec.model_validate({**fixture["specification"], **version})
        assert spec.generator_version == "v1"
        assert digest(spec.model_dump()) == fixture["specification_sha256"]
        # Whole topology covers host IDs, membership, services, vulnerabilities,
        # reachability/pivots, identities, entry and crown-jewel identity.
        assert digest(generate(spec)[0].to_dict()) == fixture["topology_sha256"]
        assert generate(spec)[0].to_dict() == generate_v1(spec)[0].to_dict()


@pytest.mark.parametrize(
    "control,value",
    [
        ("patch_coverage", 1.0),
        ("service_hardening", True),
        ("mfa", True),
        ("firewall_segmentation", True),
        ("endpoint_protection", True),
        ("monitoring", True),
        ("restricted_administration", True),
    ],
)
def test_v2_controls_do_not_change_base_or_inventory(control, value):
    original = specification(
        generator_version="v2", controls={"firewall_segmentation": False, "monitoring": False}
    )
    changed = specification(
        generator_version="v2", controls={**original.controls.model_dump(), control: value}
    )
    base = build_base(original)
    assert base.topology_json == build_base(changed).topology_json
    assert base.assignments_json == build_base(changed).assignments_json
    a, b = generate(original)[0], generate(changed)[0]
    assert a.nodes == b.nodes
    assert a.crown_jewels == b.crown_jewels
    assert base.topology_sha256 == digest(base.materialize().to_dict())


def test_base_is_immutable_and_materializations_are_isolated():
    spec = specification(generator_version="v2")
    base = build_base(spec)
    before = base.topology_sha256
    with pytest.raises(FrozenInstanceError):
        base.topology_json = b"{}"
    copy = base.materialize()
    copy.nodes.clear()
    apply_overlays(spec, base)
    assert base.materialize().nodes
    assert base.topology_sha256 == before


def test_v2_overlay_effects_are_monotonic_and_separate():
    spec = specification(
        generator_version="v2",
        controls={"firewall_segmentation": False},
        vulnerabilities={**FIXTURES[0]["specification"]["vulnerabilities"], "privilege": "root"},
    )
    base = build_base(spec)
    original, assignments, _ = apply_overlays(spec, base)
    patched = specification(
        **{**spec.model_dump(), "controls": {"patch_coverage": 1.0, "firewall_segmentation": False}}
    )
    p, records, _ = apply_overlays(patched, base)
    assert not p.vulnerabilities and not records
    assert p.nodes == original.nodes and p.edges == original.edges
    hardened = spec.model_copy(
        update={"controls": spec.controls.model_copy(update={"service_hardening": True})}
    )
    h, _, _ = apply_overlays(hardened, base)
    assert set(h.vulnerabilities) <= set(original.vulnerabilities)
    endpoint = spec.model_copy(
        update={
            "controls": spec.controls.model_copy(
                update={"endpoint_protection": True, "restricted_administration": True}
            )
        }
    )
    e, _, _ = apply_overlays(endpoint, base)
    assert e.edges == original.edges
    assert set(e.vulnerabilities) == set(original.vulnerabilities)
    for identifier, v in e.vulnerabilities.items():
        assert (
            v.exploit_probability == original.vulnerabilities[identifier].exploit_probability * 0.6
        )
        assert v.privilege == "user"
    mfa = spec.model_copy(update={"controls": spec.controls.model_copy(update={"mfa": True})})
    m, _, _ = apply_overlays(mfa, base)
    assert not any(e.type.value == "has_access" for e in m.edges)
    assert m.vulnerabilities == original.vulnerabilities
    strict = spec.model_copy(
        update={
            "segmentation": "strict",
            "controls": spec.controls.model_copy(update={"firewall_segmentation": True}),
        }
    )
    s, _, _ = apply_overlays(strict, base)
    assert set((e.source, e.target, e.type) for e in s.edges) <= set(
        (e.source, e.target, e.type) for e in original.edges
    )
    assert build_base(strict).topology_sha256 == base.topology_sha256
    assert s.vulnerabilities == original.vulnerabilities
    assert assignments


def test_v2_round_trip_and_persisted_generation_metadata(tmp_path):
    spec = specification(generator_version="v2")
    assert SimulationSpec.model_validate_json(spec.model_dump_json()).generator_version == "v2"
    service = SimulationService(tmp_path / "engineering-simulations")
    saved = service.create(spec)
    loaded = service.get(saved["simulation_id"])
    assert loaded["specification"]["generator_version"] == "v2"
    assert loaded["generation"]["base_topology_sha256"] == build_base(spec).topology_sha256
    assert loaded["topology_sha256"] == digest(generate(spec)[0].to_dict())
    legacy = service.create(specification())
    assert "generator_version" not in legacy["specification"]
    assert "generation" not in legacy


def test_version_validation_and_seed_independence():
    with pytest.raises(ValueError):
        specification(generator_version="v3")
    spec = specification(generator_version="v2")
    assert (
        build_base(spec).topology_sha256
        != build_base(specification(generator_version="v2", seed=spec.seed + 1)).topology_sha256
    )


def test_v2_saved_run_regenerates_the_same_effective_topology(tmp_path):
    service = SimulationService(tmp_path / "engineering-simulations")
    spec = specification(generator_version="v2", max_steps=4)
    record = service.create(spec)
    # New service instance proves the stored version, not caller memory, controls dispatch.
    service = SimulationService(tmp_path / "engineering-simulations")
    result = service.run(record["simulation_id"])
    assert result["topology_sha256"] == record["topology_sha256"]
    assert result["generation"] == record["generation"]
    assert result["generation"]["generator_version"] == "v2"
    assert service.run(record["simulation_id"]) == result
