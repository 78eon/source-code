"""Compatibility fixtures represent the original on-disk envelope of each era."""
import json
from pathlib import Path

import pytest

from rlredteam.application.engineering_simulation.models import SimulationSpec, version_class
from rlredteam.application.engineering_simulation.service import SimulationService
from rlredteam.application.engineering_simulation.topology import generate
from rlredteam.application.engineering_simulation.topology_v2 import build_base, generation_metadata
from rlredteam.storage.analytical_identity import digest


def fixture_record(era):
    return json.loads(Path(__file__).with_name("engineering_version_records.json").read_text())[era]["record"]


@pytest.mark.parametrize("era", ["legacy", "early", "firewall"])
def test_saved_record_regeneration(era, tmp_path):
    record = fixture_record(era)
    service = SimulationService(tmp_path / "engineering-simulations")
    key = record["simulation_id"]
    with service.repository.locked():
        service.repository.save(key, "specification", record)
    assert service.get(key) == record
    spec = SimulationSpec.model_validate(record["specification"])
    assert spec.model_dump() == record["specification"]
    assert digest(record["specification"]) == record["specification_sha256"]
    assert version_class(
        record["specification"].get("generator_version"),
        record.get("generation", {}).get("control_model_version"),
    ) == era
    topology, assignments, _ = generate(spec)
    assert digest(topology.to_dict()) == record["topology_sha256"]
    assert json.loads(json.dumps(topology.to_dict())) == record["topology"]
    assert assignments == record["vulnerability_assignments"]
    if era != "legacy":
        metadata = generation_metadata(spec, build_base(spec), topology)
        if era == "early":
            metadata.pop("control_model_version")
            metadata.pop("firewall_denials")
        assert metadata == record["generation"]


@pytest.mark.parametrize(("generator", "control"), [("v3", None), ("v2", "v3"), ("v3", "v2"), (None, "v2")])
def test_incompatible_versions(generator, control):
    with pytest.raises(ValueError, match="Unsupported"):
        version_class(generator, control)

@pytest.mark.parametrize(("generator", "control", "expected"), [
    (None, None, "legacy"), ("v2", None, "early"),
    ("v2", "v2", "firewall"), ("v3", "v3", "factor"),
])
def test_version_table(generator, control, expected):
    assert version_class(generator, control) == expected


def test_service_created_spec_preserves_original_numeric_provenance():
    """Raw stored provenance is authoritative for service records.

    Arbitrary service records need not round-trip byte-identically through model
    validation. The separate normalized preset golden contract still applies.
    """
    record = fixture_record("legacy")
    raw = record["specification"]
    normalized = SimulationSpec.model_validate(raw).model_dump()
    for section, key in (("controls", "patch_coverage"), ("vulnerabilities", "cvss_min"),
                         ("vulnerabilities", "cvss_max")):
        assert type(raw[section][key]) is int
        assert type(normalized[section][key]) is float
        assert raw[section][key] == normalized[section][key]
    assert digest(raw) == record["specification_sha256"]
    assert digest(normalized) != record["specification_sha256"]


def test_v3_without_mfa_saves_inert_base(tmp_path):
    document = fixture_record("legacy")["specification"]
    spec = SimulationSpec.model_validate(document | {
        "generator_version": "v3", "control_model_version": "v3",
        "controls": document["controls"] | {"mfa": False},
    })
    service = SimulationService(tmp_path / "engineering-simulations")
    record = service.create(spec)
    assert len(service.list()["items"]) == 1
    assert service.get(record["simulation_id"]) == record
    for key in ("generator_version", "control_model_version"):
        assert record["specification"][key] == record["generation"][key] == "v3"
    assert record["generation"]["control_overlays"]["mfa"] is False
    inert = {n["id"]: n["attributes"]["inert_role"] for n in record["topology"]["nodes"]
            if "inert_role" in n["attributes"]}
    assert sorted(inert.values()) == ["gateway", "session"]
    assert all(e["source"] not in inert and e["target"] not in inert for e in record["topology"]["edges"])


def test_v3_with_mfa_fails_without_saving(tmp_path):
    document = fixture_record("legacy")["specification"]
    spec = SimulationSpec.model_validate(document | {
        "generator_version": "v3", "control_model_version": "v3",
        "controls": document["controls"] | {"mfa": True},
    })
    service = SimulationService(tmp_path / "engineering-simulations")
    with pytest.raises(ValueError) as error:
        service.create(spec)
    assert str(error.value) == "MFA is descriptive only in engineering v3; no causal MFA overlay is available."
    assert service.list()["items"] == []
