"""P4a generation-only checks. No episode entry points are imported or invoked."""

import ast
import hashlib
import inspect
import json
import math
import random
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from rlredteam.application.engineering_simulation import probability_v3 as model
from rlredteam.application.engineering_simulation import topology_v2, topology_v3
from rlredteam.application.engineering_simulation.examples import SOURCE, examples
from rlredteam.application.engineering_simulation.models import SimulationSpec
from rlredteam.enterprise.model import Vulnerability

GOLDEN = json.loads(Path(__file__).with_name("engineering_v3_golden.json").read_text())
SEEDS = (7, 11, 19, 23, 31)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def probabilities(topology):
    return {key: value.exploit_probability for key, value in topology.vulnerabilities.items()}


def require_heterogeneous(values):
    if len(values) >= 2:
        assert len(set(values)) > 1, "constant probability regression"


def specification(preset, seed):
    if not SOURCE.is_file():
        pytest.skip("local engineering preset catalogue is unavailable")
    raw = next(p["specification"] for p in examples()["items"] if p["preset_id"] == preset)
    return SimulationSpec.model_validate(raw | {
        "seed": seed, "generator_version": "v3", "control_model_version": "v3",
        "controls": raw["controls"] | {"mfa": False},
    })


def intrinsic(topology):
    raw = topology.to_dict()
    raw["nodes"] = [node for node in raw["nodes"] if "inert_role" not in node["attributes"]]
    raw["vulnerabilities"] = [
        {key: value for key, value in v.items() if key != "exploit_probability"}
        for v in raw["vulnerabilities"]
    ]
    return canonical(raw)


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("preset", sorted(GOLDEN["presets"]))
def test_probability_matrix(preset, seed):
    spec = specification(preset, seed)
    base = topology_v3.build_base(spec)
    legacy = topology_v2.build_base(spec)
    topology = base.materialize()
    assert intrinsic(topology) == intrinsic(legacy.materialize())
    assert base.assignments_json == legacy.assignments_json
    assert base.catalogue_snapshot_sha256 == legacy.catalogue_snapshot_sha256
    assert topology_v3.build_base(spec) == base
    ps = probabilities(topology)
    require_heterogeneous(list(ps.values()))
    assert all(math.isfinite(p) and 0.25 <= p <= 0.90 for p in ps.values())
    # Grant targets cannot affect probability; includes all database grant records.
    for v in topology.vulnerabilities.values():
        kind = topology.nodes[v.target].type.value
        assert ps[v.id] == model.base_probability(spec.seed, v, kind)
        assert ps[v.id] == model.base_probability(spec.seed, replace(v, grants_access_to="other"), kind)

    shuffled = base.materialize()
    items = list(shuffled.vulnerabilities.items())
    random.Random(823).shuffle(items)
    shuffled.vulnerabilities = dict(items)
    model.apply_base_probabilities(spec.seed, shuffled)
    assert canonical(shuffled.to_dict()) == canonical(topology.to_dict())
    shuffled.vulnerabilities = dict(reversed(items))
    model.apply_base_probabilities(spec.seed, shuffled)
    assert probabilities(shuffled) == ps

    defaults = dict(patch_coverage=0.0, service_hardening=False, endpoint_protection=False,
                    restricted_administration=False, monitoring=True, firewall_segmentation=False, mfa=False)
    variants = [{}, {"firewall_segmentation": True}, {"monitoring": False},
                {"restricted_administration": True}, {"patch_coverage": 0.3},
                {"patch_coverage": 0.6}, {"service_hardening": True},
                {"endpoint_protection": True}, {"mfa": True}]
    patched = {}
    for flags in variants:
        variant = spec.model_copy(update={"controls": spec.controls.model_copy(update=defaults | flags)})
        assert topology_v3.build_base(variant) == base
        if flags.get("mfa"):
            continue  # Builder is control-neutral; service MFA rejection is tested separately.
        for profile in ("low", "balanced", "strict"):
            variant = variant.model_copy(update={"segmentation": profile})
            assert topology_v3.build_base(variant) == base
            new, assignments, cat, meta = topology_v3.generate_with_metadata(variant)
            old, old_assignments, old_cat = topology_v2.apply_overlays(variant, legacy)
            # Every effective difference from the old implementation is a probability.
            assert intrinsic(new) == intrinsic(old)
            assert assignments == old_assignments and cat == old_cat
            assert meta["exploit_probability_model"] == model.MODEL
            assert meta["base_exploit_probabilities"] == ps
            for key, v in new.vulnerabilities.items():
                assert v.exploit_probability == ps[key] * (0.6 if variant.controls.endpoint_protection else 1)
            if flags.keys() == {"patch_coverage"} and profile == "low":
                patched[flags["patch_coverage"]] = probabilities(new)
    assert patched[0.6].keys() <= patched[0.3].keys() <= ps.keys()
    for key in patched[0.6]:
        assert patched[0.6][key] == patched[0.3][key] == ps[key]

    effective, assignments, cat, metadata = topology_v3.generate_with_metadata(spec)
    again = topology_v3.generate_with_metadata(spec)
    assert canonical([effective.to_dict(), assignments, cat, metadata]) == canonical([
        again[0].to_dict(), *again[1:],
    ])
    require_heterogeneous(list(probabilities(effective).values()))
    if preset == "hardened-enterprise":
        assert not effective.vulnerabilities
    record = GOLDEN["probability_records"][preset][str(seed)]
    assert record["base_topology_sha256"] == base.topology_sha256
    assert record["effective_sha256"] == hashlib.sha256(canonical(effective.to_dict())).hexdigest()
    assert record["metadata_sha256"] == hashlib.sha256(canonical(metadata)).hexdigest()


def test_key_semantics_and_collisions():
    v = Vulnerability("ordinal-1", "host-x", 7.0, 0.6, "db-x", "product-x", ("2", "1"))
    same = replace(v, id="different", grants_access_to="another", affected_versions=("1", "2"))
    assert model.probability_key(v) == model.probability_key(same)
    assert json.loads(model.probability_key(v)) == {
        "target": "host-x", "affected_product": "product-x",
        "affected_versions": ["1", "2"], "cvss": 7.0, "privilege": "user",
    }
    assert model.base_probability(7, v, "host") == model.base_probability(7, same, "host")
    with pytest.raises(TypeError):
        Vulnerability("missing")  # Required key inputs cannot be silently invented.
    for score in (0.0, 10.0):
        for kind in ("service", "host", "database"):
            p = model.base_probability(7, replace(v, cvss=score), kind)
            assert 0.25 <= p <= 0.90


def test_model_has_no_shared_rng_and_detects_constant_regression():
    tree = ast.parse(inspect.getsource(model))
    assert all(not isinstance(node, (ast.Import, ast.ImportFrom)) or
               not any(alias.name in {"random", "numpy"} for alias in node.names)
               for node in ast.walk(tree))
    with pytest.raises(AssertionError, match="constant probability regression"):
        require_heterogeneous([0.6, 0.6, 0.6])
    require_heterogeneous([0.5, 0.6])


def test_consumer_semantics_without_actions():
    from rlredteam.enterprise import environment
    tree = ast.parse(inspect.getsource(environment))
    # Verify the draw comparison used by the protected consumer without performing it.
    comparisons = [node for node in ast.walk(tree) if isinstance(node, ast.Compare)
                   and isinstance(node.comparators[0], ast.Attribute)
                   and node.comparators[0].attr == "exploit_probability"]
    assert len(comparisons) == 2
    for comparison in comparisons:
        assert isinstance(comparison.ops[0], ast.GtE)
        assert ast.unparse(comparison.left) == "self.np_random.random()"
    for invalid in (-0.1, 1.1, float("nan")):
        with pytest.raises(ValueError):
            Vulnerability("v", "h", 7, invalid, "h", "p", ("1",))


def test_fresh_process_determinism():
    if not SOURCE.is_file():
        pytest.skip("local engineering preset catalogue is unavailable")
    script = """
import hashlib,json
from rlredteam.application.engineering_simulation.examples import examples
from rlredteam.application.engineering_simulation.models import SimulationSpec
from rlredteam.application.engineering_simulation.topology_v3 import generate_with_metadata
d=examples()['items'][0]['specification']
s=SimulationSpec.model_validate(d|dict(seed=7,generator_version='v3',control_model_version='v3',controls=d['controls']|dict(mfa=False)))
t,a,c,m=generate_with_metadata(s)
print(hashlib.sha256(json.dumps([t.to_dict(),a,c,m],sort_keys=True,separators=(',',':')).encode()).hexdigest())
"""
    import os
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    first = subprocess.check_output([sys.executable, "-B", "-c", script], env=env)
    second = subprocess.check_output([sys.executable, "-B", "-c", script], env=env)
    assert first == second
