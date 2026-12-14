"""Pure protocol/selector fixtures; never construct a topology or run an episode."""

import importlib.util
import json
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "docs/dissertation/proposals/SUPPLEMENTARY_EXECUTION_CONTRACT_v2.json"
SPEC = importlib.util.spec_from_file_location(
    "synthetic_selectors", ROOT / "scripts/supplementary_baseline_selectors_v1.py",
)
selectors = importlib.util.module_from_spec(SPEC)
# dataclasses requires its defining module to be present for type introspection.
sys.modules[SPEC.name] = selectors
SPEC.loader.exec_module(selectors)


def test_final_protocol_preserves_declared_replication_and_budgets():
    contract = json.loads(CONTRACT.read_text())
    assert contract["execution_authorized"] is False
    assert contract["planned_episodes"]["supplementary_only"] == 420
    assert contract["planned_episodes"]["greedy"] == 20
    assert len(contract["random_replica_seeds"]) == 10
    assert not set(contract["random_replica_seeds"]) & set(contract["stress_topology_ids"])
    assert contract["interface"]["max_steps"] == 200
    assert contract["statistics"]["unit"].startswith("whole trained-policy")


def test_sensitivity_grid_includes_original_cell_without_reclassifying_results():
    sensitivity = json.loads(CONTRACT.read_text())["exploratory_convergence"]
    assert len(sensitivity["absolute_floors"]) * len(sensitivity["relative_fractions"]) == 28
    assert sensitivity["registered_cell"] == {"absolute_floor": 5.0, "relative_fraction": 0.1}
    assert sensitivity["early_episode_count"] == 100 and sensitivity["late_episode_count"] == 300
    assert sensitivity["status"] == "DEFINED_NOT_CALCULATED"


def test_random_selector_is_repeatable_and_only_selects_admissible_actions():
    obs = np.zeros(11809, dtype=np.float32)
    mask = np.zeros(968, dtype=bool)
    mask[[0, 71, 97, 962]] = True
    a = selectors.UniformAdmissibleRandom(123)
    b = selectors.UniformAdmissibleRandom(123)
    left = [a.act(obs, mask) for _ in range(100)]
    assert left == [b.act(obs, mask) for _ in range(100)]
    assert set(left) <= {0, 71, 97, 962}


def test_greedy_uses_only_public_kind_priority_and_opaque_slot_tiebreak():
    obs = np.zeros(11809, dtype=np.float32)
    mask = np.zeros(968, dtype=bool)
    mask[[0, 100, 960, 967]] = True
    policy = selectors.MaskPriorityGreedy()
    assert policy.act(obs, mask) == 960
    mask[864] = True
    assert policy.act(obs, mask) == 864
    # Observation values never introduce privileged entity/route information.
    assert policy.act(np.ones_like(obs), mask) == 864


@pytest.mark.parametrize(
    "policy", [selectors.MaskPriorityGreedy(), selectors.UniformAdmissibleRandom(123)],
)
def test_empty_mask_remains_a_technical_exception(policy):
    with pytest.raises(ValueError, match="no admissible action"):
        policy.act(np.zeros(11809), np.zeros(968))
