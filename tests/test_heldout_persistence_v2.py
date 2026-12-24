"""Isolated synthetic cases only: no simulator/model load or held-out identifiers."""

import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import evaluate_registered_heldout_persistence_v2 as launcher  # noqa: E402
import heldout_evidence_store as store  # noqa: E402


def rows(case):
    _, topology, episode = case
    step = {"topology_seed": topology, "evaluation_seed": episode,
            "topology_hash": f"synthetic-{topology}", "step": 0,
            "success": True, "reward": 5.0, "goal_reached": True}
    row = {"topology_seed": topology, "evaluation_seed": episode,
           "topology_hash": f"synthetic-{topology}", "goal_reached": True,
           "steps_to_goal": 1, "episode_length": 1, "total_reward": 5.0,
           "failed_actions": 0, "terminal_reason": "goal"}
    return [row], [step]


def test_every_new_ancestor_and_its_parent_are_fsynced(tmp_path, monkeypatch):
    trace = []
    real_sync = store.sync_dir

    def sync(path):
        trace.append(Path(path))
        real_sync(path)

    monkeypatch.setattr(store, "sync_dir", sync)
    root = tmp_path / "private" / "study"
    campaign = store.CampaignStore(root, {}, [(11, 71, 9)])
    folder = campaign.begin_unit((11, 71, 9))
    for path in [root.parent, root, root / "events", root / "raw",
                 root / "raw/policy-11", root / "raw/policy-11/topology-71", folder]:
        assert path in trace and path.parent in trace
        assert path.stat().st_mode & 0o777 == 0o700


def test_atomic_write_is_file_synced_before_publication_and_directory_synced(tmp_path, monkeypatch):
    trace = []
    real_fsync, real_link = os.fsync, os.link

    def sync(fd):
        trace.append("fsync")
        real_fsync(fd)

    def link(*args, **kwargs):
        trace.append("publish")
        real_link(*args, **kwargs)

    monkeypatch.setattr(os, "fsync", sync)
    monkeypatch.setattr(os, "link", link)
    store.atomic_json(tmp_path / "new.json", {"fixture": True})
    assert trace[0] == "fsync"
    assert trace[1] == "publish"
    assert trace[2:] == ["fsync", "fsync"]
    assert (tmp_path / "new.json").stat().st_mode & 0o777 == 0o600


def test_fsync_failure_does_not_publish_partial_json(tmp_path, monkeypatch):
    def fail(_):
        raise OSError("synthetic sync failure")

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(OSError):
        store.atomic_json(tmp_path / "never.json", {"fixture": 1})
    assert not (tmp_path / "never.json").exists()
    assert list(tmp_path.glob(".pending-*"))  # Preserved staging, not a complete record.


def test_atomic_marker_failure_preserves_previous_valid_marker(tmp_path, monkeypatch):
    marker = tmp_path / "execution.json"
    store.atomic_json(marker, {"status": "RUNNING"}, replace=True)

    def fail(*_):
        raise OSError("synthetic rename failure")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        store.atomic_json(marker, {"status": "COMPLETE"}, replace=True)
    assert store.read_json(marker) == {"status": "RUNNING"}


def test_immutable_records_and_duplicate_units_are_never_overwritten(tmp_path):
    campaign = store.CampaignStore(tmp_path / "study", {}, [(11, 71, 9)])
    folder = campaign.begin_unit((11, 71, 9))
    episodes, steps = rows((11, 71, 9))
    campaign.persist_unit((11, 71, 9), episodes, steps, {})
    before = store.file_sha(folder / "episodes.json")
    with pytest.raises(store.EvidenceError):
        campaign.persist_unit((11, 71, 9), [{"changed": True}], [], {})
    with pytest.raises(store.EvidenceError):
        campaign.begin_unit((11, 71, 9))
    with pytest.raises(store.EvidenceError):
        store.CampaignStore(campaign.root, {}, [(11, 71, 9)])
    assert store.file_sha(folder / "episodes.json") == before


def test_completed_units_survive_fresh_process_interruption_without_resume(tmp_path):
    root = tmp_path / "study"
    program = f'''
import os,sys
sys.path.insert(0,{str(SCRIPTS)!r})
from heldout_evidence_store import CampaignStore
s=CampaignStore({str(root)!r},{{}},[(11,71,9),(11,72,9)])
s.begin_unit((11,71,9))
s.persist_unit((11,71,9),[{{"synthetic":True}}],[],{{}})
s.begin_unit((11,72,9))
os._exit(23)
'''
    result = subprocess.run([sys.executable, "-B", "-c", program], capture_output=True)
    assert result.returncode == 23, result.stderr
    before = store.inventory(root)
    inspection = store.inspect_campaign(root)
    assert inspection["completed"] == [[11, 71, 9]]
    assert inspection["incomplete"] == [[11, 72, 9]]
    assert inspection["resume_authorized"] is False
    assert before == store.inventory(root)  # Recovery is read-only.
    with pytest.raises(store.EvidenceError):
        store.CampaignStore(root, {}, [(11, 71, 9), (11, 72, 9)])


def test_manifest_and_checksums_round_trip_and_tampering_is_rejected(tmp_path):
    campaign = store.CampaignStore(tmp_path / "study", {"fixture": True}, [(11, 71, 9)])
    campaign.begin_unit((11, 71, 9))
    campaign.persist_unit((11, 71, 9), *rows((11, 71, 9)), {"fixture": True})
    campaign.write_output("summary.json", {"fixture": True})
    result = campaign.finish()
    assert result["status"] == "COMPLETE"
    root = campaign.root
    for line in (root / "outputs.sha256").read_text().splitlines():
        expected, relative = line.split("  ", 1)
        assert store.file_sha(root / relative) == expected
    (root / "summary.json").write_text('{"tampered":true}')
    assert store.inspect_campaign(root)["status"] == "INVALID_OR_INTERRUPTED"


@pytest.mark.parametrize("name", ["receipt.json", "provenance.json", "episodes.json"])
def test_tampered_raw_record_cannot_be_completed(tmp_path, name):
    campaign = store.CampaignStore(tmp_path / "study", {}, [(11, 71, 9)])
    folder = campaign.begin_unit((11, 71, 9))
    campaign.persist_unit((11, 71, 9), *rows((11, 71, 9)), {})
    (folder / name).write_text('{"tampered":true}')
    with pytest.raises(store.EvidenceError):
        campaign.finish()


def test_nonfinite_serialization_never_receives_a_completion_receipt(tmp_path):
    campaign = store.CampaignStore(tmp_path / "study", {}, [(11, 71, 9)])
    folder = campaign.begin_unit((11, 71, 9))
    with pytest.raises(ValueError):
        campaign.persist_unit((11, 71, 9), [{"value": float("nan")}], [], {})
    assert not (folder / "receipt.json").exists()


def test_symlink_output_or_evidence_is_rejected(tmp_path):
    (tmp_path / "alias").symlink_to(tmp_path / "real")
    with pytest.raises(store.EvidenceError):
        store.CampaignStore(tmp_path / "alias", {}, [(11, 71, 9)])
    campaign = store.CampaignStore(tmp_path / "study", {}, [(11, 71, 9)])
    campaign.begin_unit((11, 71, 9))
    (campaign.root / "injected").symlink_to(tmp_path / "outside")
    assert store.inspect_campaign(campaign.root)["invalid"]


def fake_campaign(tmp_path):
    policies = tuple(range(11, 21))
    topologies = tuple(range(71, 91))
    checkpoints = {}
    for policy in policies:
        path = tmp_path / f"synthetic-{policy}.bin"
        path.write_bytes(f"synthetic-policy-{policy}".encode())
        checkpoints[str(policy)] = {"path": str(path), "sha256": store.file_sha(path)}
    protocol = {"training_seeds": list(policies), "splits": {"test": list(topologies)},
                "evaluation": {"evaluation_episode_seeds": [9], "deterministic": True},
                "outcomes": {"fixture": "not a scientific definition"}}
    report = {"protocol_sha256": "synthetic", "input_manifest_sha256": "synthetic-report",
              "checkpoints": checkpoints}
    approval = {"execution_authorized": True, "input_manifest_sha256": "synthetic-report"}
    return protocol, report, approval


def test_full_mock_dispatch_persists_200_units_in_the_original_order(tmp_path, monkeypatch):
    # This is the dispatch/population test. Real fsync ordering and interruption
    # are covered separately; avoid another 200-unit hardware flush benchmark.
    monkeypatch.setattr(os, "fsync", lambda _: None)
    protocol, report, approval = fake_campaign(tmp_path)
    calls = []
    root = tmp_path / "study"

    def evaluate(model, *, topology_seeds, evaluation_episode_seeds, deterministic):
        case = (model, topology_seeds[0], evaluation_episode_seeds[0])
        assert (store.case_path(root, case) / "intent.json").is_file()
        if calls:
            assert (store.case_path(root, calls[-1]) / "receipt.json").is_file()
        calls.append(case)
        assert deterministic is True
        return rows(case)

    def aggregate(episodes, **kwargs):
        assert len(episodes) == 200
        assert tuple(kwargs["training_seeds"]) == tuple(range(11, 21))
        return {"fixture_count": len(episodes)}, episodes

    monkeypatch.setattr(launcher, "aggregate_registered_results", aggregate)
    def loader(path, **_):
        return int(Path(path).stem.split("-")[-1])
    result = launcher.run_verified_once(
        report, approval, protocol, output=root, reverify=lambda: report,
        model_loader=loader, evaluator=evaluate, policy_digest=lambda model: f"fixture-{model}",
        no_grad=contextlib.nullcontext,
    )
    assert result["status"] == "COMPLETE"
    assert len(result["completed"]) == 200
    assert calls == [(p, t, 9) for p in range(11, 21) for t in range(71, 91)]
    with pytest.raises(store.EvidenceError):
        launcher.run_verified_once(
            report, approval, protocol, output=root, reverify=lambda: report,
            model_loader=loader, evaluator=evaluate, policy_digest=str,
            no_grad=contextlib.nullcontext,
        )
    assert len(calls) == 200


def test_evaluator_exception_retains_completed_units_and_ambiguous_intent(tmp_path):
    protocol, report, approval = fake_campaign(tmp_path)
    calls = []

    def evaluate(model, **kwargs):
        case = (model, kwargs["topology_seeds"][0], kwargs["evaluation_episode_seeds"][0])
        calls.append(case)
        if len(calls) == 2:
            raise RuntimeError("synthetic interruption")
        return rows(case)

    with pytest.raises(RuntimeError, match="synthetic interruption"):
        launcher.run_verified_once(
            report, approval, protocol, output=tmp_path / "study", reverify=lambda: report,
            model_loader=lambda path, **_: int(Path(path).stem.split("-")[-1]),
            evaluator=evaluate, policy_digest=str, no_grad=contextlib.nullcontext,
        )
    inspection = store.inspect_campaign(tmp_path / "study")
    assert inspection["status"] == "PARTIAL_OR_FAILED"
    assert inspection["completed"] == [[11, 71, 9]]
    assert len(calls) == 2
    assert not (tmp_path / "study/outputs.sha256").exists()


def test_missing_approval_or_changed_report_blocks_before_reservation(tmp_path):
    protocol, report, approval = fake_campaign(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("execution dependency invoked")

    for allowed, fresh in [(False, report), (True, {**report, "changed": True})]:
        with pytest.raises(launcher.original.Blocked):
            launcher.run_verified_once(
                report, {**approval, "execution_authorized": allowed}, protocol,
                output=tmp_path / "study", reverify=lambda fresh=fresh: fresh,
                model_loader=forbidden, evaluator=forbidden, policy_digest=forbidden,
                no_grad=forbidden,
            )
    assert not (tmp_path / "study").exists()


def test_importing_preparation_modules_never_imports_scientific_runtime():
    program = f'''
import sys
sys.path.insert(0,{str(SCRIPTS)!r})
import evaluate_registered_heldout_persistence_v2
assert not any(k.startswith(('rlredteam.enterprise','sb3_contrib','torch')) for k in sys.modules)
'''
    result = subprocess.run([sys.executable, "-B", "-c", program], capture_output=True)
    assert result.returncode == 0, result.stderr


def test_concurrent_processes_cannot_reserve_the_same_campaign(tmp_path):
    root = tmp_path / "study"
    program = f'''
import sys
sys.path.insert(0,{str(SCRIPTS)!r})
from heldout_evidence_store import CampaignStore,EvidenceError
try:
 CampaignStore({str(root)!r},{{}},[(11,71,9)])
 print('RESERVED')
except EvidenceError:
 print('BLOCKED')
'''
    processes = [subprocess.Popen([sys.executable, "-B", "-c", program],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(2)]
    outcomes = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=15)
        assert process.returncode == 0, stderr
        outcomes.append(stdout.decode().strip())
    assert sorted(outcomes) == ["BLOCKED", "RESERVED"]


@pytest.mark.parametrize(
    "field,value", [("total_reward", 6.0), ("failed_actions", 1), ("goal_reached", False)],
)
def test_returned_accounting_mismatch_is_blocked(field, value):
    episodes, steps = rows((11, 71, 9))
    episodes[0][field] = value
    with pytest.raises(launcher.original.Blocked):
        launcher.validate_unit(episodes, steps, (11, 71, 9))


def test_runtime_refuses_host_execution_without_image_identity(monkeypatch):
    monkeypatch.setattr(launcher.evidence, "read_json", lambda _: {
        "container_image_id": "synthetic-image", "package_versions": {},
    })
    monkeypatch.delenv("RLREDTEAM_IMAGE_DIGEST", raising=False)
    with pytest.raises(launcher.original.Blocked, match="container image identity"):
        launcher.verify_runtime()


def test_verify_only_never_imports_or_calls_an_execution_dependency(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("execution dependency invoked during preflight")

    monkeypatch.setattr(launcher, "verify_inputs", lambda **_: {
        "status": "INPUT_VERIFIED", "execution_authorized": False,
    })
    monkeypatch.setattr(launcher, "frozen_dependencies", forbidden)
    monkeypatch.setattr(launcher, "run_verified_once", forbidden)
    assert launcher.main(["--verify-only"]) == 0
    assert json.loads(capsys.readouterr().out)["execution_authorized"] is False


@pytest.mark.parametrize(
    "changed", ["checkpoint_hashes", "protocol_file_sha256", "protocol_sha256"],
)
def test_independent_anchors_refuse_rehashed_or_altered_inputs(tmp_path, monkeypatch, changed):
    actual = {
        "protocol_sha256": "synthetic-protocol", "protocol_file_sha256": "synthetic-config",
        "manifest_file_sha256": "synthetic-campaign",
        "checkpoint_hashes": {"11": "synthetic-model"},
    }
    bindings = tmp_path / "synthetic-bindings.json"
    bindings.write_text(json.dumps({"frozen_artifacts": actual}))
    monkeypatch.setattr(launcher, "BINDINGS", bindings)
    monkeypatch.setattr(launcher, "BINDINGS_SHA256", store.file_sha(bindings))
    monkeypatch.setattr(launcher, "STORE_SHA256", store.file_sha(Path(store.__file__)))
    report = {key: value for key, value in actual.items() if key != "checkpoint_hashes"}
    report["checkpoints"] = {"11": {"sha256": "synthetic-model"}}
    if changed == "checkpoint_hashes":
        report["checkpoints"]["11"]["sha256"] = "replaced-and-rehashed"
    else:
        report[changed] = "altered"
    monkeypatch.setattr(launcher.original, "verify_inputs", lambda **_: report)
    with pytest.raises(launcher.original.Blocked, match="independently anchored"):
        launcher.verify_inputs(root=tmp_path, campaign=tmp_path, protocol_path=tmp_path)


def test_missing_preservation_commit_refuses_before_git_or_execution(monkeypatch):
    def forbidden(*args):
        pytest.fail("Git or execution called without a preservation commit")

    monkeypatch.setattr(launcher, "git_bytes", forbidden)
    with pytest.raises(launcher.original.Blocked, match="real preserved operational commit"):
        launcher.require_preserved_commit({})


@pytest.mark.parametrize("tampered", [False, True])
def test_preservation_commit_requires_exact_reviewed_bytes(tmp_path, monkeypatch, tampered):
    commit = "a" * 40
    payload = b"synthetic reviewed source"
    manifest = tmp_path / "preservation.json"
    manifest.write_text(json.dumps({"files": {
        "synthetic.py": launcher.hashlib.sha256(payload).hexdigest(),
    }}))
    monkeypatch.setattr(launcher, "ROOT", tmp_path)
    monkeypatch.setattr(launcher, "PRESERVATION", manifest)

    def fake_git(*args):
        if args == ("rev-parse", "HEAD"):
            return commit.encode()
        if args == ("show", f"{commit}:preservation.json"):
            return manifest.read_bytes()
        assert args == ("show", f"{commit}:synthetic.py")
        return b"changed" if tampered else payload

    monkeypatch.setattr(launcher, "git_bytes", fake_git)
    if tampered:
        with pytest.raises(launcher.original.Blocked, match="bytes differ"):
            launcher.require_preserved_commit({"operational_commit": commit})
    else:
        launcher.require_preserved_commit({"operational_commit": commit})
