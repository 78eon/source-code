#!/usr/bin/env python3
"""Proposed operational amendment. No approval is granted by verification.

Preserves the original launcher and delegates input/metric/evaluation semantics.
Recovery is read-only: an interrupted unit is never silently evaluated again.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

import evaluate_registered_heldout as original
import heldout_evidence_store as evidence
from registered_heldout_aggregation import aggregate_registered_results

ROOT = original.ROOT
BINDINGS = ROOT / "docs/dissertation/proposals/heldout-persistence-v2.inputs.json"
PRESERVATION = ROOT / "docs/dissertation/proposals/PRESERVATION_MANIFEST_v2.json"
ORIGINAL_SHA256 = "8ece59ad8b319db1cbe303508d190dd227af8fd4deb15d458813f9b307bb21d8"
STORE_SHA256 = "62e0369f60cdaecd518aa65388122fe1fcc5ad32e96fb01a328180b8d3ce5122"
BINDINGS_SHA256 = "4496b37056525ca05a13abd31083e7a18c7cebecefd8501b6eb4f4779a40bd5c"


def verify_inputs(*, root, campaign, protocol_path):
    for path, expected in (
        (Path(original.__file__), ORIGINAL_SHA256),
        (Path(evidence.__file__), STORE_SHA256),
        (BINDINGS, BINDINGS_SHA256),
    ):
        original.verify_file_hash(path, expected, "operational amendment input")
    bindings = evidence.read_json(BINDINGS)
    report = original.verify_inputs(root=root, campaign=campaign, protocol_path=protocol_path)
    fields = ("protocol_sha256", "protocol_file_sha256", "manifest_file_sha256")
    actual = {key: report[key] for key in fields}
    actual["checkpoint_hashes"] = {
        key: value["sha256"] for key, value in report["checkpoints"].items()
    }
    if actual != bindings["frozen_artifacts"]:
        raise original.Blocked("inputs differ from independently anchored campaign identities")
    preservation = evidence.read_json(PRESERVATION)
    for relative, expected in preservation["files"].items():
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts:
            raise original.Blocked("unsafe preservation inventory path")
        original.verify_file_hash(ROOT / relative, expected, "preservation inventory")
    report["original_launcher_sha256"] = ORIGINAL_SHA256
    report["launcher_sha256"] = evidence.file_sha(Path(__file__))
    report["evidence_store_sha256"] = STORE_SHA256
    report["bindings_sha256"] = BINDINGS_SHA256
    report["preservation_manifest_sha256"] = evidence.file_sha(PRESERVATION)
    report["execution_authorized"] = False
    report["input_manifest_sha256"] = evidence.digest(report)
    return report


def authorize(report, path):
    path = Path(path)
    if path.resolve() != path.absolute():
        raise original.Blocked("approval must not use symlink ancestors")
    if any(path.resolve().is_relative_to(Path(root).resolve()) for root in (
        ROOT, report["source_root"], report["campaign_root"],
    )):
        raise original.Blocked("approval must be outside source and evidence trees")
    approval = original.authorize(report, path)
    if approval.get("input_manifest_sha256") != report["input_manifest_sha256"]:
        raise original.Blocked("approval must bind the complete verified input manifest")
    if approval.get("preservation_manifest_sha256") != report["preservation_manifest_sha256"]:
        raise original.Blocked("approval must bind the preservation inventory")
    require_preserved_commit(approval)
    return approval


def git_bytes(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args], stderr=subprocess.DEVNULL)


def require_preserved_commit(approval):
    """Execution requires the reviewed operational/protocol set in actual Git history."""
    commit = approval.get("operational_commit", "")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise original.Blocked("a real preserved operational commit is required")
    try:
        if git_bytes("rev-parse", "HEAD").decode().strip() != commit:
            raise original.Blocked("approved operational commit differs from HEAD")
        manifest = evidence.read_json(PRESERVATION)
        files = {**manifest["files"], PRESERVATION.relative_to(ROOT).as_posix():
                 evidence.file_sha(PRESERVATION)}
        for relative, expected in files.items():
            stored = git_bytes("show", f"{commit}:{relative}")
            if hashlib.sha256(stored).hexdigest() != expected:
                raise original.Blocked("operational/protocol bytes differ from approved commit")
    except subprocess.CalledProcessError:
        raise original.Blocked(
            "operational/protocol files are not preserved in approved commit"
        ) from None


def validate_unit(episodes, steps, case):
    """Check persistence identities and accounting, without defining outcomes."""
    _, topology, episode_seed = case
    if len(episodes) != 1:
        raise original.Blocked("expected one returned episode")
    row = episodes[0]
    if (row["topology_seed"], row["evaluation_seed"]) != (topology, episode_seed):
        raise original.Blocked("returned episode identity mismatch")
    if len(steps) != row["episode_length"] or not steps:
        raise original.Blocked("trajectory length mismatch")
    indices = [step["step"] for step in steps]
    if indices[0] not in (0, 1) or indices != list(range(indices[0], indices[0] + len(steps))):
        raise original.Blocked("trajectory step sequence mismatch")
    if any((step["topology_seed"], step["evaluation_seed"]) != (topology, episode_seed)
           or step["topology_hash"] != row["topology_hash"] for step in steps):
        raise original.Blocked("trajectory identity mismatch")
    if not math.isclose(sum(step["reward"] for step in steps), row["total_reward"], abs_tol=1e-8):
        raise original.Blocked("trajectory return mismatch")
    if sum(not step["success"] for step in steps) != row["failed_actions"]:
        raise original.Blocked("trajectory unsuccessful-action count mismatch")
    if bool(steps[-1]["goal_reached"]) != row["goal_reached"] or any(
        step["goal_reached"] for step in steps[:-1]
    ):
        raise original.Blocked("trajectory terminal event mismatch")


def run_verified_once(report, approval, protocol, *, output, reverify,
                      model_loader, evaluator, policy_digest, no_grad):
    """Dependencies are frozen production functions or isolated test stubs.

    The CLI has no injection options. No simulator imports occur in this function.
    """
    if approval.get("execution_authorized") is not True:
        raise original.Blocked("EXECUTION_AUTHORIZED=false")
    if approval.get("input_manifest_sha256") != report["input_manifest_sha256"]:
        raise original.Blocked("approval/input mismatch")
    if reverify() != report:
        raise original.Blocked("inputs changed after verification")
    policies = tuple(protocol["training_seeds"])
    topologies = tuple(protocol["splits"]["test"])
    episode_seeds = tuple(protocol["evaluation"]["evaluation_episode_seeds"])
    cases = tuple((policy, topology, episode) for policy in policies
                  for topology in topologies for episode in episode_seeds)
    store = evidence.CampaignStore(output, {"report": report, "approval": approval}, cases)
    episodes_all, steps_all, checkpoints = [], [], {}
    try:
        for policy in policies:
            checkpoint = report["checkpoints"][str(policy)]
            path = Path(checkpoint["path"])
            original.verify_file_hash(path, checkpoint["sha256"], "checkpoint before model load")
            model = model_loader(str(path), device="cpu")
            before = policy_digest(model)
            count = 0
            with no_grad():
                for topology in topologies:
                    for episode_seed in episode_seeds:
                        case = (policy, topology, episode_seed)
                        store.begin_unit(case)  # Durable intent BEFORE any possible inference.
                        episodes, steps = evaluator(
                            model, topology_seeds=(topology,),
                            evaluation_episode_seeds=(episode_seed,),
                            deterministic=protocol["evaluation"]["deterministic"],
                        )
                        after = policy_digest(model)
                        actual_checkpoint = evidence.file_sha(path)
                        metadata = {
                            "training_seed": policy, "checkpoint_sha256": checkpoint["sha256"],
                            "observed_checkpoint_sha256": actual_checkpoint,
                            "policy_sha256_before": before, "policy_sha256_after": after,
                            "protocol_sha256": report["protocol_sha256"],
                            "deterministic": protocol["evaluation"]["deterministic"],
                            "gradient_updates": False, "phase": "heldout",
                        }
                        # Preserve even malformed/mutated returned data before rejecting it.
                        store.persist_unit(case, episodes, steps, metadata)
                        if after != before or actual_checkpoint != checkpoint["sha256"]:
                            raise original.Blocked("policy/checkpoint mutation")
                        validate_unit(episodes, steps, case)
                        for row in episodes:
                            row.update(metadata)
                        for row in steps:
                            row.update(metadata)
                        episodes_all.extend(episodes)
                        steps_all.extend(steps)
                        count += len(episodes)
            checkpoints[str(policy)] = {**metadata, "episode_count": count}
        summary, rows = aggregate_registered_results(
            episodes_all, training_seeds=policies, topology_seeds=topologies,
            evaluation_episode_seeds=episode_seeds, outcomes=protocol["outcomes"],
            phase="heldout", deterministic=protocol["evaluation"]["deterministic"],
        )
        summary["protocol_sha256"] = report["protocol_sha256"]
        summary["checkpoints"] = checkpoints
        store.write_output("episodes.json", rows)
        buffer = io.StringIO(newline="")
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
        store.write_output("episodes.csv", buffer.getvalue().encode(), raw=True)
        store.write_output(
            "trajectories.jsonl", b"".join(evidence.encode(row) for row in steps_all), raw=True,
        )
        store.write_output("summary.json", summary)
        return store.finish()
    except BaseException as exc:
        try:
            store.abort(type(exc).__name__)
        except (OSError, evidence.EvidenceError):
            pass  # A prior durable intent/RUNNING marker still forbids automatic reuse.
        raise


def frozen_dependencies(source_root):
    """Import only after approval; reject an already cached engineering import."""
    import importlib

    sys.path.insert(0, str(source_root / "src"))
    module = importlib.import_module("rlredteam.enterprise.generalisation")
    for suffix in ("generalisation", "environment", "model", "state", "onprem"):
        name = "rlredteam.enterprise." + suffix
        imported = importlib.import_module(name)
        if not Path(imported.__file__).resolve().is_relative_to(source_root.resolve()):
            raise original.Blocked("scientific import outside frozen checkout")
    import torch
    from sb3_contrib import MaskablePPO

    return MaskablePPO.load, module.evaluate_policy, module.policy_digest, torch.no_grad


def verify_runtime():
    """Check declarations in the externally pinned image, without policy loading."""
    from importlib.metadata import version

    bindings = evidence.read_json(BINDINGS)
    if os.environ.get("RLREDTEAM_IMAGE_DIGEST") != bindings["container_image_id"]:
        raise original.Blocked("registered container image identity required")
    for package, expected in bindings["package_versions"].items():
        if version(package) != expected:
            raise original.Blocked(f"registered package version mismatch: {package}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify-only", action="store_true")
    mode.add_argument("--inspect-output", action="store_true")
    mode.add_argument("--approval", type=Path)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    parser.add_argument("--campaign-root", type=Path, default=original.CAMPAIGN)
    parser.add_argument("--protocol-file", type=Path, default=original.PROTOCOL)
    args = parser.parse_args(argv)
    try:
        if args.inspect_output:
            result = evidence.inspect_campaign(original.OUTPUT)
        else:
            def verify():
                return verify_inputs(root=args.source_root, campaign=args.campaign_root,
                                     protocol_path=args.protocol_file)
            report = verify()
            if args.verify_only:
                result = report
            else:
                approval = authorize(report, args.approval)
                verify_runtime()
                # Freeze functions are loaded only AFTER verified explicit approval.
                loader, evaluator, policy_hash, no_grad = frozen_dependencies(args.source_root)
                protocol = original.yaml.safe_load(args.protocol_file.read_text())
                result = run_verified_once(
                    report, approval, protocol, output=original.OUTPUT, reverify=verify,
                    model_loader=loader, evaluator=evaluator,
                    policy_digest=policy_hash, no_grad=no_grad,
                )
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "BLOCKED", "execution_authorized": False,
                          "reason": str(exc)}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
