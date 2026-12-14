"""POSIX evidence persistence; no simulator, policy or research metric imports.

An intent is durable before inference. Receipts acknowledge returned raw data,
never permission to resume. Existing roots/units are never reused.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path


class EvidenceError(RuntimeError):
    pass


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def encode(value):
    text = json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))
    return (text + "\n").encode()


def file_sha(path):
    with checked_path(path).open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def sync_dir(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def checked_path(path):
    path = Path(os.path.abspath(path))
    if path.resolve() != path:
        raise EvidenceError("symlink path rejected")
    return path


def mkdir_durable(path, *, exclusive=False):
    path = checked_path(path)
    if not path.parent.exists():
        mkdir_durable(path.parent)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        if exclusive:
            raise EvidenceError("existing evidence namespace; execution/retry forbidden") from None
        if not path.is_dir() or path.is_symlink():
            raise EvidenceError("non-directory evidence ancestor") from None
    else:
        # Publish BOTH the new directory and its name in its parent.
        sync_dir(path)
        sync_dir(path.parent)
    return path


def atomic_bytes(path, data, *, replace=False):
    path = checked_path(path)
    if replace and path.name != "execution.json":
        raise EvidenceError("only the operational execution marker may be replaced")
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise EvidenceError("non-regular evidence destination")
    descriptor, temporary = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    # A failed write leaves its temporary file for forensic inspection.
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    if replace:
        os.replace(temporary, path)
    else:
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            raise EvidenceError("immutable evidence already exists") from None
    sync_dir(path.parent)
    if not replace:
        os.unlink(temporary)  # Only our successfully published staging link.
        sync_dir(path.parent)


def atomic_json(path, value, *, replace=False):
    atomic_bytes(path, encode(value), replace=replace)


def case_key(case):
    if len(case) != 3 or any(type(value) is not int or value < 0 for value in case):
        raise EvidenceError("three nonnegative integer case identifiers required")
    return tuple(case)


def case_path(root, case):
    policy, topology, episode = case_key(case)
    return root / "raw" / f"policy-{policy}" / f"topology-{topology}" / f"episode-{episode}"


def read_json(path):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise EvidenceError("duplicate JSON key")
            value[key] = item
        return value

    def nonfinite(_):
        raise EvidenceError("nonfinite JSON")

    return json.loads(checked_path(path).read_text(), object_pairs_hook=pairs,
                      parse_constant=nonfinite)


class CampaignStore:
    def __init__(self, root, inputs, cases):
        self.root = checked_path(root)
        self.cases = tuple(case_key(case) for case in cases)
        if not self.cases or len(set(self.cases)) != len(self.cases):
            raise EvidenceError("empty or duplicate planned cases")
        # Validate serialization before reserving, but never remove a reservation.
        encode(inputs)
        mkdir_durable(self.root, exclusive=True)
        self.event_index = 0
        self.closed = False
        atomic_json(self.root / "input-manifest.json", {
            "schema": "heldout-operational-persistence-v2", "inputs": inputs,
            "planned_cases": self.cases, "resume_authorized": False,
        })
        self.transition("RUNNING")

    def transition(self, status, **details):
        mkdir_durable(self.root / "events")
        value = {"status": status, "resume_authorized": False, **details}
        atomic_json(self.root / "events" / f"{self.event_index:06d}.json", value)
        self.event_index += 1
        atomic_json(self.root / "execution.json", value, replace=True)

    def begin_unit(self, case):
        case = case_key(case)
        if self.closed or case not in self.cases:
            raise EvidenceError("closed campaign or unplanned case")
        folder = mkdir_durable(case_path(self.root, case), exclusive=True)
        atomic_json(folder / "intent.json", {"case": case, "status": "EVALUATION_RESERVED"})
        return folder

    def persist_unit(self, case, episodes, steps, provenance):
        case = case_key(case)
        folder = case_path(self.root, case)
        if self.closed or case not in self.cases or not (folder / "intent.json").is_file():
            raise EvidenceError("unit not reserved")
        atomic_json(folder / "episodes.json", episodes)
        atomic_bytes(folder / "trajectories.jsonl", b"".join(encode(row) for row in steps))
        atomic_json(folder / "provenance.json", provenance)
        hashes = {name: file_sha(folder / name) for name in (
            "intent.json", "episodes.json", "trajectories.jsonl", "provenance.json",
        )}
        atomic_json(folder / "receipt.json", {
            "case": case, "status": "RAW_DURABLE", "sha256": hashes,
            "resume_authorized": False,
        })

    def write_output(self, name, value, *, raw=False):
        if self.closed or Path(name).name != name or name in {
            "execution.json", "input-manifest.json", "evidence-manifest.json", "outputs.sha256",
        }:
            raise EvidenceError("invalid aggregate output")
        atomic_bytes(self.root / name, value if raw else encode(value))

    def finish(self):
        if self.closed:
            raise EvidenceError("campaign already closed")
        inspection = inspect_campaign(self.root)
        if (inspection["invalid"] or inspection["incomplete"]
                or len(inspection["completed"]) != len(self.cases)):
            raise EvidenceError("raw case evidence incomplete or invalid")
        self.transition("FINALIZING")
        hashes = inventory(self.root)
        hashes.pop("execution.json", None)
        atomic_json(self.root / "evidence-manifest.json", {
            "file_sha256": hashes,
            "excludes": ["execution.json", "evidence-manifest.json", "outputs.sha256"],
        })
        hashes["evidence-manifest.json"] = file_sha(self.root / "evidence-manifest.json")
        checksums = "".join(f"{sha}  {name}\n" for name, sha in sorted(hashes.items())).encode()
        atomic_bytes(self.root / "outputs.sha256", checksums)
        # Final marker is the commit point. It anchors the two non-self-referential manifests.
        atomic_json(self.root / "execution.json", {
            "status": "COMPLETE", "resume_authorized": False,
            "evidence_manifest_sha256": hashes["evidence-manifest.json"],
            "checksums_sha256": file_sha(self.root / "outputs.sha256"),
        }, replace=True)
        self.closed = True
        return inspect_campaign(self.root)

    def abort(self, error_type):
        self.closed = True
        self.transition("PARTIAL_OR_FAILED", error_type=error_type)


def inventory(root):
    hashes = {}
    for path in sorted(Path(root).rglob("*")):
        info = path.lstat()
        regular = stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)
        if stat.S_ISLNK(info.st_mode) or not regular:
            raise EvidenceError("non-regular evidence entry")
        if path.name.startswith(".pending-"):
            raise EvidenceError("uncommitted atomic write present")
        if path.is_file():
            hashes[path.relative_to(root).as_posix()] = file_sha(path)
    return hashes


def inspect_campaign(root):
    """Read-only recovery; report committed units and ambiguities, never resume."""
    root = checked_path(root)
    report = {"status": "NOT_STARTED", "completed": [], "incomplete": [],
              "invalid": [], "resume_authorized": False}
    if not root.exists():
        return report
    report["status"] = "RESERVED_INCOMPLETE"
    try:
        manifest = read_json(root / "input-manifest.json")
        cases = tuple(case_key(case) for case in manifest["planned_cases"])
        if len(set(cases)) != len(cases):
            raise EvidenceError("duplicate planned case")
        for case in cases:
            folder = case_path(root, case)
            receipt = folder / "receipt.json"
            if not receipt.is_file():
                report["incomplete"].append(list(case))
                continue
            value = read_json(receipt)
            if value["status"] != "RAW_DURABLE" or tuple(value["case"]) != case:
                raise EvidenceError("receipt identity mismatch")
            expected_names = {
                "intent.json", "episodes.json", "trajectories.jsonl", "provenance.json",
            }
            if set(value["sha256"]) != expected_names:
                raise EvidenceError("receipt file inventory mismatch")
            if any(checked_path(folder / name).is_symlink() or file_sha(folder / name) != h
                   for name, h in value["sha256"].items()):
                report["invalid"].append(list(case))
            else:
                report["completed"].append(list(case))
        # Also reject unexpected units and symlinks, even while partial.
        for path in root.rglob("*"):
            if path.is_symlink():
                raise EvidenceError("symlink in evidence")
        actual_units = {path.parent for path in (root / "raw").rglob("intent.json")}
        if not actual_units <= {case_path(root, case) for case in cases}:
            raise EvidenceError("unexpected unit directory")
        marker = read_json(root / "execution.json")
        report["status"] = marker["status"]
        if marker["status"] == "COMPLETE":
            if report["invalid"] or report["incomplete"]:
                raise EvidenceError("complete marker with incomplete raw evidence")
            if file_sha(root / "evidence-manifest.json") != marker["evidence_manifest_sha256"]:
                raise EvidenceError("evidence manifest hash mismatch")
            if file_sha(root / "outputs.sha256") != marker["checksums_sha256"]:
                raise EvidenceError("checksum file hash mismatch")
            recorded = read_json(root / "evidence-manifest.json")["file_sha256"]
            actual = inventory(root)
            actual.pop("execution.json")
            actual.pop("outputs.sha256")
            actual.pop("evidence-manifest.json")
            if actual != recorded:
                raise EvidenceError("evidence inventory mismatch")
            expected_lines = {
                **recorded, "evidence-manifest.json": marker["evidence_manifest_sha256"],
            }
            text = "".join(f"{h}  {p}\n" for p, h in sorted(expected_lines.items()))
            if (root / "outputs.sha256").read_text() != text:
                raise EvidenceError("checksum listing mismatch")
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        report["status"] = "INVALID_OR_INTERRUPTED"
        report["invalid"].append(type(exc).__name__)
    return report
