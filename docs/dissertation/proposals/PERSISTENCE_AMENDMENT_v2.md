# Operational persistence amendment v2 — proposed release

Original launcher preserved at scripts/evaluate_registered_heldout.py, SHA256 8ece59ad8b319db1cbe303508d190dd227af8fd4deb15d458813f9b307bb21d8. The older external proposal remains unchanged. This is a separate additive implementation, not an applied replacement of that launcher or any scientific source. Patch SHA256: b8d925444b8b7da63bd05569bea892fc41c9b34dfea7de88de602250932dfbf2. Patch reconstruction in an empty temporary directory passed for all four included files; remaining protocol/preservation files must be versioned alongside it before release.

## Scope and scientific behavior

New entry point: scripts/evaluate_registered_heldout_persistence_v2.py. Store: scripts/heldout_evidence_store.py. The candidate delegates original input verification and the existing hash-pinned aggregation procedure, loads only the frozen scientific evaluator, and retains the same policy order, topology order, episode seeds, deterministic setting, CPU loading, no-grad execution, reward/configuration, termination, step limit and outcome definitions.

The only evaluation-call change is one topology/episode per frozen evaluator invocation rather than twenty in one call. The frozen function already constructs a new environment and resets model/environment RNG for each episode. Extra policy/checkpoint digests do not select actions or consume action RNG. Synthetic tests verify ordered dispatch and merged returned records; they do not claim actual frozen-policy inference equivalence from simulated outcomes. No registered environment, model, state, reward, generator, aggregation formula or statistical criterion was edited.

## Durability and atomic publication

The store creates an exclusive campaign directory. Every newly created directory and its parent are fsynced, including raw/policy/topology/episode ancestors. Before inference it durably publishes intent.json. A write uses a same-directory temporary file, flush+file fsync, then an atomic no-overwrite hard-link publication for immutable records, directory fsync, and removal/fsync of only its own successfully published staging link. Errors retain staging evidence; they never clean or reuse an output namespace. Only execution.json is atomically replaced, with a directory fsync. State transitions also have immutable event records.

Returned episode/trajectory/provenance bytes are committed to per-unit files and a checksum receipt before requesting the next episode. RAW_DURABLE means retained returned data, not scientifically valid completion: malformed accounting or policy mutation is preserved and then rejects the campaign. At the end, complete per-unit receipts are reverified; aggregates are published atomically; evidence-manifest.json and outputs.sha256 cover the exact immutable file inventory. The final atomic execution marker anchors both manifests. The manifest/listing exclude their own bytes and the replaceable marker under the explicitly recorded convention, avoiding circular hashes. New/surplus files, corruption, symlinks, uncommitted temporary files and missing units prevent a valid complete verification.

## Recovery and duplicate protection

Recovery is read-only inspection. Completed receipts and hashes remain auditable; an incomplete unit is ambiguous and is never automatically resumed/retried. Exclusive namespace reservation protects concurrent processes; unit-directory reservation protects duplicate dispatch. An interrupted process leaves RUNNING/partial metadata or its prior intent. A reserved-but-empty directory still blocks a second run. Previous complete raw records survive subsequent failure. No marker deletion or namespace replacement is a recovery procedure.

The currently running episode cannot stream internal steps without changing the frozen evaluator API. If a process dies inside that evaluator, its intent survives but unreturned in-memory steps may be unavailable. This is explicit incomplete evidence, not permission to reevaluate that exposed case. There are no success/zero imputations or automatic retries. Any future attempt requires a transparent new supervisory/protocol decision, not reuse of this one-shot namespace.

## Provenance and authorization

Independent checkpoint/config/manifest anchors come from the already verified evidence ledger, with their binding file hash pinned in the candidate. Candidate and helper hashes and the complete preservation inventory enter the verified input manifest. A future approval must bind launcher/protocol/seeds, input_manifest_sha256, preservation_manifest_sha256 and a real operational_commit. The candidate rejects missing or different commit IDs and requires every reviewed operational/protocol byte plus the preservation manifest itself to exist in that actual current commit. This gate is unfulfilled now; no commit or approval was created.

The production entry point has no dependency/seed/output override for test stubs. --verify-only performs no scientific imports or output writes. --inspect-output performs read-only recovery. Actual dependency loading occurs only after separate authorization and registered image/package checks; cached engineering imports outside the frozen checkout are rejected.

## Limits of verification

Synthetic filesystem/fault tests and fresh-process interruption tests passed. A first200-unit synthetic pass exercised real filesystem syncs; the later full-shape test stubs fsync for speed while dedicated durability tests keep real calls. Both host and registered-image tests are engineering fixtures, not experiments. Container tests write to disposable tmpfs. No physical power cut, storage-controller fault or production-state write probe was performed. Operator must confirm POSIX fsync/hard-link/rename guarantees, owner-only persistent storage and verified backup/retention on the actual execution filesystem. Space/mount/backup confirmation and execution permission remain independent gates.
