# Held-out v2 commands and execution gates

Status: execution is NOT authorized. These commands describe the additive v2 entry point; the original launcher is preserved. Do not substitute a different output, split, policy set or runtime. The preflight/recovery modes do not load a policy or generate a topology. The actual execution command is conditional on separate approval, preservation commit and confirmed production storage/backup.

## Tests and static checks already performed

Host synthetic suite:

```sh
python3 -B -m pytest -q tests/test_heldout_persistence_v2.py tests/test_supplementary_protocol_v2.py
```

Registered-image synthetic suite (executed with networking disabled and repository read-only):

```sh
podman run --rm --network none --read-only --cap-drop=all \
  --security-opt=no-new-privileges --userns=keep-id --user 1000:1000 \
  --tmpfs /tmp:rw,mode=1777 -e PYTHONDONTWRITEBYTECODE=1 \
  -v "/home/god/Desktop/sem 4/source-code-merge:/audit:ro" -w /audit \
  --entrypoint python b3f6e30427bd549301013f30fc26daf4e19026ab8d596b09a24537e0b2b40d4e \
  -B -m pytest -q -p no:cacheprovider --basetemp=/tmp/readiness-tests \
  tests/test_heldout_persistence_v2.py tests/test_supplementary_protocol_v2.py
```

The same container invocation with `-B -m ruff check --no-cache` and the four new amendment/test paths passed. The host lacks Ruff; the cached image supplies it. The first Ruff command attempted a cache write to the read-only checkout; rerunning with --no-cache resolved that setup error. Initial style findings were corrected only in new amendment files; the final check passed. No frozen source or original launcher was reformatted.

## New preflight — executed safely from the host

```sh
python3 -B "/home/god/Desktop/sem 4/source-code-merge/scripts/evaluate_registered_heldout_persistence_v2.py" \
  --source-root /home/god/.local/state/security-rl-research/worktrees/onprem-generalisation-registered-v1-e4f39c0 \
  --campaign-root "/home/god/Desktop/sem 4/source-code-merge/docs/research_evidence/MASTER_PROJECT_AUDIT/01_REGISTERED_CAMPAIGN/onprem-generalisation-registered" \
  --protocol-file "/home/god/Desktop/sem 4/source-code-merge/configs/experiments/onprem_generalisation_registered_v1.yaml" \
  --verify-only
```

The captured result is PERSISTENCE_V2_PREFLIGHT.json. The new mode does not overwrite the older preflight record. Its INPUT_VERIFIED result is not authorization and does not establish a preservation commit.

## Future production runtime — source-reviewed procedure, not executed

Use the cached exact image, original UID/GID, source/config/checkpoint paths read-only, and private heldout state separately read-write. Prerequisites: the operator has explicitly approved/versioned the exact preservation set, a separate owner-only approval exists outside the checkout, STATE already exists with mode0700 under the operator's ownership, and backups/mount guarantees have been verified. Do not let Podman silently create a missing state directory. Do not create the state/approval merely to try this command.

```sh
cd "/home/god/Desktop/sem 4/source-code-merge"
RESEARCH_ROOT=/home/god/.local/state/security-rl-research
STATE="$RESEARCH_ROOT/heldout"
SCI="$RESEARCH_ROOT/worktrees/onprem-generalisation-registered-v1-e4f39c0"
IMAGE=b3f6e30427bd549301013f30fc26daf4e19026ab8d596b09a24537e0b2b40d4e
# STOP unless the operator-approved private STATE and approval already exist.
test -d "$STATE" || exit 1
test "$(stat -c %a "$STATE")" = 700 || exit 1
test "$(stat -c %u "$STATE")" = "$(id -u)" || exit 1
test -f "$STATE/approval.json" || exit 1
test "$(podman image inspect "$IMAGE" --format '{{.Id}}')" = "$IMAGE" || exit 1
podman run --rm --network none --read-only --cap-drop=all \
  --security-opt=no-new-privileges --userns=keep-id --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:rw,mode=1777 \
  -e HOME=/home/god -e PYTHONDONTWRITEBYTECODE=1 \
  -e XDG_CACHE_HOME=/tmp/cache -e RLREDTEAM_IMAGE_DIGEST="$IMAGE" \
  -v "$PWD:$PWD:ro" -v "$RESEARCH_ROOT:$RESEARCH_ROOT:ro" \
  -v "$STATE:$STATE:rw" -w "$PWD" --entrypoint python "$IMAGE" \
  -B "$PWD/scripts/evaluate_registered_heldout_persistence_v2.py" \
  --source-root "$SCI" \
  --campaign-root "$PWD/docs/research_evidence/MASTER_PROJECT_AUDIT/01_REGISTERED_CAMPAIGN/onprem-generalisation-registered" \
  --protocol-file "$PWD/configs/experiments/onprem_generalisation_registered_v1.yaml" \
  --approval "$STATE/approval.json"
```

The image identity, metadata probe and synthetic container invocation were actually verified. The complete production command above was checked for shell syntax only, not executed, and production state permissions/writability/backup were not altered. Native external path mounts preserve worktree .git references and HOME/output identity. Execution requires a real `operational_commit`, a matching `preservation_manifest_sha256`, matching complete `input_manifest_sha256`, launcher/protocol/seeds, approver and timestamp; no approval file is produced by this phase.

## Read-only recovery command — interface verified, production output not opened

```sh
python3 -B "/home/god/Desktop/sem 4/source-code-merge/scripts/evaluate_registered_heldout_persistence_v2.py" --inspect-output
```

This reports receipts, incomplete cases, invalid data and status; it never resumes. Any interrupted/partial/existing output continues to block execution. Do not delete markers or choose another path to evade the one-shot rule. A later rerun decision is a separate transparent protocol/supervisor action, not something this command authorizes.

## Supplementary execution

No complete matched random/greedy/X70 measurement runner has been implemented or verified. The v2 files finalize definitions and reusable selectors only. No supplementary campaign command is claimed. Approving file preservation does not authorize a baseline, stress, P3/P4b, training ablation, live collection or Digital Twin run.
