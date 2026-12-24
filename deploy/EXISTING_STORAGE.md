# Existing storage rehearsal (Kali, rootless Podman, Bash)

Run from the checkout as the original rootless Podman user. These steps assume
the local volume driver and the original Linux UID/GID mapping. Use a maintenance
window in which no one can start services using the source volumes. Never use
sudo or archive a mounted, running database. Keep the original credentials and
the version-matched images available privately.

## Inventory and decision gate

    project=security-rl-development
    previous=rlrt_validation_3a4162c3dc660856
    podman pod ps --filter "name=$previous"
    podman ps -a --filter "label=com.docker.compose.project=$previous"
    podman volume ls --filter "label=com.docker.compose.project=$previous"
    podman network ls --filter "label=com.docker.compose.project=$previous"
    podman ps -a --filter "label=com.docker.compose.project=$project"
    podman inspect --format '{{range .Mounts}}{{println .Name .Destination}}{{end}}' security-rl-development_postgres_1
    podman inspect --format '{{.Image}} {{.ImageName}} {{.State.Status}}' security-rl-development_postgres_1
    podman volume inspect --format '{{.Name}} {{.Driver}} {{.Mountpoint}}' "${project}_analytical_pg" "${project}_analytical_neo" "${project}_pgdata"

The saved libpod catalog contained one pod record matching the disposable
project (pod_rlrt_validation_3a4162c3dc660856, zero associated containers), zero named container records and zero volume records. The project
network was absent from the visible Netavark directory. Check the live pod
listing before declaring complete cleanup. Leave the pod intact during the
storage rehearsal. No before/after
hashes exist for the original volumes. The three production volume names denote
different stores. Confirm the analytical pair against the original deployment
inventory, database versions, experiment IDs and selected report IDs. If the
authoritative records are in pgdata, stop and plan a separate lineage review.
Do not substitute it for analytical_pg or combine its contents with Neo4j.

## Offline backup and manifest

Use a private encrypted Linux filesystem with room for uncompressed archives.
In the following Bash block set BACKUP_PARENT to an existing directory outside
the checkout. Run the whole block in one terminal. Set the image IDs from the
actual last writers of the analytical volumes, using deployment records if the
containers no longer exist. A tag currently resolving to a new digest is
insufficient. Verify PostgreSQL major version, extensions and Neo4j edition,
store format and exact release. If provenance is missing, postpone startup.

```bash
set -euo pipefail
umask 077
: "${BACKUP_PARENT:?set to a private encrypted directory}"
: "${PG_IMAGE_ID:?set to the original analytical PostgreSQL image ID}"
: "${NEO_IMAGE_ID:?set to the original analytical Neo4j image ID}"
project=security-rl-development
pg=${project}_analytical_pg
neo=${project}_analytical_neo
pgdir=$(podman volume inspect --format '{{.Mountpoint}}' "$pg")
neodir=$(podman volume inspect --format '{{.Mountpoint}}' "$neo")
for volume in "$pg" "$neo"; do
  active=$(podman ps -q --filter "volume=$volume")
  test -z "$active" || { echo "Active writer on $volume"; exit 1; }
done
# Require evidence of clean shutdown of both last writers. Absence of a
# running container alone does not establish clean shutdown.
podman unshare cat "$pgdir/PG_VERSION"
podman unshare test ! -e "$pgdir/postmaster.pid"
# Run only the matching offline control-data reader, with the source mounted read-only.
state=$(podman run --rm --pull=never --network none --user postgres --env LC_ALL=C \
  --entrypoint pg_controldata -v "$pg:/var/lib/postgresql/data:ro" "$PG_IMAGE_ID" /var/lib/postgresql/data)
grep -Eq '^Database cluster state:[[:space:]]+shut down$' <<< "$state"
# External tablespaces/WAL or external Neo4j transaction storage require a
# wider snapshot. Stop and inventory any such links or nonstandard mounts.
for dir in "$pgdir" "$neodir"; do
  links=$(podman unshare find "$dir" -type l -print -quit)
  test -z "$links" || { echo "Review external links before backup"; exit 1; }
done
df -h "$BACKUP_PARENT" "$pgdir" "$neodir"
size=$(podman unshare du -sb "$pgdir" "$neodir" | awk '{s+=$1} END{printf "%.0f",s}')
# Reserve space for both tar archives, tar headers and allocation differences.
# If the restored pair shares the same filesystem, reserve another full copy.
needed=$((size * 12 / 10 + 1073741824))
free_bytes() { df -B1 --output=avail "$1" | tail -1; }
if [[ $(stat -c %d "$BACKUP_PARENT") == $(stat -c %d "$pgdir") ]]; then
  (( $(free_bytes "$BACKUP_PARENT") > 2 * needed )) || { echo "Insufficient shared space"; exit 1; }
else
  (( $(free_bytes "$BACKUP_PARENT") > needed && $(free_bytes "$pgdir") > needed )) || { echo "Insufficient archive or restore space"; exit 1; }
fi
backup=$(mktemp -d "$BACKUP_PARENT/rlrt-analytical-XXXXXXXX")
for volume in "$pg" "$neo"; do
  dir=$(podman volume inspect --format '{{.Mountpoint}}' "$volume")
  podman unshare tar --acls --xattrs --selinux --numeric-owner -cpf - -C "$dir" . > "$backup/$volume.tar"
  podman unshare tar --acls --xattrs --selinux --numeric-owner --compare -f "$backup/$volume.tar" -C "$dir"
done
podman image inspect --format '{{.Id}} {{.Architecture}} {{.RepoDigests}}' "$PG_IMAGE_ID" "$NEO_IMAGE_ID" > "$backup/images.txt"
podman unshare cat /proc/self/uid_map /proc/self/gid_map > "$backup/user-mapping.txt"
( cd "$backup"; sha256sum -- *.tar images.txt user-mapping.txt > SHA256SUMS; sha256sum -c SHA256SUMS )
printf 'Verified backup directory: %s\n' "$backup"
```

For possible later cross-project adoption, record verified-volumes.json on the original
engine **at backup time**, using the exact command in the “Selecting existing storage”
section of [ANALYTICAL_STARTUP.md](ANALYTICAL_STARTUP.md). Return to the repository
root before running the restore block.

Independently retain the manifest digest and image identities in protected
storage. SHA-256 detects changes relative to that trusted manifest. A hash
alone does not establish a usable restore. Retain the original volumes and
archives through the entire rehearsal.

## Restore and rehearse on copies only

Continue in the same Bash session. Start with the actual existing credentials
exported privately or present in the checkout's private .env. Set the same
approved report selection used by the research installation. Keep secrets out
of command arguments. Confirm the local tags resolve to the recorded original
image IDs before starting the copies. Recheck after Compose starts; do not
pull or upgrade between backup and rehearsal. Choose four unused loopback ports.

```bash
( cd "$backup"; sha256sum -c SHA256SUMS )
test "$(podman image inspect --format '{{.Id}}' docker.io/library/postgres:16-alpine)" = "$(podman image inspect --format '{{.Id}}' "$PG_IMAGE_ID")"
test "$(podman image inspect --format '{{.Id}}' docker.io/library/neo4j:5.26.0-community)" = "$(podman image inspect --format '{{.Id}}' "$NEO_IMAGE_ID")"
rehearsal=rlrt_restore_$(python -c 'import secrets; print(secrets.token_hex(8))')
export RLRT_ANALYTICS_NETWORK=${rehearsal}-internal RLRT_STORAGE_PROJECT=$rehearsal
export ANALYTICS_POSTGRES_PORT=25433 NEO4J_HTTP_PORT=27474 NEO4J_BOLT_PORT=27687 ANALYTICS_API_PORT=28765
for key in analytical_pg analytical_neo; do
  dest=${rehearsal}_${key}
  # Explicitly refuse reuse. No restore path here targets the original project.
  if podman volume exists "$dest"; then echo "Destination exists"; exit 1; fi
  podman volume create --label "com.docker.compose.project=$rehearsal" --label "com.docker.compose.volume=$key" "$dest"
  dir=$(podman volume inspect --format '{{.Mountpoint}}' "$dest")
  test -z "$(podman unshare find "$dir" -mindepth 1 -print -quit)"
  podman unshare tar --acls --xattrs --selinux --numeric-owner --same-owner --same-permissions -xpf "$backup/${project}_${key}.tar" -C "$dir"
  podman unshare tar --acls --xattrs --selinux --numeric-owner --compare -f "$backup/${project}_${key}.tar" -C "$dir"
done
c=(podman compose -p "$rehearsal" --profile analytics -f compose.analytical.yml)
m=(python manage.py --engine podman --project "$rehearsal")
"${c[@]}" up -d --wait --wait-timeout 150 postgres neo4j
# Capture counts plus a fingerprint of record identities before applying DDL.
# Use the same query after migration; also compare known experiment IDs,
# provenance hashes and expected lineage to independent research records.
snapshot() {
  "${c[@]}" exec -T postgres sh -ec 'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -Xw -h postgres -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atv ON_ERROR_STOP=1' <<'SQL'
BEGIN READ ONLY;
SELECT 'experiments',count(*) FROM experiments;
SELECT 'episodes',count(*) FROM episodes;
SELECT 'steps',count(*) FROM steps;
SELECT id,name,config_hash,topology_config_hash,cve_manifest_sha256 FROM experiments ORDER BY id;
COMMIT;
SQL
}
snapshot > "$backup/before.txt"
"${m[@]}" start-analytics
snapshot > "$backup/after.txt"
cmp "$backup/before.txt" "$backup/after.txt"
"${m[@]}" doctor
"${m[@]}" report > "$backup/restored-report.json"
"${c[@]}" run --rm --no-deps -T -v "$PWD/scripts/verify_analytical_lineage.py:/app/verify_lineage.py:ro" analytics-client /app/verify_lineage.py > "$backup/verified-lineage.json"
python - "$backup/verified-lineage.json" <<'PYTHON'
import json, sys
with open(sys.argv[1]) as f:
    result = json.load(f)
if (result.get("status") != "CURRENT" or result.get("exit_code") != 0
        or not result.get("states") or set(result["states"].values()) != {"CURRENT"}):
    raise SystemExit("Restore lacks verified current projections; do not adopt.")
PYTHON
"${m[@]}" stop-analytics
"${m[@]}" start-analytics
"${m[@]}" restart-analytics
"${m[@]}" doctor
snapshot | cmp "$backup/before.txt" -
"${m[@]}" stop-analytics
```

Inspect verifier counts and expected report IDs. Empty data, missing approvals,
stale projections and mismatches require investigation. Do not automatically
rebuild a graph during this check. Compare stored trajectory/report evidence
against the independent expected research inventory. Preserve the rehearsal
volumes for review.

## Activation after review

Keep the legacy project intact. For project-owned verified restores use
security-rl-analytics as the destination project and match its exact volume
names and ownership labels. For a verified existing pair under another owner,
follow the explicit approval procedure in [ANALYTICAL_STARTUP.md](ANALYTICAL_STARTUP.md).
Never use --fresh for adopting or activating historical storage.

### Backup procedure check

An isolated PostgreSQL 17.5 standalone test created a synthetic experiment,
archived the stopped cluster with the documented tar options, verified a SHA-256
manifest, extracted the archive and compared it to the restored directory.
Base and analytical DDL then ran on the restored copy; the synthetic experiment
count remained one. The rehearsal used temporary files and the current user's
numeric ownership. Production UID mappings, PostgreSQL 16 and the Neo4j store
still require the rootless Podman rehearsal above.
