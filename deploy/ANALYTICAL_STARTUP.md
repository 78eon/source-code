# Analytical database startup

Use Python 3.11+ and a running engine with Docker Compose v2 or podman-compose 1.6. Run from the repository root.
For an existing Podman installation pass `--engine podman` to every command;
the manager detects the delegated Compose provider from its version output. Docker Desktop and Podman
have separate storage even on the same machine. Select the original engine,
context and project before using an existing database. The manager defaults to
the dedicated project `security-rl-analytics` and internal network
`security-rl-analytics-internal`. Only explicit `--project NAME` selects another
analytical project. Inherited COMPOSE_PROJECT_NAME and RLREDTEAM_NETWORK do not
change these identities. Legacy Make targets and ports retain their defaults.
Both analytical database volumes are external to Compose. Startup refuses
absent or partial storage unless --fresh explicitly requests a new empty pair.

Reuse the original database users, database names and passwords via exported
variables or a protected local .env (see .env.example). Exported variables take
precedence. For a new empty project use `python manage.py start-analytics --fresh`.
If the environment and .env are absent this creates unique local credentials.
Restrict the containing directory and file ACL to your account on Windows.
For valuable existing databases take a verified backup before first migration.

    python manage.py start-analytics
    python manage.py doctor
    python manage.py report
    python manage.py status
    python manage.py logs
    python manage.py stop-analytics
    python manage.py restart-analytics

Startup checks loopback port availability, waits for authenticated queries, runs
the existing additive base and analytical migrations, reads report lineage and
installs the existing graph uniqueness constraints. The existing analyst API starts in reporting-only mode at http://127.0.0.1:8765.
Set ANALYTICS_API_PORT to change the host port. Authenticated requests use
SECURITY_RL_API_TOKEN when configured, or the generated private .analytics-token
file in the checkout. Restrict access to this file. GET /api/health verifies
API liveness and authenticated GET /api/readiness checks evidence availability.
The command-line reporting client runs
on demand and prints the existing experiment summary. Database health indicates
query availability. For evidence approval and graph freshness use the existing
analyst readiness interface described in DEVELOPMENT_RUNBOOK.md. On graph outage,
PostgreSQL reporting remains available. Retry startup after service recovery.
PostgreSQL is authoritative. Projection reconstruction requires an explicit
approved report and matching source lineage. No report selection occurs at startup.

Default analytical published ports are 5432 (PostgreSQL), 7474 (Neo4j HTTP) and 7687
(Bolt). Override ANALYTICS_POSTGRES_PORT, NEO4J_HTTP_PORT and NEO4J_BOLT_PORT as needed.
Container clients use internal names and ports. Native clients must adjust
POSTGRES_HOST and NEO4J_URI for their own endpoint. A port conflict or failed
authentication stops the command. Verify engine/project and credentials before
retrying. Avoid printing rendered Compose configuration because it includes secrets.

## Report the recorded experiment without importing data

From the repository root, display the archived evaluation using standard-library Python:

    python src/rlredteam/application/experiment_01_results.py

With reporting running, the same JSON is available at authenticated
GET /api/research/experiment-01 (default http://127.0.0.1:8765).
Supply the existing reporting token as a Bearer token. The server reads two
read-only files from results/experiment_01: metadata/experiment.json and
summaries/analysis.json. Their SHA-256 checks use canonical LF text from
the tracked evidence at 9e7d633. Missing or changed input produces HTTP 503.
The output retains the original run and database experiment identifiers,
code commit, config/CVE hashes, topology identity and recorded per-run
success rates. The file digest verifies the committed summary source; the
reader does not claim to revalidate the entire trace package at request time.

All 20 checkpoints failed the preregistered stability criterion. The 200
recorded evaluation episodes are provisional pipeline evidence. They do not
establish reward-shaping superiority. This read path requires neither database
credentials on the client nor historical archives, checkpoint files, simulation
or database imports. The separate manage.py report command reads experiments
already persisted in PostgreSQL. Neo4j remains a derived graph.

For deeper offline verification, scripts/generate_attack_path_report.py can
reconstruct the existing Phase 14 report from the recorded trajectories.
Use a new private output path and omit --postgres for file-only verification.
The analytical operator's --source import uses another protocol and population;
do not feed it experiment_01 or relabel this experiment as registered validation.

## Backups and disposable restoration

Use `python manage.py backup --output /private/path/evidence.dump` with a new
filename outside Git on access-controlled, encrypted storage supporting hard links.
This is a PostgreSQL custom archive of the configured database. Preserve role
configuration and credentials separately in private storage. Use pg_restore
with --exit-on-error into a newly created empty disposable database running
the matching major version. Compare experiment counts, selected record hashes,
approvals and report lineage against the source snapshot. Do not target an
existing research database. The manual analytical-storage workflow exercises
a restore on a hosted disposable runner.

For a matching physical backup, quiesce all writers and cleanly stop both
services. Use the container engine's volume backup facility or a read-only
volume mount in a utility container to archive the entire analytical_neo and
analytical_pg volumes, preserving numeric ownership and permissions. Record
the engine, project, image digests and database versions with the backup.
Restart the original project. Rehearse extraction into two newly created
volumes on an isolated engine, using the same versions and original credentials.
Validate authenticated reads and compare projection identities with PostgreSQL.
Do not copy a running database directory. Consult BACKUP_RESTORE.md for the
existing fixture and projection reconstruction procedures.

## Verification limits

Host tests ran on Linux x86_64. Docker Compose v2 and engine socket access
were unavailable in the development sandbox. Hosted AMD64 and ARM64 runs are
defined but pending. Kali AMD64 with rootless Podman passed the operator run
recorded below. Docker, Windows/WSL2, macOS and ARM64 require independent runs.

## Implementation and validation record

The baseline used commit 69eefbc on feature/cross-platform-deployment.
The old Compose checks used pg_isready and an HTTP GET. Neither required a
successful application query. The old operator used a prebuilt local image.
The portable manager builds a small Python client, preserves the Make project
identity, invokes scripts/analytical_runtime.py migrate and delegates schema
creation to storage/postgres_logger.py and storage/analytical_migrations.py.
The migration stores its version and checksum under a PostgreSQL transaction
and advisory lock. The API uses application/data/repository.py connection
settings and api/services.py read-only PostgreSQL connections. Projection
credentials are loaded by Neo4jSettings in storage/neo4j_projection.py.
Graph initialization reuses the existing IF NOT EXISTS constraints. Report
lineage, approvals, episode identifiers and source hashes remain in PostgreSQL.

The baseline command used PYTHONPATH=src and python -m pytest -q -p no:cacheprovider
against test_runtime_readiness, test_evidence_models, test_reporting and
test_evidence_registry. Result: 62 passed, 3 failed. Two probes raised a
PermissionError when sandbox sockets were unavailable. Preflight now records
a failed port check. The other failure was a missing gymnasium import.
The Phase 1 run added test_analytics_management, test_evidence_repository,
test_cvss and test_evidence_postgres. Result: 127 passed, 32 skipped, 1 failed.
The skipped evidence integration tests require an explicitly disposable backend.
An attempted collection of test_postgres_logger, test_analytical_database and
test_neo4j_projection also failed on missing dependencies before test execution.

A separate native PostgreSQL 17.5 check ran initdb in a temporary directory,
applied storage/schema.sql via postgres --single, inserted a synthetic experiment,
reapplied the schema and reopened the database. Both schema executions emitted
zero errors and the matching experiment count after reopening was 1. This tests
base-schema idempotence and persisted rows, independent of network authentication.

The workflow .github/workflows/analytical-storage.yml is manual. On isolated
GitHub runners it exercises authenticated reads, rejected credentials, restart,
graph outage, report access and restoration. Its results are pending. No
existing research service was started or migrated during development.

## Phase 2 release validation from VS Code

Use the terminal in the source-code-merge checkout. These commands accept
Windows, macOS and Linux paths through Python. Use a local engine context so
the service port checks and source bind mounts refer to the same computer.

    git branch --show-current
    python --version
    python manage.py --help
    docker context show
    docker compose version
    docker info
    python deploy/validate_analytics.py --engine docker

For a Podman installation use these checks and the same fixture runner:

    podman info
    podman compose version
    python deploy/validate_analytics.py --engine podman

The native research package requires Python 3.11.x. The management script
uses standard-library Python 3.11+ facilities. For podman-compose use a Python environment with PyYAML to parse rendered
configuration. Both providers use their supported up --wait and --wait-timeout options. The
manager verifies authenticated database health before running migrations. Existing volumes must match both expected names
and the original Compose project label. If an old provider omitted project
labels, stop and inspect the original setup. Do not relabel volumes or use
--fresh to work around an identity mismatch.

The fixture runner selects a random project, separate network and available
loopback ports. It builds from a temporary copy of application source and
catalogues and the two tracked experiment summary inputs used by reporting.
It generates disposable credentials and excludes the local .env, checkpoints,
raw traces and database volumes. It verifies repeated migration and
fixture synchronisation, checks read access, compares restored records and
exercises service outages. The expected final line is:

    PASS: disposable analytical acceptance checks

A nonzero exit means validation failed. Cleanup stops the temporary project
and removes only its named, project-labelled volumes. If interrupted before
cleanup, use the printed rlrt_validation_ project name to identify leftovers:

    docker ps -a --filter label=com.docker.compose.project=PRINTED_PROJECT
    docker volume ls --filter label=com.docker.compose.project=PRINTED_PROJECT
    docker network ls --filter label=com.docker.compose.project=PRINTED_PROJECT

Stop/remove only the listed disposable container IDs, then remove the exact
listed disposable volumes and network with docker volume rm and docker network
rm. Substitute podman for Podman. Never run a global prune. Builds may remain
in the engine cache.

For an existing installation, select its original engine/context and project.
These examples assume Docker and the dedicated analytical project:

    python manage.py status --engine docker --project security-rl-analytics
    python manage.py doctor --engine docker --project security-rl-analytics
    python manage.py logs --engine docker --project security-rl-analytics

Before deploying a migration to important data, obtain and verify a backup
from the running original service. Use a new absolute destination on private
encrypted storage. For example, on Windows replace the example path below
with a new absolute path on an encrypted drive:

    python manage.py backup --engine docker --project security-rl-analytics --output /private/backup/evidence-001.dump

The manager applies the base and analytical DDL in one locked transaction.
A checksum mismatch aborts and rolls back. An existing migration receipt alone
does not prove that every live column and constraint matches expectations.
Rehearse startup against a disposable restore of the intended schema version
before applying it to important databases. A snapshot of the Neo4j data volume
requires a clean shutdown as described above. Keep reports, source lineage and
graph projection identifiers together for post-restore comparison.

For a failed startup inspect status, doctor and logs before retrying
start-analytics. If the port is occupied, change only the published port or
stop the conflicting application. A missing volume or bad password calls for
checking engine, context, project and original credentials. API liveness and
database health alone cannot verify graph freshness. Use authenticated
/api/readiness for the selected approved report.

To inspect image platform lists independently on a networked Docker client:

    docker buildx imagetools inspect postgres:16-alpine
    docker buildx imagetools inspect neo4j:5.26.0-community
    docker buildx imagetools inspect python:3.11-slim

The Phase 2 Linux x86_64 run used Python 3.14.10 for host checks. The original
regression selection passed (128 passed, 32 skipped); the final expanded
selection passed (136 passed, 51 skipped). Skips were gated database tests.
A PostgreSQL 17.5 standalone backend applied the base schema twice, retained
a synthetic experiment, then applied analytical DDL and queried lineage.
No TCP authentication, Bolt session, container lifecycle, API transport or
archive restore ran here. The default Docker socket was absent, socket creation
failed with EPERM, Docker Compose was missing, and Podman could not initialize
its read-only runtime directory. Exact registry manifests could not be read.
The subsequent operator run verified the earlier deployment on Kali AMD64 with Podman. Docker,
Linux ARM64, Windows/WSL2 and both macOS architectures remain pending. The hosted workflow is manual and has not been triggered.

## Operator acceptance and existing-installation decision

The operator ran the disposable acceptance command successfully on Kali Linux
AMD64, Python 3.14.10, rootless Podman 5.8.10, podman-compose 1.6.0:

    Disposable project rlrt_validation_3a4162c3dc660856 on podman
    Disposable dump SHA-256 d59f5a43f48268572754658cc717c1fca7a97bce2b083a9eeaeef1087225aa5e
    PASS: disposable analytical acceptance checks

This verifies end-to-end behavior for that combination, including authenticated
database readiness, report access, backup/restore, outages and restart using
synthetic records. The digest identifies only that disposable dump. Docker,
Windows/WSL2, macOS Intel/ARM64 and Linux ARM64 deployment remain unverified.
The subsequently added mount-collision guard passed host regression tests;
the final candidate’s operator acceptance is recorded below.

**Earlier mount audit (before the operator’s successful deployment).** Saved local Podman container
metadata records security-rl-development_postgres_1 mounting
security-rl-development_pgdata at /var/lib/postgresql/data. The analytical
Compose file instead requests security-rl-development_analytical_pg there.
Both analytical volume directories exist. Their existence does not identify
which PostgreSQL database contains the intended report lineage. Do not rename
or remove the legacy container to force startup. See [the offline rehearsal](EXISTING_STORAGE.md).

## Final review: existing installation on Kali AMD64

The operator subsequently ran start-analytics, status, doctor, restart-analytics
and stop-analytics successfully with `--engine podman` on the existing
installation. PostgreSQL (5432), Neo4j HTTP (7474), Bolt (7687) and the reporting
API (8765) were bound to 127.0.0.1. All three services were healthy and the
migration command emitted `{"status":"MIGRATED","scientific_writes":false}`.
The operator left the services stopped. This is an existing-installation
runtime result in addition to the disposable acceptance result. The migration
message is an application status, not a row-count or provenance attestation.

* **Native client configuration.** This checkout's private .env specifies
  POSTGRES_PORT=5432. Legacy native defaults use 5433. The dedicated analytical publisher defaults to 5432. Native
  ConnectionSettings.from_env() and postgres_logger.connection_string() also
  fall back to 5433. A host process that does not load the private settings
  must set POSTGRES_PORT=5432 for this installation. The analytical preflight now probes ANALYTICS_POSTGRES_PORT. Internal clients use postgres:5432.
* **Repeated builds.** Both start and restart call `compose build analytics-client`
  and `compose up --build … reporting`. Reporting extends the client build
  definition. Cached layers can avoid reinstalling dependencies, but both
  build invocations still occur. Minimal follow-up: use one project-scoped
  image tag for the two services, build it once per start or restart, and
  launch reporting from that same image without a second forced build.
  Retain the first build so changes to the Dockerfile, dependencies and
  verify.py take effect. Test a clean cache and a changed build input before
  adopting this optimization. The validated startup path is unchanged.
* **Repeated -1 lines.** The installed podman-compose 1.6.0 implementation
  calls podman wait --condition=running or --condition=healthy with --ignore.
  The installed podman-wait(1) manual documents -1 output for those conditions
  and for missing containers under --ignore. With successful command exit
  and all three service health checks passing, these lines are expected wait
  output. A -1 on its own cannot establish service health.
* **Backup status.** No pre-migration archive and manifest for this specific
  pair were identified in the accessible checkout or the bounded local backup
  search. This leaves pre-migration backup status unknown. The disposable
  dump digest identifies a synthetic database only. Take a current cold backup
  using [the existing-storage procedure](EXISTING_STORAGE.md), after confirming
  the actual mounts and image identities on the operator machine. Mark it as
  post-migration. At review time /home had 27 GiB available; measure source
  size and destination headroom again before writing.

### Close the remaining evidence checks

While services are stopped, inspect the live engine catalog on the operator
machine. These commands only read metadata. Use the exact project selected
by the historical invocation (then security-rl-development).
The earlier reviewer-side catalog snapshot still names a PostgreSQL container
mounted on security-rl-development_pgdata and cannot confirm the operator's
final mappings. Do not infer which store contains the intended records from
the exposed port, health status or a matching volume name.

```bash
set -euo pipefail
project=${COMPOSE_PROJECT_NAME:-security-rl-development}
for service in postgres neo4j; do
  ids=$(podman ps -aq --filter "label=com.docker.compose.project=$project" \
                      --filter "label=com.docker.compose.service=$service")
  test "$(printf '%s\n' "$ids" | grep -c .)" = 1
  podman inspect --format '{{.Name}} {{.Image}} {{.State.Status}} {{range .Mounts}}{{println .Name .Destination}}{{end}}' "$ids"
done
```

Expected data destinations are /var/lib/postgresql/data for the PostgreSQL
analytical volume and /data for the Neo4j analytical volume. If the mapping
differs, record it and reconcile the deployment inventory before backup.
For live data verification, use the restored, isolated pair from
EXISTING_STORAGE.md or the next already-running approved maintenance session.
Do not invoke start-analytics merely to inspect a stopped original; it runs
migration code. The following reads do not initialize schemas or rebuild graphs.
Set project to the rehearsal project if querying restored copies.

```bash
c=(podman compose -p "$project" --profile analytics -f compose.analytical.yml)
"${c[@]}" exec -T postgres sh -ec 'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -Xw -h postgres -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1' <<'SQL'
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '60s';
SELECT (SELECT count(*) FROM experiments) AS experiments,
       (SELECT count(*) FROM episodes) AS episodes,
       (SELECT count(*) FROM steps) AS steps,
       (SELECT count(*) FROM analytical_report_lineage) AS report_lineage;
SELECT version, checksum FROM analytical_schema_migrations ORDER BY version;
SELECT count(*) AS orphan_episodes FROM episodes e
  LEFT JOIN experiments x ON x.id=e.experiment_id WHERE x.id IS NULL;
SELECT count(*) AS orphan_steps FROM steps s
  LEFT JOIN episodes e ON e.id=s.episode_id WHERE e.id IS NULL;
COMMIT;
SQL
"${c[@]}" run --rm --no-deps -T \
  -v "$PWD/scripts/verify_analytical_lineage.py:/app/verify_lineage.py:ro" \
  analytics-client /app/verify_lineage.py
```

Compare the counts, selected report IDs and provenance hashes with an
independent research inventory or trusted pre-migration backup. Expected
orphan counts are zero. Keep private verification output outside Git.
The bounded lineage verifier compares stored report/graph identities, expected
projection hashes, counts and approval references. A missing or inconsistent
result is a finding to investigate; never regenerate evidence to obtain a pass.

### Remaining release matrix

Kali AMD64 with rootless Podman 5.8.10 and podman-compose 1.6.0 is verified
for both disposable and operator-reported existing-installation startup.
On each remaining target run the same disposable acceptance script and retain
engine/provider versions, architecture, digest, command exit and cleanup
inventory. Run Docker Engine Linux AMD64 first, then Linux ARM64 natively,
Docker Desktop on Windows/WSL2, macOS Intel and macOS Apple Silicon. For
Desktop also verify host loopback reachability and bind-mount permissions
from the host terminal. A successful image build covers neither runtime nor
host filesystem behavior. The prepared GitHub workflow is manual.

## Selecting existing storage after namespace separation

Default names are security-rl-analytics_analytical_pg and
security-rl-analytics_analytical_neo. Missing volumes are an error. For a
disposable new installation only, --fresh creates an explicitly labelled
pair; a partial pair requires inspection. For important databases, prefer
restored and verified copies owned by the dedicated project.

Direct adoption is limited to a matched OWNER_analytical_pg and
OWNER_analytical_neo pair. Arbitrary pgdata names, mixed owners and volumes
attached to another project's containers (including stopped containers) are
ineligible. Keep the old stack intact and use separate verified copies if
these requirements are unmet. Do not relabel or detach historical storage
to force acceptance.

The operator must verify the experiment inventory against frozen records and
run verify_analytical_lineage.py on an isolated restore of that exact backup.
Save its JSON output as verified-lineage.json next to the two tar archives.
At backup time, on the original engine, record the volume identities in the
private backup directory. Fill in the verified source project, actual engine
and intended target. Do not generate this record retroactively for a backup
whose source is unknown.

```bash
cd "$backup"
python - OWNER podman security-rl-analytics <<'PYTHON'
import json, pathlib, subprocess, sys
owner, engine, project = sys.argv[1:]
names = [owner + "_analytical_pg", owner + "_analytical_neo"]
rows = json.loads(subprocess.check_output([engine, "volume", "inspect", *names]))
volumes = {row["Name"]: row["CreatedAt"] for row in rows}
assert set(volumes) == set(names) and all(volumes.values())
with pathlib.Path("verified-volumes.json").open("x") as f:
    json.dump({"engine": engine, "project": project, "volumes": volumes}, f)
PYTHON
```

After verifying the restore and lineage, extend the trusted manifest once:

    cd "$backup"
    sha256sum -c SHA256SUMS
    sha256sum verified-volumes.json verified-lineage.json >> SHA256SUMS
    sha256sum -c SHA256SUMS

Retain an independent copy of the manifest digest and record the engine,
volume identities, cutoff time and restore check. Ensure no writer has changed
the source since that backup. A hash comparison does not establish that the
live volume is still identical to its offline backup.

From the repository, only after explicit approval to activate and migrate:

    python manage.py start-analytics --engine podman --adopt-from OWNER --verified-backup /private/verified-backup

Substitute the verified owner, never a guessed volume name. Repeat those two
storage flags for subsequent commands targeting adopted storage. Supplying
--adopt-from is the operator's explicit approval for that command; there is
no environment-based approval or automatic adoption. The manager verifies
the archive digests and CURRENT restored-copy result before dispatch, keeps
the source ownership labels, checks attachments, then validates destination
mounts. No records or volumes are copied. Keep start/restart serialized with
other administrators' storage operations.

Use the manager, including for first startup. Make services-up/down target the
dedicated namespace. Do not use direct compose up to adopt storage or bypass
the manager's guards.

## Release freeze: dedicated namespace accepted

The operator ran the namespace-separated revision on Kali Linux AMD64 with
rootless Podman 5.8.10 and podman-compose 1.6.0:

    Disposable project rlrt_validation_cd8361c9d75d8871 on podman
    Disposable dump SHA-256 be4e4af0dd940e89766ef96d6eea80f0b1d3a441059259c8c233d7690ba1d8e6
    PASS: disposable analytical acceptance checks

Immediately before and after the run, the operator observed the same healthy
legacy container, bce0cb103f8d (security-rl-development_postgres_1),
postgres:16-alpine, host port 5433, with uninterrupted uptime. The dump digest
identifies the synthetic acceptance archive only.

A subsequent read-only review of saved Podman metadata found zero containers
and zero volumes for this disposable project. Neither its volume directories
nor its network appeared in the storage directory listings. One pod record,
pod_rlrt_validation_cd8361c9d75d8871, remained with zero associated containers.
No cleanup was performed during the freeze. The sandbox could not query the live
engine. On the operator machine, these read-only checks confirm the live state:

    project=rlrt_validation_cd8361c9d75d8871
    podman ps -a --filter "label=com.docker.compose.project=$project"
    podman volume ls --filter "label=com.docker.compose.project=$project"
    podman network ls --filter "label=com.docker.compose.project=$project"
    podman pod ps --filter "name=$project"

Freeze scope is the analytical implementation. Historical storage activation
remains a separate operator decision following the offline backup, restore
and provenance checks in [EXISTING_STORAGE.md](EXISTING_STORAGE.md).
Docker, Windows/WSL2, macOS Intel, macOS Apple Silicon and Linux ARM64 still
require native disposable acceptance runs.
