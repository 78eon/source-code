# RLRedTeam (Security-RL)

Reinforcement-learning research in synthetic enterprise environments, with an analyst workspace for inspecting observations, evidence, graphs and recorded decisions.

This README describes the **active development checkout**. The registered research campaign, later engineering simulations and optional controlled collector have separate configurations and authorization boundaries. Private checkpoints, credentials and complete research evidence are not required to be published with the source code.

[Features](#features-and-boundaries) · [Development setup](#development-setup-linux) · [Configured workspace](#configured-workspace-api) · [Research status](#research-status) · [Platforms](#platform-support) · [Verification](#verification-and-troubleshooting)

## Features and boundaries

| Area | Implemented functionality | Requirement / boundary |
|---|---|---|
| Analyst interface | React/TypeScript views for assets, vulnerabilities, evidence, graphs and reports; Tauri desktop shell | Data availability depends on configured sources and approvals |
| Basic API | Token-authenticated analyst endpoints, readiness, recorded research results and trajectories | `make api-dev`; loopback only; no automatic research execution |
| Configured workspace | Explicit workspace factory, private configuration, observation/evidence processing and persistent operational state | `make api-workspace-dev`; full offline processing requires typed scope/authorization records and knowledge snapshots |
| Manual XML input | Parsing and validation of operator-supplied Nmap XML, with scope and provenance checks | Importing an existing file does not run Nmap; configured backend authorization is still required |
| Canonical pipeline | Observation → evidence → reconciliation → digital twin → graph → vulnerability correlation → path candidates/scoring | Missing evidence remains unknown; synthetic severity is not real exploitation probability |
| PostgreSQL / Neo4j | Canonical persisted evidence and derived graph projections | Explicit migrations/imports; a running database does not imply populated or approved evidence |
| Engineering simulations | Scenario wizard, bounded synthetic runs, saved decisions, playback and report export | Separate engineering reasoner/runtime; these are not evaluations of frozen registered PPO policies |
| Registered research | Frozen MaskablePPO campaign, provenance, validation summaries and archived trajectory inspection | Preserved scientific source/configuration; new evaluations require their own approvals |
| Controlled collection | Separate optional collector image and scoped collection/preflight code | Disabled by default; requires an isolated namespace, explicit scope, budgets and operator approval |

These are source-level capabilities, not a claim that every deployment or operating system has been tested. Engineering verification does not establish empirical policy superiority or defensive effectiveness.

## Architecture

```text
Synthetic research environment          Operator-supplied observations
            │                                      │
  observation + action mask                  validation + provenance
            │                                      │
    frozen MaskablePPO                       canonical evidence
            │                                      │
 recorded episodes/trajectories       PostgreSQL → derived twin/graph/correlation
            │                                      │
            └────────────── analyst API ────────────┘
                                  │
                        React / Tauri workspace
```

The registered campaign uses the enterprise simulation and **MaskablePPO**. NASim reward studies and CyberBattleSim/CybORG adapters are separate historical or supplementary research paths; they are not interchangeable implementations of the registered experiment. MITRE mappings provide semantic context, not evidence that a technique was executed on real infrastructure.

## Development setup (Linux)

The current supported container workflow uses **rootless Podman**, a working `podman compose` provider, GNU Make and host Python for launcher/preflight scripts. The application dependency definition requires **Python 3.11 (`>=3.11,<3.12`)** inside its runtime. Frontend dependencies are locked in `desktop/package-lock.json`; the desktop builder supplies Node and Rust dependencies.

Use a fresh **engineering checkout and development database project**, separate from frozen research execution environments. Image builds install dependencies and need registry/package access; subsequent runtime checks do not automatically authorize collection or experiments.

### 1. Obtain the development code

```bash
git clone https://github.com/78eon/source-code.git
cd source-code
make help
```

The commands below require a checkout containing the documented Make targets. A public clone does not include private operator configuration or every local research artifact. Do not replace a frozen execution checkout or image to follow development instructions.

### 2. Supply disposable development credentials

The following examples use Bash. Supply passwords and a random API token through your secret manager or private prompts, not committed files. Use the same exported environment in the terminals that start the services and API.

```bash
export COMPOSE_PROJECT_NAME=security-rl-development
export RLREDTEAM_NETWORK=security-rl-development-internal
export POSTGRES_USER=rlrt_dev
export POSTGRES_DB=rlrt_dev
export POSTGRES_HOST=127.0.0.1
export POSTGRES_PORT=5433
export NEO4J_USER=neo4j
export NEO4J_URI=bolt://127.0.0.1:7687

read -r -s -p 'Development PostgreSQL password: ' POSTGRES_PASSWORD
printf '\n'
export POSTGRES_PASSWORD
read -r -s -p 'Development Neo4j password: ' NEO4J_PASSWORD
printf '\n'
export NEO4J_PASSWORD
read -r -s -p 'API token (32+ random characters): ' SECURITY_RL_API_TOKEN
printf '\n'
export SECURITY_RL_API_TOKEN
```

Choose a **new** Compose project/network name for a separate deployment. Reusing a project can select existing database volumes; changing a password variable does not reset an initialized database password. Keep real secrets out of shell tracing, screenshots, logs and Git. The engineering `services-*` targets use `compose.analytical.yml` with `--env-file /dev/null`; the configured workspace launcher also does not source `.env`. Legacy research targets have different environment handling.

### 3. Build the images and start engineering services

For a fresh development host, the API image needs the base image tag referenced by `Containerfile.api`:

```bash
podman build -t localhost/sourcecode_app:latest -f Dockerfile .
make api-image
make services-up
make migrate
```

The build creates an image; it does not train a policy. `services-up` starts PostgreSQL and Neo4j with project-scoped volumes and waits for health. `migrate` explicitly initializes/migrates the **development analytical store**. Use `migrate-workspace` instead when preparing the configured offline workspace's additional schemas. Review migrations and back up existing important databases before applying them.

| Endpoint | Default local address |
|---|---|
| PostgreSQL, host-facing | `127.0.0.1:5433` |
| Neo4j HTTP | `http://127.0.0.1:7474` |
| Neo4j Bolt | `bolt://127.0.0.1:7687` |
| Separate development API | `http://127.0.0.1:8765` |
| Browser development UI | `http://127.0.0.1:1420` |

### 4. Start the basic analyst API

```bash
make api-dev
```

Run it in the foreground and stop it with Ctrl-C. It binds to loopback and forwards credentials by environment variable name. Start **one API target at a time** on the default API port.

In another terminal:

```bash
curl --fail http://127.0.0.1:8765/api/health
```

`/api/health` is an unauthenticated **liveness** endpoint. Its `DEGRADED` response alone does not diagnose a database failure: source readiness is checked separately. `/api/readiness` and protected data routes require `Authorization: Bearer <your-token>`. An empty migrated store is valid and is not evidence that a pipeline/import has completed.

### 5. Open the interface

Install frontend dependencies inside the desktop builder:

```bash
make desktop-install
```

For a **browser-only** development UI, run the existing Vite script in that builder, publishing only a loopback host port:

```bash
podman run --rm --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1:1420:1420 \
  --volume "$PWD/desktop:/app/desktop:rw" \
  --workdir /app/desktop \
  localhost/security-rl-desktop-builder:dev \
  npm run dev -- --host 0.0.0.0
```

Open `http://127.0.0.1:1420` and configure the API connection/token in the interface. Binding Vite to all interfaces **inside its container** is paired with the explicit loopback-only host publication above. The source mount is writable for frontend build/cache files.

For the **native Linux development application**, use:

```bash
make desktop-dev
```

This requires the graphical session's `DISPLAY`, `XAUTHORITY`, session D-Bus socket and unlocked credential store. It starts its own owned backend on an ephemeral loopback port; it is distinct from browser mode's separate `api-dev` process. See [desktop development and packaging](desktop/README.md) for display/keyring requirements and Linux package commands.

In the engineering workspace, **Example Scenarios / New Simulation → Review → Create → Run → Saved Simulations** uses its separately enabled engineering state. Browser API startup alone does not enable that stateful service; an unavailable engineering-simulation runtime returns an explicit error. Archived research trajectories are read-only evidence, not weights attached to a new wizard scenario.

### 6. Stop development services

```bash
make services-down
```

This stops the selected engineering services and preserves their named volumes. It does not remove research evidence or reset databases.

## Configured workspace API

Use this target when working with canonical observations/evidence instead of only the basic analyst API. It explicitly launches:

```text
rlredteam.api.workspace_runtime:create_configured_app --factory
```

Required inputs:

| Variable | Requirement |
|---|---|
| `SECURITY_RL_API_TOKEN` | Private token, at least 32 characters |
| `SECURITY_RL_WORKSPACE_CONFIG` | Absolute path to an operator-owned JSON file, mode `0600` |
| `SECURITY_RL_WORKSPACE_STATE_DIRECTORY` | Absolute existing writable directory outside Git, mode `0700` |

Configuration and state directories must be separate, owned by the operator and outside the checkout. Referenced scope, authorization and snapshot files must be private files inside the configuration directory. Symlinks and unsupported mount paths are rejected.

A minimal, **unconfigured** workspace is useful for checking startup/authentication. With the development environment above, choose fresh paths and create a new file without overwriting existing configuration:

```bash
export SECURITY_RL_WORKSPACE_CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/rlredteam-dev/workspace.json"
export SECURITY_RL_WORKSPACE_STATE_DIRECTORY="${XDG_STATE_HOME:-$HOME/.local/state}/rlredteam-dev"
umask 077
python3 - <<'PY'
import json
import os
from pathlib import Path
config = Path(os.environ['SECURITY_RL_WORKSPACE_CONFIG'])
state = Path(os.environ['SECURITY_RL_WORKSPACE_STATE_DIRECTORY'])
config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
state.mkdir(mode=0o700, parents=True, exist_ok=True)
with config.open('x') as stream:
    json.dump({'version': 1}, stream)
config.chmod(0o600)
PY
make api-workspace-dev
```

This mounts source/catalogues/configuration read-only, the explicit state directory read-write, and uses a read-only container root, dropped capabilities, `no-new-privileges` and explicit UID/GID mapping. It does not start databases, migrate, import data or grant authorization.

To enable the **offline XML-to-evidence pipeline**, first run `make migrate-workspace` against the disposable development database. Supply typed scope/authorization records, a supported vulnerability snapshot, the matching `state_directory`, and `offline_processing_enabled: true` in the private JSON. Optional ATT&CK snapshots and Neo4j projection require their corresponding configuration. The minimal JSON above deliberately does not enable this pipeline. The accepted schema and validation are in [workspace_runtime.py](src/rlredteam/api/workspace_runtime.py).

Keep `collection_budget` absent for default-off collection. The basic API image has no Nmap; the separate collector image and `api-live-lab` are explicit opt-in engineering paths with additional namespace, scope, authorization, budget and approval prerequisites. No collection or VirtualBox contact is part of this quick start. A private target or newly discovered route is never automatically authorized.

## API surface

All routes below except health require the bearer token. The application disables generated Swagger/OpenAPI pages; inspect the route modules for request models and validation rules.

| Route | Function |
|---|---|
| `GET /api/health` | API liveness only |
| `GET /api/readiness` | Configured source readiness |
| `GET /api/assets`, `/api/findings`, `/api/reports` | Selected persisted analyst evidence |
| `GET /api/graph/topology`, `/api/attack-paths` | Derived graph and attack-path views |
| `GET /api/digital-twin/summary`, `/api/digital-twin/entities` | Evidence-backed twin views |
| `GET /api/research/registered-results` | Read archived registered results; does not evaluate a policy |
| `GET /api/workspace/jobs` | Inspect configured assessment jobs |
| `POST /api/workspace/jobs/offline` | Submit an offline assessment when the configured runner and backend authorizations are enabled |
| `GET /api/engineering-simulations/status` | Inspect availability of the separate engineering simulation runtime |

The offline-job endpoint is an explicit state-changing operation, not a readiness probe. Unconfigured services can return unavailable/disabled responses; an endpoint's existence is not authorization to execute a job.

## Research status

The governing campaign is [`onprem-generalisation-registered-v1`](configs/experiments/onprem_generalisation_registered_v1.yaml), using MaskablePPO and `enterprise-native-state-change-v1` rewards. Its original configuration, terminal policies and recorded results are frozen.

| Existing evidence | Recorded finding |
|---|---|
| Independent trained policies | 10, seeds 42–51; 1,000,192 timesteps each |
| Topology populations | Training 1–60; validation 1001–1020; held-out 16001–16020 |
| Validation | 200/200 successful policy/topology observations; these are not 200 independent trained policies |
| Validation duration | 16,888 environment steps; mean 84.44 steps |
| Registered convergence | Composite 0/10 and reward-rise 0/10; stability and absence of late collapse 10/10 |
| Retrospective log analysis | 141,406 completed records; ten incomplete prefixes excluded |
| Retrospective duration change | Mean policy reduction 12.4603 steps (95% CI 9.4430–15.1584); mean policy-specific reduction 14.8603% (11.4874%–17.7279%) |
| Outstanding evaluations | Registered held-out, matched random/greedy, untrained-policy comparison and X70 remain unexecuted in the verified local record |

The reward/length and discounting investigations are complete **existing-data analyses**, not new campaign results or replacement convergence criteria. Shorter training episodes do not establish maintained objective success: training success labels were not retained. Cumulative return is not path optimality, and synthetic CVSS severity is not a real exploitation probability.

Operator consent for held-out/random/greedy is recorded separately from executable approvals. The institutional-storage disposition remains unresolved; consent, source publication and verified local backups do not establish institutional permission. No README command grants research execution approval. Keep a registered one-shot output namespace absent until its preserved launcher reserves it.

Research inspection requires a separately supplied canonical evidence archive where applicable; absent private evidence should be reported as unavailable, not regenerated. Do not run legacy training/rollout/confirmatory targets as a general application smoke test. Historical NASim/reward studies, the registered enterprise campaign and post-registration engineering/supplementary work retain separate claims and provenance.

## Platform support

| Platform | Current position |
|---|---|
| Linux | Existing rootless Podman development workflow; native desktop depends on Linux display/session/keyring services |
| Windows | Native support is not established; current UID/GID, POSIX permissions, shell and host-network assumptions require platform work and testing |
| macOS | Native support is not established; Linux desktop/keyring/container-network assumptions require platform work and testing |

React, Python and Tauri components do not by themselves establish end-to-end portability. The existing packaging workflow produces a Linux Debian package. Windows/macOS installers and validated equivalent startup procedures are future engineering work; frozen scientific execution is not silently moved to another platform.

## Verification and troubleshooting

The commands here are source-checked documentation; this README update did not start services or run tests. Supported verification entry points include:

| Command | Purpose |
|---|---|
| `make preflight` | Read-only configuration/tool/network/port checks; may report blocked before first startup |
| `make desktop-doctor` | Registered-boundary check plus analytical-store readiness; requires the expected private evidence when checking that boundary |
| `make test-analytical` | Disposable engineering database/API integration workflow |
| `make desktop-check` | Frontend typecheck/tests/build and Rust checks in the desktop builder |
| `make desktop-engineering-check` | Engineering interface workflow using the existing builder |

Fixtures and tests verify contracts; they are not proof an experimental campaign ran. Test databases must use disposable credentials and their own project/resources. Avoid broad legacy research test/rollout targets unless their scope is explicitly intended.

- **Image not found:** build the base tag before `api-image`; the configured launcher uses `--pull never`.
- **401 / token not configured:** supply the same private 32+ character token to API and client.
- **Workspace launch blocked:** check ownership/modes, absolute paths, external writable state and referenced-file locations. Private contents are intentionally not printed.
- **Database empty / report not visible:** check migrations, explicit imports and approval/report selection. Startup never creates research evidence automatically.
- **Ports occupied:** stop the duplicate local service or select supported operator configuration; do not broaden network exposure.
- **Desktop display/keyring error:** use the documented Linux session setup; browser mode does not require native display forwarding.

## Source map and further documentation

| Path | Role |
|---|---|
| [Makefile](Makefile) | Supported engineering, desktop and explicit research targets |
| [desktop/README.md](desktop/README.md) | Native desktop, credentials, packaging and data boundaries |
| [src/rlredteam/enterprise/](src/rlredteam/enterprise/) | Enterprise simulation and registered research contracts |
| [src/rlredteam/api/](src/rlredteam/api/) | Analyst API and configured workspace factory |
| [src/rlredteam/observation/](src/rlredteam/observation/) | Observation validation, scope and controlled collection |
| [src/rlredteam/storage/](src/rlredteam/storage/) | Migrations, canonical persistence and graph projection |
| [scripts/workspace_api_launcher.py](scripts/workspace_api_launcher.py) | Private configuration/state launcher |
| [tests/test_workspace_launcher.py](tests/test_workspace_launcher.py) | Launcher security/mount/factory contracts |
| [tests/test_workspace_runtime.py](tests/test_workspace_runtime.py) | Configured-runtime checks |

Full local research audits, closure reports, manifests and private operator configuration may not exist in a public clone. Use the supplied evidence package for dissertation-specific sources; do not replace missing artifacts with invented results. This project is intended for authorized research and controlled engineering use, not unrestricted compromise or production penetration testing.
