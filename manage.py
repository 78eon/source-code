"""Manage only the analytical databases and stored experiment reports."""

import argparse
import hashlib
import json
import re
import secrets
import socket
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
DEFAULT_PROJECT = "security-rl-analytics"
STORAGE_KEYS = ("analytical_pg", "analytical_neo")
DATABASES = ["postgres", "neo4j"]
SERVICES = [*DATABASES, "reporting"]


def safe_failure(args, code, stderr):
    # Compose errors can dump expanded configuration or repeat credentials. Only
    # reproduce known diagnostic fragments, never arbitrary provider text.
    if isinstance(stderr, bytes):
        stderr = stderr.decode(errors="replace")
    stderr = (stderr or "").lower()
    detail = "provider detail withheld; inspect local service status"
    for phrase in ("unrecognized arguments", "unknown flag", "unknown shorthand flag",
                   "no such container", "no such volume", "no such file or directory",
                   "permission denied", "read-only file system", "connection refused",
                   "authentication failed", "address already in use", "unhealthy",
                   "required variable", "unknown command"):
        if phrase in stderr:
            detail = phrase
            for flag in ("--wait-timeout", "--wait", "--format", "--quiet", "--all"):
                if flag in stderr and flag in args:
                    detail += " " + flag
                    break
            break
    # The command tail of run/exec can contain SQL, shell or private data.
    command = list(args)
    for verb in ("exec", "run"):
        if verb in command:
            tail = command[command.index(verb) + 1:]
            targets = [word for word in tail if word in (*SERVICES, "analytics-client",
                       "migrate", "verify.py", "pg_dump", "pg_restore", "development-fixture")]
            command = command[:command.index(verb) + 1] + targets + ["…"]
            break
    return f"{' '.join(command)} failed (exit {code}): {detail}"


def run(args, **kwargs):
    check = kwargs.pop("check", True)
    if not kwargs.get("capture_output"):
        kwargs.setdefault("stderr", subprocess.PIPE)
    try:
        result = subprocess.run(args, cwd=ROOT, timeout=kwargs.pop("timeout", 300), **kwargs)
    except subprocess.TimeoutExpired as exc:
        raise ValueError(safe_failure(args, "timeout", exc.stderr)) from None
    if check and result.returncode:
        raise ValueError(safe_failure(args, result.returncode, result.stderr))
    return result


def provider_name(engine):
    output = run([engine, "compose", "version"], capture_output=True, text=True)
    for line in output.stdout.lower().splitlines():
        if line.startswith("podman-compose version"):
            return "podman-compose"
        if line.startswith("docker compose version"):
            return "docker-compose"
    raise ValueError("Unrecognized Compose provider. Check the output of compose version.")


def health(engine, project, service, timeout=10):
    ids = run([engine, "ps", "-a", "-q", "--filter", "label=com.docker.compose.project=" + project,
               "--filter", "label=com.docker.compose.service=" + service],
              capture_output=True, text=True, timeout=timeout).stdout.split()
    if not ids:
        return "missing"
    if len(ids) != 1:
        raise ValueError(f"Ambiguous container identity for {service} in project {project}")
    result = run([engine, "inspect", "--format", "{{json .State}}", ids[0]],
                 capture_output=True, text=True, timeout=timeout)
    state = json.loads(result.stdout)
    if not state.get("Running"):
        return "stopped"
    return (state.get("Health") or state.get("Healthcheck") or {}).get("Status", "unknown")


def check_storage(names, project, fresh):
    expected = {f"{project}_analytical_pg", f"{project}_analytical_neo"}
    present = expected.intersection(names)
    if present == expected or (fresh and not present):
        return
    raise ValueError("Expected both analytical volumes. Check engine, context and project. "
                     "Use --fresh only for an intentional first installation.")


def select_namespace(project, owner):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project) or project == "security-rl-development":
        raise ValueError("Select an analytical project distinct from security-rl-development.")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", owner):
        raise ValueError("Invalid source volume project.")
    # CLI arguments are authoritative, including over inherited shell or .env settings.
    os.environ["COMPOSE_PROJECT_NAME"] = project
    os.environ["RLRT_ANALYTICS_NETWORK"] = project + "-internal"
    os.environ["RLRT_STORAGE_PROJECT"] = owner


def verify_adoption(directory, owner, engine, project):
    if not directory or not owner:
        raise ValueError("Foreign volumes require --adopt-from and --verified-backup together.")
    # The operator supplies this private directory after independently checking the
    # experiment inventory and running the lineage verifier on an isolated restore.
    lineage = json.loads((directory / "verified-lineage.json").read_text())
    if (lineage.get("status") != "CURRENT" or lineage.get("exit_code") != 0
            or not lineage.get("states") or set(lineage["states"].values()) != {"CURRENT"}):
        raise ValueError("Restored-copy lineage verification is missing or incomplete.")
    entries = {}
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        digest, filename = line.split(maxsplit=1)
        if filename in entries:
            raise ValueError("Duplicate entry in private backup manifest.")
        entries[filename] = digest
    for filename in ["verified-volumes.json", "verified-lineage.json", *(f"{owner}_{key}.tar" for key in STORAGE_KEYS)]:
        if not re.fullmatch(r"[a-f0-9]{64}", entries.get(filename, "")):
            raise ValueError(f"Missing backup digest for {filename}")
        with (directory / filename).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != entries[filename]:
                raise ValueError(f"Backup integrity mismatch for {filename}")

    binding = json.loads((directory / "verified-volumes.json").read_text())
    if binding.get("engine") != engine or binding.get("project") != project:
        raise ValueError("Verified volume inventory belongs to another engine or target project.")
    volumes = binding.get("volumes") or {}
    if set(volumes) != {f"{owner}_{key}" for key in STORAGE_KEYS} or not all(volumes.values()):
        raise ValueError("Verified volume inventory does not identify the requested source pair.")
    for name, created in volumes.items():
        raw = run([engine, "volume", "inspect", name], capture_output=True, text=True)
        volume = json.loads(raw.stdout)[0]
        if volume.get("Name") != name or volume.get("CreatedAt") != created:
            raise ValueError(f"Volume identity changed since provenance verification: {name}")


def check_exclusive_use(engine, project, volume, service):
    ids = run([engine, "ps", "-aq", "--filter", "volume=" + volume],
              capture_output=True, text=True).stdout.split()
    for cid in ids:
        labels = json.loads(run([engine, "inspect", "--format", "{{json .Config.Labels}}", cid],
                                capture_output=True, text=True).stdout) or {}
        if (labels.get("com.docker.compose.project") != project
                or labels.get("com.docker.compose.service") != service):
            raise ValueError(f"{volume} is attached to another container ({cid}). Leave it intact.")


def check_database_mounts(engine, project, owner=None):
    for service, key, destination in (("postgres", "analytical_pg", "/var/lib/postgresql/data"),
                                      ("neo4j", "analytical_neo", "/data")):
        containers = run([engine, "ps", "-aq", "--filter", "label=com.docker.compose.project=" + project,
                          "--filter", "label=com.docker.compose.service=" + service],
                         capture_output=True, text=True).stdout.split()
        for cid in containers:
            result = run([engine, "inspect", "--format", "{{json .Mounts}}", cid],
                         capture_output=True, text=True)
            expected = f"{owner or project}_{key}"
            matches = [m for m in json.loads(result.stdout) if m["Destination"] == destination]
            if len(matches) != 1 or matches[0].get("Name") != expected:
                raise ValueError(f"{service} container {cid} does not mount {expected} at "
                                 f"{destination}. Resolve the project/service collision before proceeding.")


def configure_fresh(root):
    path = root / ".env"
    if path.exists():
        return
    required = ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB", "NEO4J_USER", "NEO4J_PASSWORD")
    if any(os.environ.get(key) for key in required):
        return  # Compose validates the operator-supplied environment.
    settings = dict(zip(required, ("rlredteam", secrets.token_hex(32), "rlredteam",
                                   "neo4j", secrets.token_hex(32)), strict=True))
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        for key, value in settings.items():
            print(f"{key}={value}", file=stream)


def check_ports(compose, provider="docker-compose"):
    if provider == "podman-compose":
        try:
            import yaml
        except ImportError:
            raise ValueError("Use the Python environment containing podman-compose and PyYAML.") from None
        rendered = run(compose + ["config"], capture_output=True, text=True).stdout
        try:
            config = yaml.safe_load(rendered)
        except yaml.YAMLError:
            raise ValueError("Could not parse the Compose provider's YAML configuration.") from None
    else:
        config = json.loads(run(compose + ["config", "--format", "json"],
                                capture_output=True, text=True).stdout)
    token = config["services"]["reporting"]["environment"]["SECURITY_RL_API_TOKEN"]
    if not token or len(token) < 32:
        raise ValueError("Reporting API requires a token of at least 32 characters.")
    for service, key in (("postgres", "POSTGRES_PASSWORD"), ("neo4j", "NEO4J_AUTH")):
        value = config["services"][service]["environment"][key]
        if "CHANGE_ME_generate_" in value:
            raise ValueError(f"Replace the example credential for {service} before startup.")
    seen = set()
    for service in SERVICES:
        for port in config["services"][service]["ports"]:
            if isinstance(port, str):
                match = re.fullmatch(r"(127\.0\.0\.1):(\d+):(\d+)(?:/tcp)?", port)
                if not match:
                    raise ValueError(f"Expected a loopback TCP port mapping for {service}")
                host, published, target = match.groups()
            else:
                host, published, target = port["host_ip"], port["published"], port["target"]
            if host != "127.0.0.1":
                raise ValueError(f"Expected a loopback TCP port mapping for {service}")
            address = (host, int(published))
            if address in seen:
                raise ValueError(f"Duplicate published port {address[1]}")
            seen.add(address)
            current = run(compose + ["port", service, str(target)],
                          capture_output=True, text=True, check=False)
            endpoint = current.stdout.strip()
            if provider == "podman-compose" and not current.returncode and endpoint == str(address[1]):
                # podman-compose port omits the host IP and may inspect a stopped container.
                # Check the active project's binding before exempting a port from the bind probe.
                project = compose[compose.index("-p") + 1]
                ids = run([compose[0], "ps", "-q", "--filter", "label=com.docker.compose.project=" + project,
                           "--filter", "label=com.docker.compose.service=" + service],
                          capture_output=True, text=True).stdout.split()
                endpoint = ""
                if len(ids) == 1:
                    binding = run([compose[0], "port", ids[0], f"{target}/tcp"],
                                  capture_output=True, text=True, check=False)
                    if not binding.returncode:
                        endpoint = binding.stdout.strip()
            if endpoint == f"{address[0]}:{address[1]}" and not current.returncode:
                continue
            with socket.socket() as sock:
                try:
                    sock.bind(address)
                except OSError as exc:
                    raise ValueError(f"Cannot bind port {address[1]} for {service}") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["start-analytics", "stop-analytics", "restart-analytics",
                                          "status", "doctor", "logs", "backup", "report"])
    parser.add_argument("--project", default=DEFAULT_PROJECT)
    parser.add_argument("--engine", choices=["docker", "podman"], default="docker")
    parser.add_argument("--fresh", action="store_true", help="allow creation of both database volumes")
    parser.add_argument("--output", type=Path, help="new PostgreSQL archive outside the checkout")
    parser.add_argument("--adopt-from", metavar="OWNER", help="explicitly approve the named existing analytical pair")
    parser.add_argument("--verified-backup", type=Path, help="private backup and restored-copy verification directory")
    args = parser.parse_args()
    owner = args.adopt_from or args.project
    select_namespace(args.project, owner)
    if args.adopt_from or args.verified_backup:
        if args.fresh or owner == args.project:
            parser.error("Adoption requires a different owner and cannot use --fresh")
        verify_adoption(args.verified_backup, args.adopt_from, args.engine, args.project)
    if args.fresh and args.action != "start-analytics":
        parser.error("--fresh is valid only for start-analytics")
    if args.output and args.action != "backup":
        parser.error("--output is valid only for backup")
    if args.action == "backup" and not args.output:
        parser.error("backup requires --output outside the checkout")
    compose = [args.engine, "compose", "-p", args.project, "--profile", "analytics", "-f", "compose.analytical.yml"]
    client = compose + ["run", "--rm", "--no-deps", "-T", "analytics-client"]
    provider = provider_name(args.engine)
    if args.action not in {"status", "logs"}:
        check_database_mounts(args.engine, args.project, owner)
    if args.action not in {"start-analytics", "restart-analytics"}:
        run(compose + ["config", "--quiet"], stdout=subprocess.DEVNULL)
    if args.action in {"start-analytics", "restart-analytics"}:
        names = run([args.engine, "volume", "ls", "--format", "{{.Name}}"],
                    capture_output=True, text=True).stdout.splitlines()
        check_storage(names, owner, args.fresh)
        if args.fresh and f"{owner}_analytical_pg" not in names:
            configure_fresh(ROOT)
        token_path = ROOT / ".analytics-token"
        if not token_path.exists():
            with os.fdopen(os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as token:
                token.write(secrets.token_hex(32))
        os.environ["ANALYTICS_LOCAL_TOKEN"] = token_path.read_text().strip()
        check_ports(compose, provider)
        run(compose + ["build", "analytics-client"], timeout=900)
        if f"{owner}_analytical_pg" not in names:
            for key in STORAGE_KEYS:
                run([args.engine, "volume", "create", "--label", f"com.docker.compose.project={owner}",
                     "--label", f"com.docker.compose.volume={key}", f"{owner}_{key}"])
        for key, service in zip(STORAGE_KEYS, DATABASES, strict=True):
            result = run([args.engine, "volume", "inspect", f"{owner}_{key}"],
                         capture_output=True, text=True)
            labels = json.loads(result.stdout)[0].get("Labels") or {}
            if (labels.get("com.docker.compose.project") != owner
                    or labels.get("com.docker.compose.volume", key) != key):
                raise ValueError(f"Cannot verify ownership of {key}. Inspect the existing "
                                 "engine and volume labels before starting services.")
            check_exclusive_use(args.engine, args.project, f"{owner}_{key}", service)
        if args.action == "restart-analytics":
            run(compose + ["stop", *SERVICES])
        run(compose + ["up", "-d", "--wait", "--wait-timeout", "150", *DATABASES])
        for service in DATABASES:
            if health(args.engine, args.project, service) != "healthy":
                raise ValueError(f"{service} failed authenticated readiness after compose up --wait.")
        run(client + ["scripts/analytical_runtime.py", "migrate"])
        run(client + ["verify.py"])
        run(compose + ["up", "-d", "--build", "--wait", "--wait-timeout", "90", "reporting"], timeout=900)
        run(compose + ["ps"])
    elif args.action == "stop-analytics":
        run(compose + ["stop", *SERVICES])
    elif args.action == "report":
        run(client + ["-m", "rlredteam.storage.postgres_logger"])
    elif args.action == "logs":
        run(compose + ["logs", "--tail", "100", *SERVICES])
    elif args.action == "backup":
        if not args.output or args.output.resolve().is_relative_to(ROOT):
            raise ValueError("Select a new --output file in private storage outside the checkout.")
        # Publish only complete dumps. The exclusive link also prevents accidental overwrite.
        with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as archive:
            temp = Path(archive.name)
        try:
            with temp.open("wb") as stream:
                run(compose + ["exec", "-T", "postgres", "sh", "-ec",
                    'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dump -w -h postgres -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc'],
                    stdout=stream, timeout=3600)
            os.link(temp, args.output)
        finally:
            temp.unlink(missing_ok=True)
    else:
        run(compose + (["ps"] if provider == "podman-compose" else ["ps", "--all", *SERVICES]))
        if args.action == "doctor":
            for service in SERVICES:
                state = health(args.engine, args.project, service)
                print(f"{service}: {state}")
                if state != "healthy":
                    raise ValueError(f"Check {service} connectivity, configured database and credentials.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Interrupted. Inspect status before retrying. Existing volumes are preserved.")
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        # Avoid echoing expanded configuration or captured database responses.
        print(str(exc), file=sys.stderr)
        sys.exit(1)
