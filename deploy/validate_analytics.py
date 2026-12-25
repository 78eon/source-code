"""Run the analytical acceptance checks on fresh disposable storage only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


def cleanup(engine, project, run):
    # A provider's "down" may try to stop services that were never created.
    # Enumerate only actual resources belonging to this random validation project.
    label = "label=com.docker.compose.project=" + project
    for cid in run([engine, "ps", "-aq", "--filter", label]).splitlines():
        run([engine, "rm", "-f", cid])
    for volume in run([engine, "volume", "ls", "--filter", label, "--format", "{{.Name}}"]).splitlines():
        if volume in {project + "_analytical_pg", project + "_analytical_neo", project + "_analytical_runtime"}:
            run([engine, "volume", "rm", volume])
    network = project + "-internal"
    if network in run([engine, "network", "ls", "--filter", label, "--format", "{{.Name}}"]).splitlines():
        run([engine, "network", "rm", network])


def validate(engine, work):
    project = "rlrt_validation_" + secrets.token_hex(8)
    env = dict(os.environ)
    for key in list(env):
        if key.startswith(("COMPOSE_", "POSTGRES_", "NEO4J_", "SECURITY_RL_", "ANALYTICS_")):
            del env[key]
    env.update(COMPOSE_PROJECT_NAME="security-rl-development", RLREDTEAM_NETWORK="security-rl-development-internal",
               RLRT_ANALYTICS_NETWORK=project + "-internal", RLRT_STORAGE_PROJECT=project,
               POSTGRES_USER="fixture", POSTGRES_DB="fixture", NEO4J_USER="neo4j",
               POSTGRES_PASSWORD=secrets.token_hex(24), NEO4J_PASSWORD=secrets.token_hex(24))
    ports = []
    try:
        for key in ("ANALYTICS_POSTGRES_PORT", "NEO4J_BOLT_PORT", "NEO4J_HTTP_PORT", "ANALYTICS_API_PORT"):
            sock = socket.socket()
            ports.append(sock)
            sock.bind(("127.0.0.1", 0))
            env[key] = str(sock.getsockname()[1])
    finally:
        for sock in ports:
            sock.close()

    checkout = work / "checkout"
    # Copy only the application inputs needed by the read-only mounts.
    for name in ("src/rlredteam", "configs/catalogues", "deploy/analytics"):
        shutil.copytree(ROOT / name, checkout / name, ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("metadata/experiment.json", "summaries/analysis.json"):
        relative = Path("results/experiment_01") / name
        (checkout / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, checkout / relative)
    (checkout / "scripts").mkdir()
    for name in ("manage.py", "compose.analytical.yml", "scripts/analytical_runtime.py"):
        shutil.copyfile(ROOT / name, checkout / name)
    compose = [engine, "compose", "-p", project, "--profile", "analytics", "-f", "compose.analytical.yml"]

    safe_failure = runpy.run_path(str(ROOT / "manage.py"))["safe_failure"]

    def run(args, *, reject=False, data=None):
        result = subprocess.run(args, cwd=checkout, env=env, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=1200)
        if (result.returncode == 0) == reject:
            if args[:2] == [sys.executable, "manage.py"]:
                # Only forward the manager's already-sanitized final diagnostic.
                lines = result.stderr.decode(errors="replace").splitlines()
                if lines and " failed (exit " in lines[-1]:
                    raise RuntimeError(f"{args[2]}: {lines[-1]}")
            raise RuntimeError(safe_failure(args, result.returncode, result.stderr))
        return result.stdout.decode().strip()

    def manage(action, *options, reject=False):
        return run([sys.executable, "manage.py", action, "--engine", engine, "--project", project, *options], reject=reject)

    def sql(query, database="fixture", reject=False):
        auth = 'export PGPASSWORD="$POSTGRES_PASSWORD"; exec "$@"'
        if reject:
            auth = 'export PGPASSWORD=incorrect; exec "$@"'
        return run(compose + ["exec", "-T", "postgres", "sh", "-ec", auth, "sh",
                   "psql", "-Xw", "-h", "postgres", "-U", "fixture", "-d", database,
                   "-Atv", "ON_ERROR_STOP=1", "-c", query], reject=reject)

    def bolt(query, reject=False):
        password = "incorrect" if reject else '${NEO4J_AUTH#*/}'
        return run(compose + ["exec", "-T", "neo4j", "sh", "-ec",
                   f'export NEO4J_USERNAME=neo4j NEO4J_PASSWORD="{password}"; exec "$@"',
                   "sh", "cypher-shell", "--non-interactive", "-a", "bolt://localhost:7687",
                   "-d", "neo4j", query], reject=reject)

    print(f"Disposable project {project} on {engine}", flush=True)
    existing = run([engine, "volume", "ls", "--format", "{{.Name}}"]).splitlines()
    if any(name.startswith(project + "_") for name in existing):
        raise RuntimeError("Disposable volume name collision")
    try:
        manage("start-analytics", reject=True)
        manage("start-analytics", "--fresh")
        for service, key, destination in (("postgres", "analytical_pg", "/var/lib/postgresql/data"),
                                          ("neo4j", "analytical_neo", "/data")):
            ids = run([engine, "ps", "-q", "--filter", "label=com.docker.compose.project=" + project,
                       "--filter", "label=com.docker.compose.service=" + service]).splitlines()
            assert len(ids) == 1
            mounts = json.loads(run([engine, "inspect", "--format", "{{json .Mounts}}", ids[0]]))
            assert [m["Name"] for m in mounts if m["Destination"] == destination] == [f"{project}_{key}"]
            networks = json.loads(run([engine, "inspect", "--format", "{{json .NetworkSettings.Networks}}", ids[0]]))
            assert set(networks) == {project + "-internal"}
        assert sql("SELECT 1") == "1"
        bolt("RETURN 1")
        sql("SELECT 1", reject=True)
        bolt("RETURN 1", reject=True)
        sql("INSERT INTO experiments(name,reward_mode,config_hash,topology_config_hash,"
            "cve_manifest_sha256,seed_set) VALUES ('synthetic-ci','fixture','c','t','m','{1}')")
        manage("start-analytics")
        checksum = sql("SELECT checksum FROM analytical_schema_migrations")
        assert len(checksum) == 64 and all(c in "0123456789abcdef" for c in checksum)
        sql("UPDATE analytical_schema_migrations SET checksum=repeat('0',64)")
        migration = compose + ["run", "--rm", "--no-deps", "-T", "analytics-client",
                               "scripts/analytical_runtime.py", "migrate"]
        run(migration, reject=True)
        assert sql("SELECT count(*) FROM experiments WHERE name='synthetic-ci'") == "1"
        sql(f"UPDATE analytical_schema_migrations SET checksum='{checksum}'")
        run(migration)
        assert sql("SELECT count(*) FROM analytical_schema_migrations") == "1"
        assert sql("SELECT count(*) FROM analytical_report_lineage") == "0"
        fixture = compose + ["run", "--rm", "--no-deps", "-T", "analytics-client",
                             "scripts/analytical_runtime.py", "development-fixture"]
        run(fixture)
        counts = bolt("MATCH (n) RETURN count(n) AS nodes")
        edges = bolt("MATCH ()-[r]->() RETURN count(r) AS edges")
        run(fixture)
        assert bolt("MATCH (n) RETURN count(n) AS nodes") == counts
        assert bolt("MATCH ()-[r]->() RETURN count(r) AS edges") == edges
        assert sql("SELECT count(*) FROM analytical_report_lineage") == "1"
        manage("stop-analytics")
        manage("start-analytics")
        manage("restart-analytics")
        assert "synthetic-ci" in manage("report")
        archive = work / "fixture.dump"
        manage("backup", "--output", str(archive))
        dump = archive.read_bytes()
        assert dump.startswith(b"PGDMP")
        print("Disposable dump SHA-256", hashlib.sha256(dump).hexdigest())
        run(compose + ["exec", "-T", "postgres", "createdb", "-U", "fixture", "disposable_restore"])
        run(compose + ["exec", "-T", "postgres", "pg_restore", "--exit-on-error", "-U",
                       "fixture", "-d", "disposable_restore"], data=dump)
        for table, column in (("experiments", "name"), ("analytical_report_lineage", "report_id")):
            query = f"SELECT {column} FROM {table} ORDER BY 1"
            assert sql(query) == sql(query, "disposable_restore")
        for service in ("neo4j", "postgres"):
            run(compose + ["stop", service])
            manage("doctor", reject=True)
            if service == "neo4j":
                assert "synthetic-ci" in manage("report")
            else:
                manage("report", reject=True)
            manage("start-analytics")
            manage("doctor")
        url = f"http://127.0.0.1:{env['ANALYTICS_API_PORT']}/api/reports"
        try:
            urlopen(url, timeout=10).close()
        except HTTPError as exc:
            assert exc.code == 401
        else:
            raise AssertionError("Missing API authentication")
        token = (checkout / ".analytics-token").read_text().strip()
        with urlopen(Request(url, headers={"Authorization": "Bearer " + token}), timeout=10) as reply:
            json.load(reply)
        recorded_url = url.replace("/api/reports", "/api/research/experiment-01")
        with urlopen(Request(recorded_url, headers={"Authorization": "Bearer " + token}), timeout=10) as reply:
            recorded = json.load(reply)
        assert recorded["failed_stability"] == 20 and len(recorded["runs"]) == 20

    finally:
        original = sys.exc_info()[1]
        try:
            cleanup(engine, project, run)
        except Exception as exc:
            if original is None:
                raise
            original.add_note(f"Cleanup of {project} also failed: {exc}")
    print("PASS: disposable analytical acceptance checks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=["docker", "podman"], default="docker")
    options = parser.parse_args()
    if not __debug__:
        parser.error("Validation requires enabled Python assertions")
    with tempfile.TemporaryDirectory(prefix="rlrt-validation-") as directory:
        validate(options.engine, Path(directory))
