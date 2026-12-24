import runpy
from pathlib import Path

import pytest

check_storage = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))["check_storage"]


@pytest.mark.parametrize("fresh", [True, False])
def test_partial_project_never_creates_replacement(fresh):
    with pytest.raises(ValueError):
        check_storage(["old_analytical_pg", "new_analytical_neo"], "old", fresh)


def test_empty_engine_requires_explicit_first_install():
    with pytest.raises(ValueError):
        check_storage([], "old", False)
    check_storage([], "old", True)
    check_storage(["old_analytical_pg", "old_analytical_neo"], "old", False)


def test_first_install_reuses_credentials(tmp_path, monkeypatch):
    configure = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))["configure_fresh"]
    for field in ("POSTGRES_USER", "POSTGRES_DB", "POSTGRES_PASSWORD", "NEO4J_PASSWORD", "NEO4J_USER"):
        monkeypatch.delenv(field, raising=False)
    configure(tmp_path)
    generated = (tmp_path / ".env").read_bytes()
    configure(tmp_path)
    assert (tmp_path / ".env").read_bytes() == generated
    assert len(set(generated.splitlines())) == 5


def test_reporting_mode_serves_only_reads(monkeypatch):
    monkeypatch.setenv("SECURITY_RL_API_TOKEN", "a" * 32)
    from fastapi import HTTPException
    monkeypatch.setenv("RLREDTEAM_REPORTING_ONLY", "1")
    create_app = runpy.run_module("rlredteam.api.app")["create_app"]

    class Reports:
        def reports(self):
            return {"items": []}

    app = create_app(Reports(), reporting_only=True)
    assert all(route.methods == {"GET"} for route in app.routes)
    route = next(route for route in app.routes if route.path == "/api/reports")
    authorize = route.dependencies[0].dependency
    with pytest.raises(HTTPException) as exc:
        authorize("")
    assert exc.value.status_code == 401
    authorize("Bearer " + "a" * 32)
    assert route.endpoint() == {"items": []}


def test_conflict_detected_before_service_start(monkeypatch):
    import json
    from types import SimpleNamespace

    check = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))["check_ports"]
    port = {"host_ip": "127.0.0.1", "target": 5432, "published": "5433"}
    services = {
        "postgres": {"environment": {"POSTGRES_PASSWORD": "fixture"}, "ports": [port]},
        "neo4j": {"environment": {"NEO4J_AUTH": "fixture"}, "ports": [port]},
        "reporting": {"environment": {"SECURITY_RL_API_TOKEN": "x" * 32}, "ports": []},
    }

    def run(args, **kwargs):
        if "config" in args:
            return SimpleNamespace(stdout=json.dumps({"services": services}))
        return SimpleNamespace(stdout="127.0.0.1:5433", returncode=0)

    monkeypatch.setitem(check.__globals__, "run", run)
    with pytest.raises(ValueError, match="Duplicate published port 5433"):
        check(["docker", "compose"])


def test_failed_bolt_auth_closes_driver(monkeypatch):
    from types import SimpleNamespace
    from rlredteam.storage import neo4j_projection as projection

    closed = []
    def reject():
        raise ValueError("authentication rejected")

    driver = SimpleNamespace(verify_connectivity=reject, close=lambda: closed.append(True))
    monkeypatch.setattr(projection, "GraphDatabase", SimpleNamespace(driver=lambda *a, **kw: driver))
    settings = projection.Neo4jSettings("bolt://fixture", "fixture", "fixture", "neo4j")
    with pytest.raises(ValueError, match="authentication rejected"):
        projection.Neo4jProjectionStore.connect(settings, wait_seconds=0)
    assert closed == [True]


@pytest.mark.parametrize("provider", ["docker-compose", "podman-compose"])
@pytest.mark.parametrize("short", [True, False])
def test_provider_render_and_owned_port(monkeypatch, provider, short):
    import json
    from types import SimpleNamespace
    import yaml

    check = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))["check_ports"]
    port = ("127.0.0.1:15432:5432/tcp" if short else
            {"host_ip": "127.0.0.1", "published": "15432", "target": 5432})
    config = {"services": {
        "postgres": {"environment": {"POSTGRES_PASSWORD": "example"}, "ports": [port]},
        "neo4j": {"environment": {"NEO4J_AUTH": "example"}, "ports": []},
        "reporting": {"environment": {"SECURITY_RL_API_TOKEN": "x" * 32}, "ports": []}}}
    def run(args, **kwargs):
        if "config" in args:
            if provider == "podman-compose":
                assert args[-1] == "config" and "--format" not in args
                return SimpleNamespace(stdout=yaml.safe_dump(config))
            assert args[-3:] == ["config", "--format", "json"]
            return SimpleNamespace(stdout=json.dumps(config))
        if args[:2] == ["podman", "ps"]:
            assert "label=com.docker.compose.project=fixture" in args
            return SimpleNamespace(stdout="fixture-id")
        if args[:2] == ["podman", "port"]:
            assert args[2:] == ["fixture-id", "5432/tcp"]
            return SimpleNamespace(stdout="127.0.0.1:15432", returncode=0)
        assert args[-3:] == ["port", "postgres", "5432"]
        return SimpleNamespace(stdout="15432" if provider == "podman-compose" else "127.0.0.1:15432",
                               returncode=0)
    monkeypatch.setitem(check.__globals__, "run", run)
    check(["podman", "compose", "-p", "fixture"], provider)


def test_provider_diagnostics_hide_configuration():
    module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))
    message = module["safe_failure"](["podman", "compose", "config", "--format", "json"], 2,
                                     "unrecognized arguments: --format json password=PRIVATE")
    assert "config --format json failed (exit 2)" in message
    assert "unrecognized arguments --format" in message
    assert "PRIVATE" not in message


@pytest.mark.parametrize("version,expected", [("Docker Compose version v2.39", "docker-compose"),
                                              ("podman-compose version 1.6.0", "podman-compose")])
def test_delegated_provider(monkeypatch, version, expected):
    from types import SimpleNamespace
    detect = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))["provider_name"]
    monkeypatch.setitem(detect.__globals__, "run", lambda *a, **kw: SimpleNamespace(stdout=version))
    assert detect("podman") == expected


def test_disposable_cleanup_empty_project_is_read_only():
    cleanup = runpy.run_path(str(Path(__file__).resolve().parents[1] / "deploy/validate_analytics.py"))["cleanup"]
    calls = []
    def empty(args):
        calls.append(args)
        return ""
    cleanup("podman", "rlrt_validation_example", empty)
    assert len(calls) == 3 and all("rm" not in args and "stop" not in args for args in calls)


def test_stopped_legacy_container_blocks_analytical_activation(monkeypatch):
    from types import SimpleNamespace
    check = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))["check_database_mounts"]
    def run(args, **kwargs):
        if args[1] == "ps":
            assert "-aq" in args
            return SimpleNamespace(stdout="legacy")
        assert args[1] == "inspect"
        return SimpleNamespace(stdout='[{"Destination":"/var/lib/postgresql/data","Name":"dev_pgdata"}]')
    monkeypatch.setitem(check.__globals__, "run", run)
    with pytest.raises(ValueError, match="project/service collision"):
        check("podman", "dev")


def test_analytics_namespace_ignores_legacy_environment(monkeypatch):
    import os
    module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))
    for key in ("COMPOSE_PROJECT_NAME", "RLREDTEAM_NETWORK", "RLRT_ANALYTICS_NETWORK", "RLRT_STORAGE_PROJECT"):
        monkeypatch.setenv(key, "security-rl-development")
    project = module["DEFAULT_PROJECT"]
    module["select_namespace"](project, project)
    assert os.environ["COMPOSE_PROJECT_NAME"] == "security-rl-analytics"
    assert os.environ["RLRT_ANALYTICS_NETWORK"] == "security-rl-analytics-internal"
    assert os.environ["RLRT_STORAGE_PROJECT"] == project
    with pytest.raises(ValueError):
        module["select_namespace"]("security-rl-development", project)


def test_approved_storage_requires_matching_archives_and_current_lineage(tmp_path, monkeypatch):
    import hashlib
    import json
    module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))
    verify = module["verify_adoption"]
    files = {"old_analytical_pg.tar": b"synthetic PG", "old_analytical_neo.tar": b"synthetic graph",
             "verified-lineage.json": json.dumps({"exit_code": 0, "status": "CURRENT",
                                                  "states": {"fixture": "CURRENT"}}).encode()}
    from types import SimpleNamespace
    volumes = {f"old_{key}": "synthetic-timestamp" for key in module["STORAGE_KEYS"]}
    files["verified-volumes.json"] = json.dumps({"engine": "podman", "project": "target", "volumes": volumes}).encode()
    def inspect(args, **kwargs):
        return SimpleNamespace(stdout=json.dumps([{"Name": args[-1], "CreatedAt": volumes[args[-1]]}]))
    monkeypatch.setitem(verify.__globals__, "run", inspect)
    for name, content in files.items():
        (tmp_path / name).write_bytes(content)
    (tmp_path / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(content).hexdigest()}  {name}\n" for name, content in files.items()))
    verify(tmp_path, "old", "podman", "target")
    with pytest.raises(ValueError, match="Missing backup digest"):
        verify(tmp_path, "wrong", "podman", "target")
    volumes["old_analytical_pg"] = "replacement"
    with pytest.raises(ValueError, match="identity changed"):
        verify(tmp_path, "old", "podman", "target")
    (tmp_path / "old_analytical_pg.tar").write_bytes(b"different")
    with pytest.raises(ValueError, match="integrity mismatch"):
        verify(tmp_path, "old", "podman", "target")
    (tmp_path / "verified-lineage.json").write_text('{"status":"MISSING"}')
    with pytest.raises(ValueError, match="lineage"):
        verify(tmp_path, "old", "podman", "target")


def test_attached_foreign_volume_cannot_be_adopted(monkeypatch):
    from types import SimpleNamespace
    module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "manage.py"))
    check = module["check_exclusive_use"]
    def run(args, **kwargs):
        return SimpleNamespace(stdout="legacy" if args[1] == "ps" else '{"com.docker.compose.project":"old"}')
    monkeypatch.setitem(check.__globals__, "run", run)
    with pytest.raises(ValueError, match="attached to another container"):
        check("podman", "security-rl-analytics", "old_analytical_pg", "postgres")
