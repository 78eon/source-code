import csv
import json

import pytest

from rlredteam.application.experiment_01_results import PACKAGE, SOURCES, read_results


def test_report_matches_recorded_episode_files():
    report = read_results()
    assert report["design_complete"] and report["failed_stability"] == 20
    assert len(report["runs"]) == 20
    for row in report["runs"]:
        path = PACKAGE / "raw" / row["run_name"]
        context = json.loads((path / "evaluation_metadata.json").read_bytes())
        with (path / "evaluation.csv").open(newline="") as stream:
            episodes = list(csv.DictReader(stream))
        assert row["database_experiment_id"] == context["database_experiment_id"]
        assert row["episodes"] == len(episodes) == 10
        assert row["converged"] is False
        assert row["success_rate"] == sum(ep["goal_reached"] == "True" for ep in episodes) / len(episodes)


@pytest.mark.parametrize("changed", SOURCES)
def test_changed_source_is_rejected_even_if_valid_json(tmp_path, changed):
    for name in SOURCES:
        path = tmp_path / name
        path.parent.mkdir()
        path.write_bytes(b"{}" if name == changed else (PACKAGE / name).read_bytes())
    with pytest.raises(ValueError, match="differs from the verified package"):
        read_results(tmp_path)


def test_recorded_api_requires_token_and_redacts_invalid_evidence(monkeypatch):
    import runpy
    from fastapi import HTTPException

    monkeypatch.setenv("RLREDTEAM_REPORTING_ONLY", "1")
    monkeypatch.setenv("SECURITY_RL_API_TOKEN", "t" * 32)
    app = runpy.run_module("rlredteam.api.app")["app"]
    route = next(r for r in app.routes if r.path == "/api/research/experiment-01")
    authorize = route.dependencies[0].dependency
    with pytest.raises(HTTPException) as denied:
        authorize("")
    assert denied.value.status_code == 401
    authorize("Bearer " + "t" * 32)
    assert route.endpoint() == read_results()

    def unavailable():
        raise FileNotFoundError("private path")

    monkeypatch.setitem(route.endpoint.__globals__, "read_results", unavailable)
    with pytest.raises(HTTPException) as refused:
        route.endpoint()
    assert refused.value.status_code == 503
    assert "private path" not in refused.value.detail
