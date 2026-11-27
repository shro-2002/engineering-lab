import json

import pytest

from lab.observations import build_observation, has_observation, load_observations, load_test_results, \
    observation_path, validate_test_result, write_observation

SHA = "a" * 40
GOOD = {"repo": "demo", "status": "passed", "tests": 10, "passed": 9, "failed": 0, "errors": 0, "skipped": 1,
        "duration_s": 3.2, "install_duration_s": 11.0, "commit": SHA}


def result(name="demo"):
    return {"repo": name, "ci": {"conclusion": "success", "has_workflows": True, "workflow": "CI", "run_url": "u"},
            "deployment": {"url": "https://d", "ok": True, "samples": [{"ok": True, "latency_ms": 90}]},
            "vulnerabilities": {"count": 3, "advisories": 2, "by_severity": {"HIGH": 2}, "scanned_packages": 9,
                                "severity_lookup_failures": 0, "manifests": ["x"], "vulnerable": []},
            "health": {"community_score": 57}, "coverage": {"percent": None}, "errors": []}


def obs(date="2026-11-27"):
    return build_observation(date=date, measured_at=f"{date}T02:31:00+00:00", results=[result()],
                             tests={"demo": {"status": "passed"}}, trigger="schedule", run_id="42")


def test_build_observation_records_measurement_metadata_and_compact_fields():
    o = obs()
    assert (o["schema"], o["date"], o["trigger"], o["run_id"]) == (1, "2026-11-27", "schedule", "42")
    entry = o["repos"][0]
    assert entry["ci"] == {"conclusion": "success", "has_workflows": True}
    assert "manifests" not in entry["vulnerabilities"] and entry["vulnerabilities"]["advisories"] == 2
    assert entry["tests"] == {"status": "passed"}


def test_build_observation_keeps_failed_collection_explicit():
    o = build_observation(date="2026-11-27", measured_at="t", results=[{"repo": "x", "errors": ["gone"]}],
                          tests={}, trigger="manual", run_id=None)
    assert o["repos"][0] == {"repo": "x", "ci": None, "deployment": None, "vulnerabilities": None, "health": None,
                             "coverage": None, "tests": None, "errors": ["gone"]}


def test_write_is_exclusive_per_ist_day(tmp_path):
    first = write_observation(tmp_path, obs())
    assert first == observation_path(tmp_path, "2026-11-27") and has_observation(tmp_path, "2026-11-27")
    original = first.read_text()
    second = obs()
    second["measured_at"] = "later"
    assert write_observation(tmp_path, second) is None
    assert first.read_text() == original
    assert json.loads((tmp_path / "latest.json").read_text())["measured_at"] == "2026-11-27T02:31:00+00:00"


def test_load_observations_sorted_and_ignores_latest(tmp_path):
    for day in ("2026-11-29", "2026-11-27", "2026-12-01"):
        write_observation(tmp_path, obs(day))
    assert [o["date"] for o in load_observations(tmp_path)] == ["2026-11-27", "2026-11-29", "2026-12-01"]


def test_validate_accepts_consistent_result_and_derives_pass_rate():
    v = validate_test_result(GOOD, "demo")
    assert v["status"] == "passed" and v["pass_rate"] == 1.0 and v["commit"] == SHA


@pytest.mark.parametrize("change, reason", [
    ({"repo": "other"}, "another repository"),
    ({"status": "great"}, "unknown status"),
    ({"tests": 11}, "consistent"),
    ({"passed": -1, "tests": 0, "skipped": 1}, "consistent"),
    ({"passed": True}, "consistent"),
    ({"passed": "9"}, "consistent"),
    ({"duration_s": -1}, "duration_s"),
    ({"duration_s": 10**9}, "duration_s"),
    ({"commit": "not-a-sha"}, "SHA"),
    ({"failed": 1, "passed": 8}, "contradicts"),
    ({"passed": 0, "skipped": 10}, "contradicts"),
])
def test_validate_rejects_tampered_results(change, reason):
    v = validate_test_result({**GOOD, **change}, "demo")
    assert v["status"] == "invalid-result" and reason in v["error"]


def test_validate_rejects_non_dict():
    assert validate_test_result(["x"], "demo")["status"] == "invalid-result"


def put(root, artifact, name, content):
    (root / artifact).mkdir(exist_ok=True)
    (root / artifact / name).write_text(content)


def test_load_test_results_marks_missing_and_corrupt(tmp_path):
    put(tmp_path, "regression-demo", "demo.json", json.dumps(GOOD))
    put(tmp_path, "regression-broken", "broken.json", "{not json")
    out = load_test_results(tmp_path, ["demo", "broken", "absent"])
    assert out["demo"]["status"] == "passed"
    assert out["broken"]["status"] == "invalid-result"
    assert out["absent"]["status"] == "missing"
    assert load_test_results(None, ["demo"])["demo"]["status"] == "missing"


def test_result_planted_in_another_repos_artifact_is_ignored(tmp_path):
    forged = {**GOOD, "repo": "victim"}
    put(tmp_path, "regression-demo", "victim.json", json.dumps(forged))  # attacker job wrote a second file
    put(tmp_path, "regression-demo", "demo.json", json.dumps(GOOD))
    assert load_test_results(tmp_path, ["victim"])["victim"]["status"] == "missing"
