"""The daily run with a fake network. No test calls a live service."""
import pytest

from kevassets import daily, fetch
from kevassets.db import DATA, connect, read_json


def fake_get_json(url):
    if url == fetch.KEV_URL:
        return read_json(DATA / "kev_excerpt.json")
    if url.startswith(fetch.NVD_URL):
        cve = url.removeprefix(fetch.NVD_URL)
        items = read_json(DATA / "nvd_synthetic.json")["vulnerabilities"]
        return {"vulnerabilities": [i for i in items if i["cve"]["id"] == cve]}
    return read_json(DATA / "epss_synthetic.json")


def broken(url):
    raise OSError("network down")


def summary(db_path):
    conn = connect(db_path)
    statuses = [r[0] for r in conn.execute("SELECT status FROM matches ORDER BY cve, status")]
    errors = conn.execute("SELECT errors FROM runs ORDER BY id DESC").fetchone()[0]
    conn.close()
    return statuses, errors


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(daily, "NVD_DELAY", 0)


def test_failed_fetch_keeps_previous_data_and_records_error(tmp_path, monkeypatch):
    args = DATA / "inventory.csv", tmp_path / "live.db", tmp_path / "cache"
    monkeypatch.setattr(fetch, "get_json", fake_get_json)
    assert daily.run(*args) == []
    good, _ = summary(args[1])

    monkeypatch.setattr(fetch, "get_json", broken)
    errors = daily.run(*args)
    assert any(e.startswith("KEV") for e in errors)
    after, stored = summary(args[1])
    assert after == good
    assert "network down" in stored


def test_nvd_stops_after_three_failures(tmp_path, monkeypatch):
    monkeypatch.setattr(fetch, "get_json", broken)
    errors = []
    daily.update_nvd(["CVE-1", "CVE-2", "CVE-3", "CVE-4"], tmp_path, errors)
    assert len(errors) == 4 and "stopped" in errors[-1]


def test_bad_response_does_not_replace_cache(tmp_path, monkeypatch):
    path = tmp_path / "kev.json"
    path.write_text("old", encoding="utf-8")
    monkeypatch.setattr(fetch, "get_json", lambda url: {"oops": 1})
    with pytest.raises(ValueError):
        fetch.fetch_kev(path)
    assert path.read_text(encoding="utf-8") == "old"


def test_first_run_without_network_creates_no_database(tmp_path, monkeypatch):
    monkeypatch.setattr(fetch, "get_json", broken)
    with pytest.raises(SystemExit):
        daily.run(DATA / "inventory.csv", tmp_path / "live.db", tmp_path / "cache")
    assert not (tmp_path / "live.db").exists()
