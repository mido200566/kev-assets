import pytest
from fastapi.testclient import TestClient

from kevassets.app import create_app
from kevassets.db import LIVE_NOTE, connect
from kevassets.labels import asset_url, write_sheet


@pytest.fixture
def client(db_path):
    return TestClient(create_app(db_path), base_url="http://127.0.0.1")


@pytest.mark.parametrize("url", ["/", "/assets/KA-001", "/patch-list", "/api/assets",
                                 "/api/assets/KA-001", "/api/patch-list"])
def test_pages_load(client, url):
    assert client.get(url).status_code == 200


def test_pages_say_the_data_is_synthetic(client):
    assert "SYNTHETIC" in client.get("/patch-list").text


def test_asset_detail_keeps_not_affected_visible(client):
    matches = client.get("/api/assets/KA-002").json()["matches"]
    assert {m["status"] for m in matches} == {"NOT_AFFECTED"}


def test_unknown_asset_is_404(client):
    assert client.get("/assets/nope").status_code == 404


def test_other_host_header_is_refused(client):
    assert client.get("/", headers={"host": "attacker.test"}).status_code == 400


def test_values_are_escaped(db_path, client):
    conn = connect(db_path)
    with conn:
        conn.execute("UPDATE assets SET name = '<script>x</script>'")
    conn.close()
    page = client.get("/").text
    assert "<script>" not in page and "&lt;script&gt;" in page


def test_label_holds_only_the_asset_address(tmp_path, conn):
    assert asset_url("http://127.0.0.1:8000/", "KA-001") == "http://127.0.0.1:8000/assets/KA-001"
    path = tmp_path / "labels.html"
    assert write_sheet(conn, path) == 10
    html = path.read_text(encoding="utf-8")
    assert html.count("<svg") == 10 and "web team" not in html


def test_every_page_has_the_nvd_notice(client):
    assert "not endorsed or certified by the NVD" in client.get("/").text


@pytest.mark.parametrize("note, time, stale", [
    (LIVE_NOTE, "2000-01-01T00:00:00+00:00", True),
    (LIVE_NOTE, "2999-01-01T00:00:00+00:00", False),
    ("SYNTHETIC", "2000-01-01T00:00:00+00:00", False),
])
def test_old_live_data_is_marked_stale(db_path, client, note, time, stale):
    conn = connect(db_path)
    with conn:
        conn.execute("UPDATE runs SET note = ?, time = ?", (note, time))
    conn.close()
    assert ("STALE" in client.get("/").text) is stale
