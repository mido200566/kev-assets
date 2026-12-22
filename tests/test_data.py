import pytest

from kevassets.db import DATA, connect, read_csv, rebuild
from kevassets.evaluate import baseline, key, matcher, scores
from kevassets.db import kev_rows
from kevassets.rank import not_mapped, patch_list, sort_key


def row(**values):
    base = {"status": "AFFECTED", "internet_facing": 1, "ransomware": 1, "criticality": 2,
            "epss": 0.5, "due_date": "2024-01-01", "tag": "A", "cve": "CVE-1"}
    return base | values


@pytest.mark.parametrize("better, worse", [
    ({}, {"status": "UNKNOWN"}),
    ({}, {"internet_facing": 0}),
    ({}, {"ransomware": 0}),
    ({"criticality": 3}, {}),
    ({"epss": 0.9}, {}),
    ({"epss": 0.0}, {"epss": None}),
    ({"due_date": "2023-01-01"}, {}),
    # an earlier field wins over every later one
    ({"internet_facing": 1, "criticality": 1}, {"internet_facing": 0, "criticality": 3}),
])
def test_ranking_order(better, worse):
    assert sort_key(row(**better)) < sort_key(row(**worse))


def test_patch_list_is_sorted_unique_and_skips_not_affected(conn):
    rows = patch_list(conn)
    assert rows == sorted(rows, key=sort_key)
    assert len({(r["tag"], r["cve"]) for r in rows}) == len(rows)
    assert all(r["status"] != "NOT_AFFECTED" for r in rows)


def test_not_mapped_lists_blind_spots(conn):
    products = [r["product"] for r in not_mapped(conn)]
    assert "Apache Tomcat" in products and "PostgreSQL" in products
    assert "Log4j" not in products


def test_evaluation_on_fixtures(conn):
    """Pins the published numbers. If this changes, update the README."""
    kev = kev_rows(DATA / "kev_excerpt.json")
    inventory = read_csv(DATA / "inventory.csv")
    wanted = {key(r, r["cve"]) for r in read_csv(DATA / "expected.csv")
              if r["expected"] == "attention"}
    ours = scores(matcher(conn, {e["cve"] for e in kev}), wanted)
    naive = scores(baseline(inventory, kev), wanted)
    assert [round(x, 2) for x in ours] == [0.95, 0.91]
    assert [round(x, 2) for x in naive] == [0.54, 0.87]


def test_every_expected_row_is_labelled_unverified():
    rows = read_csv(DATA / "expected.csv")
    assert {r["review_status"] for r in rows} == {"AI-drafted, not yet verified"}


HEADER = "tag,name,owner_role,criticality,internet_facing,vendor,product,version\n"


@pytest.mark.parametrize("line", [
    "../x,n,o,1,no,v,p,1", "A,n,o,4,no,v,p,1", "A,n,o,1,maybe,v,p,1",
    "A,n,o,1,no,v,p,1\nA,n,o,2,no,v,q,1",
])
def test_bad_inventory_changes_nothing(tmp_path, conn, line):
    bad = tmp_path / "bad.csv"
    bad.write_text(HEADER + line + "\n", encoding="utf-8")
    before = patch_list(conn)
    with pytest.raises(ValueError):
        rebuild(conn, bad, DATA / "kev_excerpt.json")
    assert patch_list(conn) == before  # the transaction rolled back


def test_database_can_be_rebuilt_twice(conn):
    before = patch_list(conn)
    rebuild(conn, DATA / "inventory.csv", DATA / "kev_excerpt.json",
            [DATA / "nvd_synthetic.json"], DATA / "epss_synthetic.json")
    assert patch_list(conn) == before


def test_without_nvd_everything_is_unknown(tmp_path):
    conn = connect(tmp_path / "v0.db")
    rebuild(conn, DATA / "inventory.csv", DATA / "kev_excerpt.json")
    assert {r["status"] for r in patch_list(conn)} == {"UNKNOWN"}
    conn.close()
