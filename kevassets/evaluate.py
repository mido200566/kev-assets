"""Compare the matcher and a naive baseline with the expected outcomes.

python -m kevassets.evaluate                    synthetic fixtures (offline)
python -m kevassets.evaluate --db out/live.db   database made by the daily run
"""
import argparse
import sys
from pathlib import Path

from kevassets.db import DATA, connect, kev_rows, read_csv, rebuild_from_fixtures


def key(row, cve):
    return (row["tag"], row["product"], row["version"], cve)


def baseline(inventory, kev):
    """Flag every KEV entry whose product name contains the inventory product."""
    return {key(row, entry["cve"])
            for row in inventory for entry in kev
            if row["product"].lower() in entry["product"].lower()}


def matcher(conn, cves):
    rows = conn.execute(
        "SELECT a.tag, s.product, s.version, m.cve FROM matches m "
        "JOIN software s ON s.id = m.software_id JOIN assets a ON a.id = s.asset_id "
        "WHERE m.status != 'NOT_AFFECTED'")
    return {key(row, row["cve"]) for row in rows if row["cve"] in cves}


def scores(predicted, wanted):
    right = len(predicted & wanted)
    precision = right / len(predicted) if predicted else 0.0
    recall = right / len(wanted) if wanted else 0.0
    return precision, recall


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path)
    args = parser.parse_args()
    if args.db:
        if not args.db.exists():
            sys.exit(f"{args.db} not found")
        conn = connect(args.db)
    else:
        conn = connect(":memory:")
        rebuild_from_fixtures(conn)

    # Only the CVEs in the committed KEV excerpt have expected outcomes.
    kev = kev_rows(DATA / "kev_excerpt.json")
    cves = {entry["cve"] for entry in kev}
    inventory = read_csv(DATA / "inventory.csv")
    expected = read_csv(DATA / "expected.csv")
    wanted = {key(r, r["cve"]) for r in expected if r["expected"] == "attention"}

    print(f"Expected outcomes: {len(expected)} pairs, AI-drafted, not yet verified")
    print(f"Software rows: {len(inventory)}, pairs that need attention: {len(wanted)}")
    for name, predicted in (("baseline (substring)", baseline(inventory, kev)),
                            ("kev-assets", matcher(conn, cves))):
        precision, recall = scores(predicted, wanted)
        print(f"\n{name}: flagged {len(predicted)}, precision {precision:.2f}, recall {recall:.2f}")
        if name == "kev-assets":
            for label, group in (("MISSED", wanted - predicted), ("FALSE ALARM", predicted - wanted)):
                for item in sorted(group):
                    print(f"  {label}: {' '.join(item)}")

    for status in ("AFFECTED", "UNKNOWN", "NOT_AFFECTED"):
        rows = conn.execute("SELECT cve FROM matches WHERE status = ?", (status,)).fetchall()
        print(f"{status} (excerpt CVEs): {sum(r['cve'] in cves for r in rows)}")
    unmapped = conn.execute("SELECT COUNT(*) FROM software WHERE mapped = 0").fetchone()[0]
    print(f"Software rows with no KEV name match: {unmapped}")
    conn.close()


if __name__ == "__main__":
    main()
