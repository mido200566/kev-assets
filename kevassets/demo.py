"""Offline demo on the fixture data. Run with: python demo.py"""
import os

from kevassets.db import ROOT, connect, rebuild_from_fixtures
from kevassets.labels import write_sheet
from kevassets.rank import not_mapped, patch_list


def main():
    out = ROOT / "out"
    out.mkdir(exist_ok=True)
    conn = connect(out / "demo.db")
    rebuild_from_fixtures(conn)
    rows = patch_list(conn)

    print("\nSYNTHETIC DATA: hosts, NVD version ranges and EPSS values are invented.")
    print("Do not use this output to make patching decisions.\n")
    print(f"{'#':>2} {'asset':7} {'CVE':15} {'status':8} {'net':3} {'rw':3} crit  EPSS due        software")
    for number, r in enumerate(rows, 1):
        epss = "  -" if r["epss"] is None else f"{r['epss']:.2f}"
        print(f"{number:>2} {r['tag']:7} {r['cve']:15} {r['status']:8} "
              f"{'yes' if r['internet_facing'] else 'no':3} {'yes' if r['ransomware'] else 'no':3} "
              f"{r['criticality']:>4} {epss:>5} {r['due_date']} {r['product']} {r['version']}")

    unknown = sum(r["status"] == "UNKNOWN" for r in rows)
    hidden = conn.execute("SELECT COUNT(*) FROM matches WHERE status = 'NOT_AFFECTED'").fetchone()[0]
    print(f"\n{len(rows)} items to check, {unknown} of them UNKNOWN. "
          f"{hidden} matches were NOT_AFFECTED and are left off.")
    print("\nNo KEV name match (not in KEV, or an alias is missing):")
    for r in not_mapped(conn):
        print(f"  {r['tag']}  {r['vendor']} {r['product']} {r['version']}")

    count = write_sheet(conn, out / "labels.html")
    conn.close()
    print(f"\n{count} QR labels written to {out / 'labels.html'}")
    venv_python = ".venv\\Scripts\\python" if os.name == "nt" else ".venv/bin/python"
    print(f"Web pages: {venv_python} -m kevassets.app")


if __name__ == "__main__":
    main()
