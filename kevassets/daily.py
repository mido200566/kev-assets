"""Fetch fresh data and rematch. Run with: python -m kevassets.daily"""
import argparse
import sys
import time
from http.client import HTTPException
from pathlib import Path

from kevassets import fetch
from kevassets.db import (DATA, LIVE_NOTE, NVD_NOTICE, ROOT, connect, kev_rows,
                          read_csv, rebuild)
from kevassets.match import find_candidates

FETCH_ERRORS = (OSError, ValueError, KeyError, HTTPException)
NVD_DELAY = 6.5  # seconds. Without an API key the limit is about 5 requests per 30 s.
NVD_MAX_AGE = 7 * 24 * 3600  # re-ask NVD about a CVE once a week


def candidate_cves(inventory, kev_path):
    aliases = read_csv(DATA / "aliases.csv")
    kev = kev_rows(kev_path)
    cves = set()
    for row in read_csv(inventory):
        cves.update(find_candidates(row["vendor"], row["product"], aliases, kev))
    return sorted(cves)


def update_nvd(cves, folder, errors):
    failures_in_a_row = 0
    for cve in cves:
        path = folder / f"{cve}.json"
        if path.exists() and time.time() - path.stat().st_mtime < NVD_MAX_AGE:
            continue
        print(f"NVD {cve}", flush=True)
        try:
            fetch.fetch_nvd(cve, path)
            failures_in_a_row = 0
        except FETCH_ERRORS as error:
            errors.append(f"NVD {cve}: {error}")
            failures_in_a_row += 1
        if failures_in_a_row == 3:
            errors.append("NVD: stopped after 3 failures in a row")
            return
        time.sleep(NVD_DELAY)


def run(inventory, db_path, cache):
    errors = []
    kev_path = cache / "kev.json"
    epss_path = cache / "epss.json"
    try:
        fetch.fetch_kev(kev_path)
    except FETCH_ERRORS as error:
        errors.append(f"KEV: {error}")
    if not kev_path.exists():
        sys.exit(f"No KEV data yet, database left unchanged. {errors}")

    cves = candidate_cves(inventory, kev_path)
    update_nvd(cves, cache / "nvd", errors)
    try:
        fetch.fetch_epss(cves, epss_path)
    except FETCH_ERRORS as error:
        errors.append(f"EPSS: {error}")

    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(db_path)
    nvd_paths = [p for p in (cache / "nvd" / f"{c}.json" for c in cves) if p.exists()]
    rebuild(conn, inventory, kev_path, nvd_paths,
            epss_path if epss_path.exists() else None,
            note=LIVE_NOTE, errors=errors)
    conn.close()
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=DATA / "inventory.csv")
    parser.add_argument("--db", type=Path, default=ROOT / "out" / "live.db")
    parser.add_argument("--cache", type=Path, default=ROOT / "cache")
    args = parser.parse_args()
    errors = run(args.inventory, args.db, args.cache)
    for error in errors:
        print("ERROR", error)
    print(f"Done, {len(errors)} errors. Database: {args.db}")
    print(NVD_NOTICE)
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
