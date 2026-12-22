"""SQLite schema and loading. Plain sqlite3 with ? parameters."""
import csv
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from kevassets.match import rematch

NVD_NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
LIVE_NOTE = "Live KEV, NVD and EPSS data"
ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (id INTEGER PRIMARY KEY, tag TEXT UNIQUE, name TEXT,
    owner_role TEXT, criticality INTEGER, internet_facing INTEGER);
CREATE TABLE IF NOT EXISTS software (id INTEGER PRIMARY KEY, asset_id INTEGER, vendor TEXT,
    product TEXT, version TEXT, mapped INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS aliases (vendor TEXT, product TEXT, kev_vendor TEXT,
    kev_product TEXT, cpe_vendor TEXT, cpe_product TEXT, catch_all TEXT);
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT,
    due_date TEXT, ransomware INTEGER);
CREATE TABLE IF NOT EXISTS nvd_ranges (cve TEXT, cpe_vendor TEXT, cpe_product TEXT, exact TEXT,
    update_label TEXT, start_inc TEXT, start_exc TEXT, end_inc TEXT, end_exc TEXT);
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, probability REAL);
CREATE TABLE IF NOT EXISTS matches (software_id INTEGER, cve TEXT, status TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, time TEXT, kev_version TEXT,
    note TEXT, assets INTEGER, matches INTEGER, errors TEXT);
"""


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    # The aliases table is reloaded on every run, so recreating it loses nothing.
    columns = [r["name"] for r in conn.execute("PRAGMA table_info(aliases)")]
    if columns and "catch_all" not in columns:
        conn.execute("DROP TABLE aliases")
    conn.executescript(SCHEMA)
    return conn


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def kev_rows(path):
    return [{"cve": v["cveID"], "vendor": v["vendorProject"], "product": v["product"],
             "name": v["vulnerabilityName"], "due_date": v["dueDate"],
             "ransomware": int(v.get("knownRansomwareCampaignUse") == "Known")}
            for v in read_json(path)["vulnerabilities"]]


def load_inventory(conn, path):
    """One CSV row per installed software. Asset columns repeat on each row."""
    seen = {}
    for row in read_csv(path):
        tag = row["tag"]
        if not re.fullmatch(r"[A-Za-z0-9-]+", tag):
            raise ValueError(f"bad asset tag: {tag!r} (letters, digits and - only)")
        if row["criticality"] not in ("1", "2", "3"):
            raise ValueError(f"{tag}: criticality must be 1, 2 or 3")
        if row["internet_facing"] not in ("yes", "no"):
            raise ValueError(f"{tag}: internet_facing must be yes or no")
        asset = (tag, row["name"], row["owner_role"], int(row["criticality"]),
                 int(row["internet_facing"] == "yes"))
        if tag not in seen:
            cursor = conn.execute("INSERT INTO assets (tag, name, owner_role, criticality, "
                                  "internet_facing) VALUES (?, ?, ?, ?, ?)", asset)
            seen[tag] = (cursor.lastrowid, asset)
        elif seen[tag][1] != asset:
            raise ValueError(f"{tag}: asset columns differ between rows")
        conn.execute("INSERT INTO software (asset_id, vendor, product, version) VALUES (?, ?, ?, ?)",
                     (seen[tag][0], row["vendor"], row["product"], row["version"].strip()))


def load_nvd(conn, path):
    """Read one NVD CVE API 2.0 response. Only 'vulnerable' CPE matches are kept."""
    for item in read_json(path)["vulnerabilities"]:
        cve = item["cve"]
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if not match.get("vulnerable"):
                        continue
                    # cpe:2.3:part:vendor:product:version:update:...
                    cpe = match["criteria"].split(":")
                    conn.execute("INSERT INTO nvd_ranges VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (
                        cve["id"], cpe[3], cpe[4], cpe[5], cpe[6],
                        match.get("versionStartIncluding"), match.get("versionStartExcluding"),
                        match.get("versionEndIncluding"), match.get("versionEndExcluding")))


def rebuild(conn, inventory, kev_path, nvd_paths=(), epss_path=None,
            aliases=DATA / "aliases.csv", note="", errors=()):
    """Reload every table and rematch in one transaction: all of it or nothing."""
    with conn:
        for table in ("assets", "software", "aliases", "kev", "nvd_ranges", "epss"):
            conn.execute(f"DELETE FROM {table}")  # fixed names, not user input
        load_inventory(conn, inventory)
        for row in read_csv(aliases):
            conn.execute("INSERT INTO aliases VALUES (:vendor, :product, :kev_vendor, "
                         ":kev_product, :cpe_vendor, :cpe_product, :catch_all)", row)
        for row in kev_rows(kev_path):
            conn.execute("INSERT INTO kev VALUES (:cve, :vendor, :product, :name, "
                         ":due_date, :ransomware)", row)
        for path in nvd_paths:
            load_nvd(conn, path)
        if epss_path:
            for row in read_json(epss_path)["data"]:
                conn.execute("INSERT OR REPLACE INTO epss VALUES (?, ?)",
                             (row["cve"], float(row["epss"])))
        rematch(conn)
        conn.execute(
            "INSERT INTO runs (time, kev_version, note, assets, matches, errors) VALUES "
            "(?, ?, ?, (SELECT COUNT(*) FROM assets), (SELECT COUNT(*) FROM matches), ?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"),
             read_json(kev_path)["catalogVersion"], note, "; ".join(errors)))


def rebuild_from_fixtures(conn):
    """The offline demo data: synthetic inventory, NVD and EPSS; KEV excerpt."""
    rebuild(conn, DATA / "inventory.csv", DATA / "kev_excerpt.json",
            [DATA / "nvd_synthetic.json"], DATA / "epss_synthetic.json",
            note="SYNTHETIC demo data: inventory, NVD ranges and EPSS values are invented")
