"""Web pages and JSON. No login, so it only listens on 127.0.0.1."""
import argparse
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from kevassets.db import LIVE_NOTE, NVD_NOTICE, ROOT, connect
from kevassets.rank import not_mapped, patch_list

COLUMNS = ["tag", "cve", "status", "internet_facing", "ransomware", "criticality",
           "epss", "due_date", "product", "version", "reason"]


def table(rows, columns):
    """HTML table. Every value is escaped; tags link to the asset page."""
    head = "".join(f"<th>{escape(c)}</th>" for c in columns)
    body = ""
    for row in rows:
        cells = ""
        for column in columns:
            value = row[column]
            if column in ("internet_facing", "ransomware"):
                value = "yes" if value else "no"
            text = escape("-" if value is None else str(value))
            if column == "tag":
                text = f'<a href="/assets/{text}">{text}</a>'
            cells += f"<td>{text}</td>"
        body += f"<tr>{cells}</tr>"
    return f"<table border=1 cellpadding=4><tr>{head}</tr>{body}</table>"


def is_old(run):
    """Live data older than two days means the daily run is not happening."""
    age = datetime.now(timezone.utc) - datetime.fromisoformat(run["time"])
    return run["note"] == LIVE_NOTE and age > timedelta(days=2)


def page(conn, title, content):
    """Common layout with the data source, age and any fetch errors."""
    run = conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    banner = "No data loaded yet."
    if run:
        banner = f"KEV {run['kev_version']}, loaded {run['time']}. {run['note']}"
        if is_old(run):
            banner += " STALE DATA, older than 2 days: run the daily update."
        if run["errors"]:
            banner += f" STALE DATA, a fetch failed: {run['errors']}"
    return HTMLResponse(
        f"<!doctype html><meta charset='utf-8'><title>{escape(title)}</title>"
        f"<p><a href='/'>Assets</a> | <a href='/patch-list'>Patch list</a></p>"
        f"<p><b>{escape(banner)}</b></p><h1>{escape(title)}</h1>{content}"
        f"<hr><footer>{NVD_NOTICE}</footer>")


def create_app(db_path):
    app = FastAPI(title="kev-assets", docs_url=None, redoc_url=None)
    # Rejects other Host headers, so a web site cannot reach this app by DNS tricks.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    def database():
        return closing(connect(db_path))

    def assets(conn):
        return [dict(r) for r in conn.execute(
            "SELECT tag, name, owner_role, criticality, internet_facing FROM assets ORDER BY tag")]

    def one_asset(conn, tag):
        row = conn.execute("SELECT id, tag, name, owner_role, criticality, internet_facing "
                           "FROM assets WHERE tag = ?", (tag,)).fetchone()
        if row is None:
            raise HTTPException(404, "no such asset")
        asset = dict(row)
        asset["software"] = [dict(r) for r in conn.execute(
            "SELECT vendor, product, version FROM software WHERE asset_id = ?",
            (asset.pop("id"),))]
        # All matches, including NOT_AFFECTED, so a wrong "not affected" can be spotted.
        asset["matches"] = [dict(r) for r in conn.execute(
            "SELECT m.cve, m.status, s.product, s.version, m.reason FROM matches m "
            "JOIN software s ON s.id = m.software_id JOIN assets a ON a.id = s.asset_id "
            "WHERE a.tag = ? ORDER BY m.status, m.cve", (tag,))]
        return asset

    @app.get("/")
    def index():
        with database() as conn:
            content = table(assets(conn), ["tag", "name", "owner_role", "criticality",
                                           "internet_facing"])
            content += "<h2>No KEV name match</h2>"
            content += table(not_mapped(conn), ["tag", "vendor", "product", "version"])
            return page(conn, "Assets", content)

    @app.get("/assets/{tag}")
    def asset_page(tag: str):
        with database() as conn:
            asset = one_asset(conn, tag)
            content = (f"<p>{escape(asset['name'])}, owner: {escape(asset['owner_role'])}</p>"
                       "<h2>To patch or check, in order</h2>"
                       + table(patch_list(conn, tag), COLUMNS)
                       + "<h2>Software</h2>"
                       + table(asset["software"], ["vendor", "product", "version"])
                       + "<h2>All matches</h2>"
                       + table(asset["matches"], ["cve", "status", "product", "version", "reason"]))
            return page(conn, tag, content)

    @app.get("/patch-list")
    def patch_page():
        with database() as conn:
            return page(conn, "Patch list", table(patch_list(conn), COLUMNS))

    @app.get("/api/assets")
    def api_assets():
        with database() as conn:
            return assets(conn)

    @app.get("/api/assets/{tag}")
    def api_asset(tag: str):
        with database() as conn:
            return one_asset(conn, tag)

    @app.get("/api/patch-list")
    def api_patch_list():
        with database() as conn:
            return patch_list(conn)

    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=ROOT / "out" / "demo.db")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not args.db.exists():
        sys.exit(f"{args.db} not found. Run: python demo.py")
    uvicorn.run(create_app(args.db), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
