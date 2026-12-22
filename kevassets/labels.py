"""Printable HTML sheet of QR codes. A code holds only the asset page address.

python -m kevassets.labels --db out/live.db
"""
import argparse
import sys
from html import escape
from pathlib import Path

import qrcode
from qrcode.image.svg import SvgPathImage

from kevassets.db import ROOT, connect

STYLE = """body{font-family:sans-serif}
.label{display:inline-block;width:45mm;margin:3mm;padding:2mm;border:1px solid #000;
text-align:center;break-inside:avoid}
.label svg{width:35mm;height:35mm}"""


def asset_url(base_url, tag):
    return f"{base_url.rstrip('/')}/assets/{tag}"


def write_sheet(conn, path, base_url="http://127.0.0.1:8000"):
    labels = []
    for asset in conn.execute("SELECT tag FROM assets ORDER BY tag"):
        image = qrcode.make(asset_url(base_url, asset["tag"]), image_factory=SvgPathImage)
        svg = image.to_string(encoding="unicode")
        labels.append(f'<div class="label">{svg}<div>{escape(asset["tag"])}</div></div>')
    path.write_text(f"<!doctype html><meta charset='utf-8'><title>Asset labels</title>"
                    f"<style>{STYLE}</style>{''.join(labels)}", encoding="utf-8")
    return len(labels)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=ROOT / "out" / "demo.db")
    parser.add_argument("--out", type=Path, default=ROOT / "out" / "labels.html")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    if not args.db.exists():
        sys.exit(f"{args.db} not found")
    conn = connect(args.db)
    print(f"{write_sheet(conn, args.out, args.base_url)} labels written to {args.out}")
    conn.close()


if __name__ == "__main__":
    main()
