import json

import pytest

from kevassets.db import DATA, connect, read_csv, rebuild
from kevassets.match import find_candidates


@pytest.mark.parametrize("vendor, product, kev_product", [
    ("Fortinet", "FortiOS", "Multiple Products"),
    ("Roundcube", "Webmail", "Webmail"),
    ("Citrix", "NetScaler ADC", "NetScaler"),
    ("Citrix", "NetScaler ADC", "NetScaler ADC and Gateway"),
    ("GitLab", "GitLab", "Community and Enterprise Editions"),
    ("Microsoft", "Exchange Server", "Exchange"),
    ("Microsoft", "Exchange Server", "Microsoft"),
    ("Apache", "HTTP Server", "Apache"),
    ("Atlassian", "Confluence Server", "Multiple Products"),
])
def test_kev_spelling_is_matched(vendor, product, kev_product):
    entry = {"cve": "CVE-1", "vendor": vendor, "product": kev_product}
    assert "CVE-1" in find_candidates(vendor, product, read_csv(DATA / "aliases.csv"), [entry])


@pytest.mark.parametrize("cpe, expected", [
    ("fortinet:fortios", "AFFECTED"),
    ("fortinet:fortiweb", "NOT_AFFECTED"),
    (None, "UNKNOWN"),  # NVD has no data yet: do not drop it
])
def test_catch_all_entry_is_filtered_by_nvd_product(tmp_path, cpe, expected):
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"catalogVersion": "test", "vulnerabilities": [{
        "cveID": "CVE-1", "vendorProject": "Fortinet", "product": "Multiple Products",
        "vulnerabilityName": "test", "dueDate": "2024-01-01"}]}), encoding="utf-8")
    matches = [{"vulnerable": True, "criteria": f"cpe:2.3:o:{cpe}:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "8.0.0"}] if cpe else []
    nvd = tmp_path / "nvd.json"
    nvd.write_text(json.dumps({"vulnerabilities": [{"cve": {
        "id": "CVE-1", "configurations": [{"nodes": [{"cpeMatch": matches}]}]}}]}), encoding="utf-8")
    conn = connect(tmp_path / "t.db")
    rebuild(conn, DATA / "inventory.csv", kev, [nvd])
    assert [r["status"] for r in conn.execute("SELECT status FROM matches")] == [expected]
    conn.close()
