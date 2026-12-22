"""Download KEV, NVD and EPSS into a local cache. The cache is never committed.

A file is replaced only after a good download, so a failure keeps the old copy.
"""
import json
import urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
EPSS_URL = "https://api.first.org/data/v1/epss?cve="


def get_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": "kev-assets"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data), encoding="utf-8")
    temporary.replace(path)


def fetch_kev(path):
    data = get_json(KEV_URL)
    if not data.get("vulnerabilities") or "catalogVersion" not in data:
        raise ValueError("KEV response has an unexpected shape")
    save(path, data)


def fetch_nvd(cve, path):
    data = get_json(NVD_URL + cve)
    if "vulnerabilities" not in data:
        raise ValueError("NVD response has an unexpected shape")
    save(path, data)


def fetch_epss(cves, path):
    rows = []
    for start in range(0, len(cves), 100):  # keeps each address short
        rows += get_json(EPSS_URL + ",".join(cves[start:start + 100]))["data"]
    save(path, {"data": rows})
