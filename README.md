# kev-assets

A small asset inventory that answers one question: **which of my machines have a
known-exploited vulnerability, and which should I patch first?**

It is a learning project (FastAPI + SQLite), not a replacement for a vulnerability scanner.

## Problem

The [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) lists CVEs
that are being exploited, but only by vendor and product name. It has no affected version ranges and
it does not know what you own. This project matches a plain inventory (vendor, product, version) to
KEV, checks versions against NVD data, and ranks the result. When it cannot tell, it says `UNKNOWN`.

Larger tools (Snipe-IT, Dependency-Track, Wazuh, CVE Prioritizer and others) are compared in
[SPEC.md](SPEC.md).

## Demo

Needs Python 3.12 or newer with `venv` (on Debian or Ubuntu: `sudo apt install python3-venv`).

Windows PowerShell:

```powershell
python demo.py
```

Linux:

```bash
python3 demo.py
```

The script creates `.venv`, installs the pinned packages (**the first run needs internet access to
PyPI**), then runs on local files only. No CISA, NVD or EPSS service is called. It prints the ranked
list and writes `out/labels.html`, a sheet of QR labels.

**All demo data is synthetic** except the KEV excerpt: hosts, installed versions, NVD version ranges
and EPSS values are invented. Do not base a patching decision on demo output.

First lines of the output:

```text
 # asset   CVE             status   net rw  crit  EPSS due        software
 1 KA-007  CVE-2024-21762  AFFECTED yes yes    3  0.94 2024-02-16 FortiOS 7.4.2
 2 KA-001  CVE-2021-42013  AFFECTED yes yes    3  0.63 2021-11-17 HTTP Server 2.4.49
 3 KA-001  CVE-2021-41773  AFFECTED yes yes    3  0.26 2021-11-17 HTTP Server 2.4.49
```

Commands below use `.venv/bin/python`. On Windows use `.venv\Scripts\python`.

```bash
.venv/bin/python -m kevassets.app        # web pages and JSON on http://127.0.0.1:8000
.venv/bin/python -m kevassets.evaluate   # the measurement below
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

Pages: `/`, `/assets/<tag>`, `/patch-list`. JSON: `/api/assets`, `/api/assets/<tag>`, `/api/patch-list`.

### Live data

```bash
.venv/bin/python -m kevassets.daily --inventory data/inventory.csv
.venv/bin/python -m kevassets.app --db out/live.db
.venv/bin/python -m kevassets.labels --db out/live.db
```

`daily` downloads KEV, asks NVD about candidate CVEs only (about one request per 6.5 seconds, no API
key) and EPSS scores. Responses are cached in `cache/`, which is not committed. An NVD answer is
reused for 7 days. If a download fails, the old copy is kept and the pages show `STALE DATA`.

To run it every day, add it to cron or Windows Task Scheduler yourself; nothing is installed for you.
Cron example, run from the repository folder path:

```text
0 7 * * * cd /path/to/kev-assets && .venv/bin/python -m kevassets.daily
```

Your own inventory is a CSV with the columns of [data/inventory.csv](data/inventory.csv): one row per
installed software. Names that differ from KEV or NVD need a row in [data/aliases.csv](data/aliases.csv).
Do not commit a real inventory.

## Method

1. **Normalise** names: lowercase, punctuation and spaces collapsed.
2. **Candidates:** look the vendor/product pair up in the alias table, otherwise require an exact KEV
   name. No fuzzy matching. Software with no match is listed as "no KEV name match".
   KEV sometimes files a CVE under a broad name ("Multiple Products", "Microsoft", "Apache"). Those
   alias rows are marked `catch_all`: if NVD has ranges for the CVE but none for this product, it is
   `NOT_AFFECTED`; if NVD has no ranges at all, it is `UNKNOWN`.
3. **Version check** against NVD `cpeMatch` ranges: `AFFECTED`, `NOT_AFFECTED` or `UNKNOWN`. Only
   dotted numbers are compared; `1.0.1f` or `13.1-48.47` give `UNKNOWN`. So do a short version that
   a bound only extends (`9` against `9.0.99`) and a year number against a build number
   (Exchange `15.2.986` against `2019`).
4. **Ranking** is a sort, not a score: AFFECTED before UNKNOWN, internet-facing first, known
   ransomware use first, higher criticality, higher EPSS, earlier KEV due date. The order is a
   judgement call. KEV due dates are deadlines for US federal agencies, used here as an urgency hint.

`NOT_AFFECTED` matches are left off the patch list but stay visible on the asset page.

## Results

### Synthetic test set

30 software rows, 38 (software, CVE) pairs, 23 of which need attention. "Needs attention" means
AFFECTED or UNKNOWN. The baseline flags every KEV entry whose product name contains the inventory
product name, ignoring versions.

| Method | Pairs flagged | Precision | Recall |
|---|---|---|---|
| Substring baseline | 37 | 0.54 | 0.87 |
| kev-assets | 22 | 0.95 | 0.91 |

Status counts: 16 AFFECTED, 6 UNKNOWN, 14 NOT_AFFECTED. 4 software rows had no KEV name match.

The spec targeted recall 1.00. **It was not met.** The three errors:

- Missed (2): the inventory says "Apache Tomcat", the alias table only knows "Tomcat".
- False alarm (1): Jenkins LTS 2.426.3. NVD-style data has separate LTS and weekly ranges; the
  matcher ignores the CPE edition field and applies the weekly range to the LTS release.

**How far to trust this:** the expected outcomes are **AI-drafted, not yet verified** against vendor
advisories. The same AI wrote the code, the synthetic ranges and the expected outcomes. The numbers
show that the logic behaves as described and where it fails. They do not measure accuracy on a real
network.

### Run with live data

Run once on 2026-12-22: real KEV (catalogue 2026.12.18), real NVD ranges and EPSS, on the same
**synthetic inventory**. Downloads finished with 0 errors. Live responses are not committed, and a
later run can give different numbers.

Against the same 38 AI-drafted pairs (only the CVEs in the KEV excerpt are counted):

| Method | Pairs flagged | Precision | Recall |
|---|---|---|---|
| Substring baseline | 37 | 0.54 | 0.87 |
| kev-assets, live NVD | 23 | 0.91 | 0.91 |

The same three errors as above, plus one false alarm: OpenSSL 3.0.13 is `UNKNOWN` for
CVE-2014-0160 (Heartbleed). The real NVD range ends at `1.0.1g`, and versions with letters are not
compared, so the matcher cannot rule it out. The synthetic fixture had hidden this.

On the full KEV catalogue the same inventory gave 161 matches: 46 AFFECTED, 48 UNKNOWN,
67 NOT_AFFECTED, for a patch list of 94 rows (48 UNKNOWN). An earlier run had only 118 matches
because the alias table lacked several KEV spellings; those CVEs were silently missed. The table
above did not change, because none of them are in the KEV excerpt it counts. The extra CVEs have **no expected
outcomes**, so their accuracy is PENDING.

## Limitations

- A wrong alias or an incomplete NVD range can give a false `NOT_AFFECTED`, which hides a real flaw.
- **KEV spells one product many ways, and a spelling missing from `aliases.csv` is silently missed,
  even for software that shows as mapped.** The "no KEV name match" list does not reveal this. The
  table was checked by eye against one catalogue version (2026.12.18) for the sample products only;
  new CVEs can arrive under new names.
- A missing alias for a product gives no match at all. Check the "no KEV name match" list.
- A catch-all entry is dropped as `NOT_AFFECTED` if NVD omits this product or uses another CPE name.
- The alias table lists only some CPE names (for example NetScaler ADC, not NetScaler Gateway).
- Numbering differences other than year against build (for example marketing against internal
  versions) can still give a wrong answer.
- Confluence Server rows also use the Data Center CPE, which can over-report.
- NVD AND/OR conditions ("only when running on ...") and the CPE edition field are ignored.
- Distro packages with backported fixes can show as AFFECTED.
- Versions should use the same numbering scheme as NVD.
- `STALE DATA` appears when a download failed or live data is more than 2 days old.
- The NVD terms of use have not been read and accepted yet (PENDING).
- NVD does not add version data to every CVE quickly; those rows stay `UNKNOWN`.
- The app has no login and listens only on 127.0.0.1. Do not expose it. So the QR codes open on the
  same computer only; scanning with a phone does not work in this version.
- Printing and scanning of the labels has not been tested (PENDING).
- One NVD response per CVE is assumed; very large sets would be slow without an API key.

## Data sources and notices

- **CISA KEV:** [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt).
  `data/kev_excerpt.json` holds selected entries and fields of one catalogue version. No endorsement
  by CISA or DHS is implied.
- **NVD:** This product uses the NVD API but is not endorsed or certified by the NVD.
- **EPSS:** scores come from [FIRST EPSS](https://www.first.org/epss/). Redistribution terms are not
  verified, so no real scores are committed.
- `data/nvd_synthetic.json` and `data/epss_synthetic.json` are invented test data.

## Licence

MIT, see [LICENSE](LICENSE). The licence covers the code, not third-party data.
