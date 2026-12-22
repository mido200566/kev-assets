# kev-assets: SPEC

Status: **Approved**. Sources checked 2026-12-22. This is the plan written before the build; measured results are in [README.md](README.md).

## 1. Existing work and what this adds

| Work | What it does | Gap for this project |
|---|---|---|
| [Snipe-IT](https://github.com/grokability/snipe-it) (AGPL-3.0, active) | Mature asset inventory with QR labels | I found no built-in KEV matching (searched, not exhaustively) |
| [Dependency-Track](https://dependencytrack.org/news/dependency-track-5-1) | Component/SBOM vulnerability tracking with KEV and EPSS | Built for software components, far larger than needed here |
| [Wazuh](https://documentation.wazuh.com/current/getting-started/use-cases/vulnerability-detection.html) | Agent-based endpoint vulnerability detection | Needs agents and a server stack |
| [CVE Prioritizer](https://github.com/TURROKS/CVE_Prioritizer) (BSD-3) | Ranks a list of CVEs for patching | Takes CVE IDs, not an asset inventory |
| [COVER2](https://github.com/tronplex/COVER2) (no licence reported by GitHub) | CPE inventory to NVD + KEV report | Closest match. CLI report; needs CPE strings. No code is copied from it |
| [runZero KEV Collider](https://www.runzero.com/blog/how-to-use-the-kev-collider/) | Analysis of KEV with other open data | Not an inventory matcher |

**Honest position:** this is not a new idea and does not compete with the tools above. It adds a small,
readable learning implementation that (a) goes from a plain vendor/product/version inventory to a ranked
list, (b) says why each row matched and why it is ranked there, (c) shows "UNKNOWN" instead of guessing
when versions cannot be checked, and (d) measures its matching against a naive baseline.

## 2. Scope (build in this order)

**v0, smallest end-to-end:** load a synthetic CSV inventory into SQLite; load a saved KEV snapshot; match
vendor + product through an alias table; print a ranked list; one-command offline demo. All matches are
UNKNOWN version status.

**v1:** NVD version check; EPSS; FastAPI pages (asset list, asset detail, patch list, JSON); QR label sheet;
daily run; tests, pinned dependencies, GitHub Actions, README, EXPLAIN.md.

## 3. Data sources and licences

| Source | Used for | Terms | Verification |
|---|---|---|---|
| [CISA KEV JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | Exploited CVEs, due date, ransomware flag | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt). No CISA logo or DHS seal, no implied endorsement. Third-party links keep their own terms | VERIFIED at source. Feed seen: version 2026.12.18, 1861 entries |
| [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | Affected CPE version ranges | [Terms of use](https://nvd.nist.gov/developers/terms-of-use): expected to require a "not endorsed or certified by the NVD" notice and to rate-limit requests | UNVERIFIED: the page could not be retrieved. PENDING: not yet read |
| [FIRST EPSS](https://www.first.org/epss/) | Exploitation probability | [FAQ](https://www.first.org/epss/faq): free to use, attribution requested. No named licence found | PARTLY VERIFIED: redistribution terms UNVERIFIED |
| Inventory | Demo and tests | Written for this project, **SYNTHETIC**, fake hosts and tags | n/a |

Fixtures: a KEV excerpt may be committed (CC0). NVD and EPSS test fixtures are small **synthetic** files
in the real response shape until their terms are confirmed. Live responses are cached locally, not committed.

NVD caveat: since 2026-04-15 NVD enriches only prioritised CVEs
([NIST notice](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth)).
KEV entries are first priority, but a new one can still lack CPE data for a while.

## 4. Architecture

```
inventory.csv -> SQLite <- fetch.py (KEV; NVD and EPSS only for candidate CVEs)
                   |
               match.py -> rank.py -> FastAPI pages / JSON / CLI list
labels.py -> printable HTML sheet of QR codes
```

Tables: `assets(tag, name, owner_role, criticality 1-3, internet_facing)`,
`software(asset_id, vendor, product, version)`, `aliases(vendor, product, kev_vendor, kev_product, cpe_vendor,
cpe_product)`, `kev`, `nvd_ranges`, `epss`, `matches`, `runs`. Plain `sqlite3` with `?` parameters, no ORM.

### Matching (KEV has names only, no version ranges)

1. **Normalise** names: lowercase, trim, collapse spaces and punctuation.
2. **Candidate:** look the pair up in `aliases`, else exact match to KEV `vendorProject` + `product`.
   No fuzzy matching. Unmatched software goes to a "not mapped" report so gaps are visible, not silent.
3. **Version check:** for each candidate CVE, read NVD `cpeMatch` entries with `vulnerable: true` whose CPE
   vendor and product equal the alias row. Compare with `versionStart/End Including/Excluding`, or the exact
   version in the CPE string.
4. **Result**, stored with its reason:
   - AFFECTED: version falls in a listed range.
   - NOT_AFFECTED: NVD has usable ranges for this product and the version is outside all of them.
     Kept and viewable, left off the patch list.
   - UNKNOWN: no NVD data, no matching CPE, no inventory version, or a version that cannot be parsed.
     Stays on the list, labelled "check vendor advisory".

Version comparison: split on dots, compare integers, pad with zeros. Anything with letters or build
suffixes is UNKNOWN. Known limits: nested AND/OR ("running on") conditions are ignored, and backported
distro fixes can show as AFFECTED.

### Ranking

A sort order, not an invented weighted score. One row per asset + CVE, compared field by field:

1. AFFECTED before UNKNOWN
2. internet-facing before internal
3. known ransomware use before not
4. asset criticality, high first
5. EPSS probability, high first (missing sorts last)
6. KEV `dueDate`, earliest first

The page shows these six values on each row. KEV due dates are deadlines set for US federal agencies and
are used here only as an urgency hint. The order is a judgement call and is stated as such.

### Daily run

`python -m kevassets.daily`: fetch KEV, fetch NVD/EPSS for candidates, rematch in one transaction, record
catalogue version, counts and errors in `runs`. If a fetch fails, keep the previous data and show it as
stale. Scheduled locally with Task Scheduler or cron (documented, not installed by the project). CI tests
never call live services.

### QR labels

The `qrcode` library encodes only `BASE_URL/assets/<tag>`, no asset details. Output is an HTML sheet for
browser printing. The app has no login, so it binds to 127.0.0.1; phone scanning would need a LAN
address; that is not offered. Not to be exposed to the internet.

## 5. Success metric

- **Demo:** one command, offline, from a clean clone to a ranked list and label sheet. PENDING.
- **Matching:** on a synthetic test set of about 30 software rows with expected CVE-level outcomes,
  report precision and recall of "needs attention" (AFFECTED or UNKNOWN), against a naive substring
  product match. Target: recall 1.00, precision above the baseline. PENDING.
- Also report the counts of UNKNOWN and not-mapped rows, so high recall cannot hide behind UNKNOWN.

Expected outcomes are drafted by AI and labelled "AI-drafted" until the author checks each against the
vendor advisory. A small synthetic set says nothing about accuracy on a real network.

## 6. Out of scope

Network discovery or scanning, agents, patch deployment, user accounts, cloud hosting, SBOM import,
non-KEV CVEs, fuzzy or ML matching, distro backport handling, private code or data from any organisation.

## 7. Risks

- **False "not affected" (biggest):** a wrong alias or incomplete NVD range hides an exploited flaw.
  Mitigation: UNKNOWN when in doubt, tests on range boundaries, NOT_AFFECTED stays viewable.
- A wrong or missing name mapping gives no match at all. Mitigation: the not-mapped report.
- NVD outages, rate limits or format changes. Mitigation: cache, staleness notice.
- "Just another CVE matcher". Mitigation: be upfront, lead with the measured matching and its failures.

## 8. Decisions

- Ranking order as in section 4.
- No NVD API key; keyless requests at a low rate.
- The app binds to 127.0.0.1 only.
- Licence: MIT.
