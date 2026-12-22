"""Match inventory software to KEV entries, then check the version."""
import re

from kevassets.versions import compare, parse

AFFECTED = "AFFECTED"
NOT_AFFECTED = "NOT_AFFECTED"
UNKNOWN = "UNKNOWN"


def normalise(name):
    """Lowercase, and turn any run of spaces or punctuation into one space."""
    return re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()


def find_candidates(vendor, product, aliases, kev_entries):
    """Return {cve: (set of (cpe_vendor, cpe_product), catch_all)} for one row.

    Alias rows are used first. Without one, the names must equal the KEV names
    (after normalise), and the CPE set stays empty. No fuzzy matching.
    """
    pair = (normalise(vendor), normalise(product))
    targets = {}  # (kev vendor, kev product) -> set of CPE pairs
    catch_all = set()  # KEV names like "Multiple Products" that cover other software too
    for alias in aliases:
        if (normalise(alias["vendor"]), normalise(alias["product"])) == pair:
            key = (normalise(alias["kev_vendor"]), normalise(alias["kev_product"]))
            targets.setdefault(key, set()).add((alias["cpe_vendor"], alias["cpe_product"]))
            if alias["catch_all"] == "yes":
                catch_all.add(key)
    if not targets:
        targets = {pair: set()}

    # A CVE gets all CPE pairs of this row, not only those of one KEV spelling.
    all_cpes = set().union(*targets.values())
    found = {}
    for entry in kev_entries:
        key = (normalise(entry["vendor"]), normalise(entry["product"]))
        if key in targets:
            found[entry["cve"]] = (all_cpes, key in catch_all)
    return found


def is_year(number):
    return 1990 <= number <= 2100


def comparable(version, bound):
    """False when comparing the two numbers could give a wrong answer."""
    # "9" or "2.4" may be any 9.x or 2.4.x release, compared with 9.0.99 or 2.4.49.
    if len(version) < len(bound) and bound[:len(version)] == version:
        return False
    # Different numbering, for example Exchange build 15.2 against product year 2019.
    return is_year(version[0]) == is_year(bound[0])


def in_range(version, row):
    """True, False, or None (cannot tell) for one NVD cpeMatch row."""
    if row["exact"] == "-":
        return None
    exact = None if row["exact"] == "*" else row["exact"]
    checks = [
        (exact, lambda c: c == 0),
        (row["start_inc"], lambda c: c >= 0),
        (row["start_exc"], lambda c: c > 0),
        (row["end_inc"], lambda c: c <= 0),
        (row["end_exc"], lambda c: c < 0),
    ]
    unsure = False
    for bound, passes in checks:
        if bound is None:
            continue
        number = parse(bound)
        if number is None or not comparable(version, number):
            unsure = True
        elif not passes(compare(version, number)):
            return False  # one failed bound is enough to be outside
    # An exact version with an update label (beta, CU12) cannot be confirmed.
    if exact and row["update_label"] not in ("*", "-"):
        unsure = True
    return None if unsure else True


def describe(row):
    """Short text for one range, used in the stored reason."""
    if row["exact"] != "*":
        return "version " + row["exact"]
    parts = []
    for key, sign in (("start_inc", ">="), ("start_exc", ">"), ("end_inc", "<="), ("end_exc", "<")):
        if row[key]:
            parts.append(sign + " " + row[key])
    return ", ".join(parts) or "all versions"


def check_version(version_text, rows):
    """Return (status, reason). rows are the NVD ranges for this CVE and product."""
    version = parse(version_text)
    if not version_text:
        return UNKNOWN, "no version in inventory"
    if version is None:
        return UNKNOWN, f"version '{version_text}' cannot be compared"
    if not rows:
        return UNKNOWN, "no NVD range for this product"
    results = [(in_range(version, row), row) for row in rows]
    for result, row in results:
        if result is True:
            return AFFECTED, f"{version_text} is in NVD range: {describe(row)}"
    if any(result is None for result, _ in results):
        return UNKNOWN, "an NVD range cannot be compared"
    return NOT_AFFECTED, f"{version_text} is outside all NVD ranges"


def rematch(conn):
    """Rebuild the matches table. The caller handles the transaction."""
    conn.execute("DELETE FROM matches")
    aliases = conn.execute("SELECT * FROM aliases").fetchall()
    kev = conn.execute("SELECT * FROM kev").fetchall()
    for item in conn.execute("SELECT * FROM software").fetchall():
        found = find_candidates(item["vendor"], item["product"], aliases, kev)
        pair = (normalise(item["vendor"]), normalise(item["product"]))
        has_alias = any((normalise(a["vendor"]), normalise(a["product"])) == pair for a in aliases)
        conn.execute("UPDATE software SET mapped = ? WHERE id = ?",
                     (int(bool(found) or has_alias), item["id"]))
        for cve, (cpes, catch_all) in found.items():
            all_ranges = conn.execute("SELECT * FROM nvd_ranges WHERE cve = ?", (cve,)).fetchall()
            ranges = [r for r in all_ranges if (r["cpe_vendor"], r["cpe_product"]) in cpes]
            if catch_all and all_ranges and not ranges:
                # NVD says which products the catch-all entry is about, and this is not one.
                status, reason = NOT_AFFECTED, "catch-all KEV entry, NVD lists other products only"
            else:
                status, reason = check_version(item["version"], ranges)
            conn.execute("INSERT INTO matches VALUES (?, ?, ?, ?)",
                         (item["id"], cve, status, reason))
