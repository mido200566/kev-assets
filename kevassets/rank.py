"""The patch list: one row per asset and CVE, sorted field by field."""
from kevassets.match import AFFECTED

QUERY = """
SELECT a.tag, a.name AS asset, a.criticality, a.internet_facing, s.vendor, s.product,
       s.version, m.cve, m.status, m.reason, k.name AS title, k.due_date, k.ransomware,
       e.probability AS epss
FROM matches m
JOIN software s ON s.id = m.software_id
JOIN assets a ON a.id = s.asset_id
JOIN kev k ON k.cve = m.cve
LEFT JOIN epss e ON e.cve = m.cve
"""


def sort_key(row):
    """Smaller sorts first. This order is a judgement call, not a score."""
    return (
        0 if row["status"] == AFFECTED else 1,
        0 if row["internet_facing"] else 1,
        0 if row["ransomware"] else 1,
        -row["criticality"],
        1.0 if row["epss"] is None else -row["epss"],  # missing EPSS sorts last
        row["due_date"],
        row["tag"],  # the last two only make ties stable
        row["cve"],
    )


def patch_list(conn, tag=None):
    """NOT_AFFECTED rows are left off. An asset+CVE pair appears once."""
    sql = QUERY + " WHERE m.status != 'NOT_AFFECTED'"
    params = []
    if tag:
        sql += " AND a.tag = ?"
        params.append(tag)
    rows = sorted((dict(r) for r in conn.execute(sql, params)), key=sort_key)
    best = {}
    for row in rows:
        best.setdefault((row["tag"], row["cve"]), row)  # first one is the worst case
    return list(best.values())


def not_mapped(conn):
    """Software with no alias and no exact KEV name: possible blind spots."""
    return [dict(r) for r in conn.execute(
        "SELECT a.tag, s.vendor, s.product, s.version FROM software s "
        "JOIN assets a ON a.id = s.asset_id WHERE s.mapped = 0 ORDER BY a.tag, s.product")]
