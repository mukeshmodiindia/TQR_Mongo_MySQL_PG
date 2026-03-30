"""
MySQL slow query log parser.

Supports:
  - Standard MySQL slow query log format (MySQL 5.7, 8.0, 8.4)
  - Percona Server extended slow query log fields
  - MariaDB slow query log

Standard format:
    # Time: 2024-01-01T00:00:00.000000Z
    # User@Host: myuser[myuser] @ localhost []  Id:    42
    # Query_time: 1.234567  Lock_time: 0.000123  Rows_sent: 10  Rows_examined: 50000
    # Rows_affected: 0
    SET timestamp=1704067200;
    SELECT * FROM orders WHERE status = 'pending' ORDER BY created_at DESC LIMIT 100;

Percona extensions include:
    # Bytes_sent: 1234
    # Tmp_tables: 1  Tmp_disk_tables: 0
    # Full_scan: Yes  Full_join: No
    # Filesort: Yes  Filesort_on_disk: No
    # InnoDB_pages_distinct: 42
    # Schema: mydb  Last_errno: 0
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Generator, List, Optional

from tqr.models import DBType, QueryEntry
from tqr.utils.fingerprint import fingerprint_sql, readable_fingerprint_sql


# ---------------------------------------------------------------------------
# Header field patterns
# ---------------------------------------------------------------------------

_TIME_RE = re.compile(
    r"#\s*Time:\s*(?P<ts>[\d\-T:.Z+]+)"
)
_USER_HOST_RE = re.compile(
    r"#\s*User@Host:\s*(?P<user>[^\[]+)\[(?P<db>[^\]]*)\]\s*@\s*(?P<host>\S+)"
    r"(?:\s+Id:\s*(?P<conn_id>\d+))?"
)
_QUERY_TIME_RE = re.compile(
    r"#\s*Query_time:\s*(?P<qt>[\d.]+)"
    r"\s+Lock_time:\s*(?P<lt>[\d.]+)"
    r"\s+Rows_sent:\s*(?P<rs>\d+)"
    r"\s+Rows_examined:\s*(?P<re>\d+)"
)
_ROWS_AFFECTED_RE = re.compile(r"#\s*Rows_affected:\s*(?P<ra>\d+)")
_SCHEMA_RE = re.compile(r"#\s*Schema:\s*(?P<schema>\S+)")
_BYTES_SENT_RE = re.compile(r"#\s*Bytes_sent:\s*(?P<bs>\d+)")
_TMP_TABLES_RE = re.compile(r"#\s*Tmp_tables:\s*(?P<tt>\d+)")
_FULL_SCAN_RE = re.compile(r"#\s*Full_scan:\s*(?P<fs>Yes|No)", re.IGNORECASE)
_FILESORT_RE = re.compile(r"#\s*Filesort:\s*(?P<fs>Yes|No)", re.IGNORECASE)
_FILESORT_DISK_RE = re.compile(r"#\s*Filesort_on_disk:\s*(?P<fs>Yes|No)", re.IGNORECASE)
_INNODB_PAGES_RE = re.compile(r"#\s*InnoDB_pages_distinct:\s*(?P<ip>\d+)")

_SET_TS_RE = re.compile(r"SET\s+timestamp=\d+", re.IGNORECASE)
_USE_DB_RE = re.compile(r"^USE\s+`?(\w+)`?\s*;?\s*$", re.IGNORECASE)
_ADMIN_CMD_RE = re.compile(r"#\s*administrator command:", re.IGNORECASE)


class _SlowQueryBlock:
    """Mutable accumulator for one slow-query block."""
    def __init__(self):
        self.timestamp: Optional[str] = None
        self.user: Optional[str] = None
        self.host: Optional[str] = None
        self.database: Optional[str] = None
        self.query_time: float = 0.0
        self.lock_time: float = 0.0
        self.rows_sent: int = 0
        self.rows_examined: int = 0
        self.rows_affected: int = 0
        self.tmp_tables: int = 0
        self.full_scan: bool = False
        self.filesort: bool = False
        self.filesort_disk: bool = False
        self.innodb_pages: int = 0
        self.sql_lines: List[str] = []

    def sql(self) -> str:
        return " ".join(self.sql_lines).strip()

    def is_valid(self) -> bool:
        return bool(self.sql_lines) and self.query_time >= 0


def _build_entry(block: _SlowQueryBlock) -> Optional[QueryEntry]:
    sql = block.sql()
    if not sql or _SET_TS_RE.match(sql) or _ADMIN_CMD_RE.search(sql):
        return None

    fp_hash, fp_readable = fingerprint_sql(sql)

    # Detect plan hints from Percona extensions
    plan_summary = ""
    if block.full_scan:
        plan_summary = "ALL"

    # Detect table name (heuristic)
    collection = _extract_table(sql)

    return QueryEntry(
        db_type=DBType.MYSQL,
        timestamp=block.timestamp,
        database=block.database,
        collection=collection,
        operation=_detect_sql_op(sql),
        raw_query=sql[:4000],
        fingerprint=fp_hash,
        duration_ms=block.query_time * 1000,
        lock_time_ms=block.lock_time * 1000,
        rows_examined=block.rows_examined,
        rows_sent=block.rows_sent,
        rows_affected=block.rows_affected,
        plan_summary=plan_summary,
        user=block.user,
        host=block.host,
    )


_FROM_RE = re.compile(
    r"\bFROM\s+`?(?P<tbl>\w+)`?(?:\s+(?:AS\s+)?\w+)?",
    re.IGNORECASE,
)
_UPDATE_RE = re.compile(r"\bUPDATE\s+`?(?P<tbl>\w+)`?", re.IGNORECASE)
_INSERT_RE = re.compile(r"\bINSERT\s+(?:INTO\s+)?`?(?P<tbl>\w+)`?", re.IGNORECASE)
_DELETE_RE = re.compile(r"\bDELETE\s+FROM\s+`?(?P<tbl>\w+)`?", re.IGNORECASE)


def _extract_table(sql: str) -> Optional[str]:
    for pattern in (_DELETE_RE, _UPDATE_RE, _INSERT_RE, _FROM_RE):
        m = pattern.search(sql)
        if m:
            return m.group("tbl")
    return None


def _detect_sql_op(sql: str) -> str:
    s = sql.lstrip().upper()
    for kw in ("SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "CALL",
               "EXPLAIN", "CREATE", "DROP", "ALTER", "TRUNCATE"):
        if s.startswith(kw):
            return kw.lower()
    return "query"


# ---------------------------------------------------------------------------
# Main parser
# ---------------------------------------------------------------------------

def parse_mysql_slow_log(
    path: str,
    min_duration_ms: float = 0,
    max_entries: Optional[int] = None,
) -> Generator[QueryEntry, None, None]:
    """
    Parse a MySQL slow query log file, yielding QueryEntry objects.

    Args:
        path: Path to the slow query log file.
        min_duration_ms: Skip entries faster than this threshold.
        max_entries: Stop after yielding this many entries.
    """
    count = 0
    current: Optional[_SlowQueryBlock] = None
    current_db: Optional[str] = None  # tracks last USE statement

    with open(path, "r", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\n")

            # -- Block separator: new query block starts with "# Time:" or "# User@Host:"
            if line.startswith("# Time:"):
                if current and current.is_valid():
                    entry = _build_entry(current)
                    if entry and entry.duration_ms >= min_duration_ms:
                        yield entry
                        count += 1
                        if max_entries and count >= max_entries:
                            return
                current = _SlowQueryBlock()
                m = _TIME_RE.match(line)
                if m:
                    current.timestamp = m.group("ts")
                continue

            if line.startswith("# User@Host:"):
                if current is None:
                    current = _SlowQueryBlock()
                m = _USER_HOST_RE.match(line)
                if m:
                    current.user = m.group("user").strip()
                    current.host = m.group("host").strip()
                    current.database = m.group("db").strip() or current_db
                continue

            if line.startswith("# Query_time:"):
                if current is None:
                    current = _SlowQueryBlock()
                m = _QUERY_TIME_RE.match(line)
                if m:
                    current.query_time = float(m.group("qt"))
                    current.lock_time = float(m.group("lt"))
                    current.rows_sent = int(m.group("rs"))
                    current.rows_examined = int(m.group("re"))
                continue

            if line.startswith("# Rows_affected:"):
                if current:
                    m = _ROWS_AFFECTED_RE.match(line)
                    if m:
                        current.rows_affected = int(m.group("ra"))
                continue

            if line.startswith("# Schema:"):
                if current:
                    m = _SCHEMA_RE.match(line)
                    if m:
                        current.database = m.group("schema")
                continue

            if line.startswith("# Tmp_tables:"):
                if current:
                    m = _TMP_TABLES_RE.match(line)
                    if m:
                        current.tmp_tables = int(m.group("tt"))
                continue

            if line.startswith("# Full_scan:"):
                if current:
                    m = _FULL_SCAN_RE.match(line)
                    if m:
                        current.full_scan = m.group("fs").lower() == "yes"
                continue

            if line.startswith("# Filesort:"):
                if current:
                    m = _FILESORT_RE.match(line)
                    if m:
                        current.filesort = m.group("fs").lower() == "yes"
                continue

            if line.startswith("# Filesort_on_disk:"):
                if current:
                    m = _FILESORT_DISK_RE.match(line)
                    if m:
                        current.filesort_disk = m.group("fs").lower() == "yes"
                continue

            if line.startswith("# InnoDB_pages_distinct:"):
                if current:
                    m = _INNODB_PAGES_RE.match(line)
                    if m:
                        current.innodb_pages = int(m.group("ip"))
                continue

            if line.startswith("#"):
                # Unknown comment line - skip
                continue

            # USE database statement
            mu = _USE_DB_RE.match(line)
            if mu:
                current_db = mu.group(1)
                if current:
                    current.database = current_db
                continue

            # SET timestamp= lines
            if _SET_TS_RE.match(line.strip()):
                continue

            # Actual SQL line
            if current is not None:
                current.sql_lines.append(line)

    # Flush last block
    if current and current.is_valid():
        entry = _build_entry(current)
        if entry and entry.duration_ms >= min_duration_ms:
            yield entry


def parse_mysql_slow_log_list(
    path: str,
    min_duration_ms: float = 0,
    max_entries: Optional[int] = None,
) -> List[QueryEntry]:
    return list(parse_mysql_slow_log(path, min_duration_ms, max_entries))
