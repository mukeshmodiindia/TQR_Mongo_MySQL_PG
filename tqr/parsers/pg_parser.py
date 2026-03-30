"""
PostgreSQL slow query log parser.

Supports two data sources:

1. **pg_log files** (log_min_duration_statement based)
   Format:
     2024-01-01 00:00:00.000 UTC [1234] user@mydb LOG:  duration: 2500.123 ms
         statement: SELECT * FROM orders WHERE status = $1 ORDER BY created_at LIMIT 100;

   Or with log_line_prefix = '%t [%p] %u@%d ':
     2024-01-01 00:00:00.000 UTC [12345] appuser@mydb LOG:  duration: 150.234 ms  statement: ...

2. **pg_stat_statements CSV export**
   Columns: userid,dbid,queryid,query,calls,total_exec_time,min_exec_time,max_exec_time,
             mean_exec_time,stddev_exec_time,rows,shared_blks_hit,shared_blks_read,
             shared_blks_dirtied,shared_blks_written,local_blks_hit,local_blks_read,
             local_blks_dirtied,local_blks_written,temp_blks_read,temp_blks_written,
             blk_read_time,blk_write_time,wal_records,wal_fpi,wal_bytes

3. **Auto-explain JSON** (auto_explain module output)
"""
from __future__ import annotations

import csv
import json
import re
from io import StringIO
from pathlib import Path
from typing import Generator, List, Optional

from tqr.models import DBType, QueryEntry
from tqr.utils.fingerprint import fingerprint_sql, readable_fingerprint_sql


# ---------------------------------------------------------------------------
# pg_log patterns
# ---------------------------------------------------------------------------

# Matches lines like:
#   2024-01-01 00:00:00.000 UTC [1234] user@db LOG:  duration: 123.456 ms  statement: ...
# Also handles single-line and multi-line statement continuations
_LOG_DURATION_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}\s+[\d:.,]+\s+\w+)\s+"
    r"\[(?P<pid>\d+)\]\s+"
    r"(?:(?P<user>\w+)@(?P<db>\w+)\s+)?"
    r"LOG:\s+duration:\s+(?P<dur>[\d.]+)\s+ms\s+"
    r"(?:statement|execute[^:]*)?:\s*(?P<sql>.+)",
    re.IGNORECASE,
)

# Continuation line for multi-line statements (PostgreSQL may wrap)
_CONTINUATION_RE = re.compile(
    r"^\s{8,}(?P<sql>.+)"
)

# For log_line_prefix variations
_DURATION_ONLY_RE = re.compile(
    r"LOG:\s+duration:\s+(?P<dur>[\d.]+)\s+ms\s+(?:statement|execute[^:]*)?:\s*(?P<sql>.+)",
    re.IGNORECASE,
)

# auto_explain JSON marker
_AUTO_EXPLAIN_RE = re.compile(r'"Plan"\s*:', re.IGNORECASE)

# pg_stat_statements expected columns
_PGSS_REQUIRED_COLS = {"query", "calls", "total_exec_time", "mean_exec_time", "rows"}


# ---------------------------------------------------------------------------
# Log file parser
# ---------------------------------------------------------------------------

class _PGLogBlock:
    def __init__(self):
        self.timestamp: Optional[str] = None
        self.pid: Optional[str] = None
        self.user: Optional[str] = None
        self.database: Optional[str] = None
        self.duration_ms: float = 0.0
        self.sql_parts: List[str] = []
        self.explain_json: Optional[dict] = None

    def sql(self) -> str:
        return " ".join(self.sql_parts).strip()

    def is_valid(self) -> bool:
        return self.duration_ms > 0 and bool(self.sql_parts)


def _build_entry_from_block(block: _PGLogBlock) -> Optional[QueryEntry]:
    sql = block.sql()
    if not sql:
        return None
    fp_hash, fp_readable = fingerprint_sql(sql)
    table = _extract_pg_table(sql)
    return QueryEntry(
        db_type=DBType.POSTGRESQL,
        timestamp=block.timestamp,
        database=block.database,
        collection=table,
        operation=_detect_pg_op(sql),
        raw_query=sql[:4000],
        fingerprint=fp_hash,
        duration_ms=block.duration_ms,
        user=block.user,
        plan_summary=_infer_pg_plan(block.explain_json),
        explain_plan=block.explain_json,
        shared_blks_hit=_safe_int(_plan_attr(block.explain_json, "Shared Hit Blocks")),
        shared_blks_read=_safe_int(_plan_attr(block.explain_json, "Shared Read Blocks")),
        temp_blks_written=_safe_int(_plan_attr(block.explain_json, "Temp Written Blocks")),
    )


def _safe_int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _plan_attr(explain: Optional[dict], key: str):
    if not explain:
        return None
    plan = explain.get("Plan", {})
    return plan.get(key)


def _infer_pg_plan(explain: Optional[dict]) -> str:
    if not explain:
        return ""
    plan = explain.get("Plan", {})
    node_type = plan.get("Node Type", "")
    if node_type == "Seq Scan":
        return "Seq Scan"
    if "Index" in node_type:
        index_name = plan.get("Index Name", "")
        return f"{node_type} {index_name}".strip()
    return node_type


_FROM_RE = re.compile(r"\bFROM\s+(?:ONLY\s+)?\"?(?P<tbl>[\w.]+)\"?", re.IGNORECASE)
_UPDATE_RE = re.compile(r"\bUPDATE\s+\"?(?P<tbl>[\w.]+)\"?", re.IGNORECASE)
_INSERT_RE = re.compile(r"\bINSERT\s+INTO\s+\"?(?P<tbl>[\w.]+)\"?", re.IGNORECASE)
_DELETE_RE = re.compile(r"\bDELETE\s+FROM\s+\"?(?P<tbl>[\w.]+)\"?", re.IGNORECASE)


def _extract_pg_table(sql: str) -> Optional[str]:
    for pattern in (_DELETE_RE, _UPDATE_RE, _INSERT_RE, _FROM_RE):
        m = pattern.search(sql)
        if m:
            return m.group("tbl").split(".")[-1]  # strip schema prefix
    return None


def _detect_pg_op(sql: str) -> str:
    s = sql.lstrip().upper()
    for kw in ("SELECT", "INSERT", "UPDATE", "DELETE", "WITH", "CALL",
               "EXPLAIN", "CREATE", "DROP", "ALTER", "TRUNCATE", "COPY"):
        if s.startswith(kw):
            return kw.lower()
    return "query"


def parse_pg_log(
    path: str,
    min_duration_ms: float = 0,
    max_entries: Optional[int] = None,
) -> Generator[QueryEntry, None, None]:
    """
    Parse a PostgreSQL log file, yielding QueryEntry objects.

    The log file must have log_min_duration_statement set and log_duration = off
    (standard Percona/PostgreSQL slow-query logging).
    """
    count = 0
    current: Optional[_PGLogBlock] = None

    def _flush(block: Optional[_PGLogBlock]):
        nonlocal count
        if block and block.is_valid():
            entry = _build_entry_from_block(block)
            if entry and entry.duration_ms >= min_duration_ms:
                return entry
        return None

    with open(path, "r", errors="replace") as fh:
        lines = fh.readlines()

    i = 0
    while i < len(lines):
        line = lines[i].rstrip("\n")
        i += 1

        m = _LOG_DURATION_RE.match(line)
        if m:
            # Flush previous block
            entry = _flush(current)
            if entry:
                yield entry
                count += 1
                if max_entries and count >= max_entries:
                    return

            current = _PGLogBlock()
            current.timestamp = m.group("ts")
            current.pid = m.group("pid")
            current.user = m.group("user")
            current.database = m.group("db")
            current.duration_ms = float(m.group("dur"))
            sql_part = m.group("sql").strip()
            if sql_part:
                current.sql_parts.append(sql_part)

            # Check if next lines are continuations or auto_explain JSON
            while i < len(lines):
                next_line = lines[i]
                # New log entry starts at a timestamp-like line
                if _LOG_DURATION_RE.match(next_line):
                    break
                # auto_explain JSON block
                stripped = next_line.strip()
                if stripped.startswith("{") and _AUTO_EXPLAIN_RE.search(stripped):
                    # Collect full JSON block
                    json_lines = [stripped]
                    i += 1
                    while i < len(lines):
                        jl = lines[i].strip()
                        json_lines.append(jl)
                        i += 1
                        if jl.endswith("}") and _looks_like_end(jl):
                            break
                    try:
                        current.explain_json = json.loads("\n".join(json_lines))
                    except json.JSONDecodeError:
                        pass
                    break
                # Continuation SQL line
                cont_m = _CONTINUATION_RE.match(next_line)
                if cont_m or (next_line.startswith("\t") or next_line.startswith("  ")):
                    current.sql_parts.append(next_line.strip())
                    i += 1
                else:
                    break
        else:
            # Non-matching line: could be a continuation of previous SQL
            if current and line.strip() and not line.startswith("20"):
                current.sql_parts.append(line.strip())

    # Flush last block
    entry = _flush(current)
    if entry:
        yield entry


def _looks_like_end(s: str) -> bool:
    """Heuristic: JSON object ended."""
    depth = 0
    for c in s:
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
    return depth <= 0


# ---------------------------------------------------------------------------
# pg_stat_statements CSV parser
# ---------------------------------------------------------------------------

def parse_pg_stat_statements(
    path: str,
    min_duration_ms: float = 0,
    max_entries: Optional[int] = None,
    database: Optional[str] = None,
) -> Generator[QueryEntry, None, None]:
    """
    Parse a CSV export of pg_stat_statements.

    Generate the CSV with:
      COPY (SELECT * FROM pg_stat_statements) TO '/tmp/pgss.csv' CSV HEADER;
    """
    count = 0
    with open(path, "r", newline="", errors="replace") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            return
        cols = {c.strip().lower() for c in reader.fieldnames}
        if not _PGSS_REQUIRED_COLS.issubset(cols):
            raise ValueError(
                f"pg_stat_statements CSV missing expected columns. "
                f"Found: {cols}. Required: {_PGSS_REQUIRED_COLS}"
            )
        for row in reader:
            sql = (row.get("query") or "").strip()
            if not sql:
                continue
            calls = int(row.get("calls") or 0)
            total_ms = float(row.get("total_exec_time") or row.get("total_time") or 0)
            mean_ms = float(row.get("mean_exec_time") or row.get("mean_time") or 0)
            min_ms = float(row.get("min_exec_time") or row.get("min_time") or 0)
            max_ms = float(row.get("max_exec_time") or row.get("max_time") or 0)
            rows = int(row.get("rows") or 0)
            blks_hit = int(row.get("shared_blks_hit") or 0)
            blks_read = int(row.get("shared_blks_read") or 0)
            temp_written = int(row.get("temp_blks_written") or 0)

            if mean_ms < min_duration_ms:
                continue

            fp_hash, _ = fingerprint_sql(sql)
            table = _extract_pg_table(sql)

            # pg_stat_statements gives aggregated data - we create one entry
            # representing the "average" execution with total time as duration
            entry = QueryEntry(
                db_type=DBType.POSTGRESQL,
                database=database or row.get("dbid", ""),
                collection=table,
                operation=_detect_pg_op(sql),
                raw_query=sql[:4000],
                fingerprint=fp_hash,
                duration_ms=mean_ms,
                rows_sent=rows // calls if calls else 0,
                shared_blks_hit=blks_hit,
                shared_blks_read=blks_read,
                temp_blks_written=temp_written,
                user=row.get("userid", ""),
            )
            # Attach aggregate data as metadata via explain_plan field
            entry.explain_plan = {
                "_pgss": True,
                "calls": calls,
                "total_exec_time_ms": total_ms,
                "mean_exec_time_ms": mean_ms,
                "min_exec_time_ms": min_ms,
                "max_exec_time_ms": max_ms,
                "stddev_exec_time_ms": float(row.get("stddev_exec_time") or 0),
                "rows": rows,
            }
            yield entry
            count += 1
            if max_entries and count >= max_entries:
                return


def parse_pg_log_list(
    path: str,
    min_duration_ms: float = 0,
    max_entries: Optional[int] = None,
) -> List[QueryEntry]:
    return list(parse_pg_log(path, min_duration_ms, max_entries))


def parse_pg_stat_statements_list(
    path: str,
    min_duration_ms: float = 0,
    max_entries: Optional[int] = None,
) -> List[QueryEntry]:
    return list(parse_pg_stat_statements(path, min_duration_ms, max_entries))
