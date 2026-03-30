"""
MongoDB slow-query log parser.

Supports:
  - MongoDB 4.4+ JSON-structured log format (v6, v7, v8)
  - Legacy text log format (older versions, partial support)

MongoDB JSON log line structure (v6/7/8):
  {
    "t": {"$date": "2024-01-01T00:00:00.000+00:00"},
    "s": "I",
    "c": "COMMAND",
    "id": 51803,
    "ctx": "conn123",
    "msg": "Slow query",
    "attr": {
      "type": "command",
      "ns": "mydb.mycol",
      "command": { "find": "mycol", "filter": {...}, "sort": {...}, ... },
      "planSummary": "IXSCAN { a: 1, b: 1 }",
      "keysExamined": 100,
      "docsExamined": 50,
      "nreturned": 10,
      "durationMillis": 250,
      "queryHash": "ABCD1234",
      "planCacheKey": "XYZ9876"
    }
  }
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Generator, List, Optional

from tqr.models import DBType, QueryEntry
from tqr.utils.fingerprint import fingerprint_mongo


# MongoDB log component that contains slow queries
_SLOW_QUERY_IDS = {51803, 51804}  # "Slow query" message IDs
_SLOW_QUERY_MSG = re.compile(r"Slow query|planSummary", re.IGNORECASE)

# Legacy text log pattern (pre-4.4 format)
_LEGACY_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.Z+-]+)\s+"
    r"(?P<sev>[IWEF])\s+"
    r"(?P<comp>\w+)\s+\[(?P<ctx>[^\]]+)\]\s+"
    r"(?P<rest>.+)",
    re.DOTALL,
)

_LEGACY_SLOW_RE = re.compile(
    r"(?P<ns>[\w.]+)\s+"
    r"(?P<op>command|query|getmore|update|delete|insert)\s+"
    r".*?(?P<dur>\d+)ms",
    re.IGNORECASE,
)


def _safe_get(d: dict, *keys, default=None):
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k, default)
    return d


def _parse_json_line(line: str) -> Optional[QueryEntry]:
    """Parse a single MongoDB JSON-format log line."""
    try:
        doc = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None

    # Only process COMMAND component slow queries
    if doc.get("c") not in ("COMMAND", "QUERY", "WRITE"):
        return None

    attr = doc.get("attr", {})
    if not attr:
        return None

    # Must have durationMillis to be a slow-query entry
    dur = attr.get("durationMillis")
    if dur is None:
        return None

    ns = attr.get("ns", "")
    db_name, _, col_name = ns.partition(".")

    command = attr.get("command", {})
    op = _detect_operation(command, attr)

    # Extract filter / sort / project / pipeline
    filter_doc = (
        command.get("filter")
        or command.get("query")
        or command.get("q")
    )
    sort_doc = command.get("sort")
    project_doc = command.get("projection") or command.get("project")
    pipeline = command.get("pipeline")
    limit = command.get("limit") or command.get("n")
    skip = command.get("skip")

    # Determine collection name from command (must be a plain string)
    def _str_or_none(v):
        if isinstance(v, str):
            return v
        return None

    col_from_cmd = (
        _str_or_none(command.get("find"))
        or _str_or_none(command.get("aggregate"))
        or _str_or_none(command.get("update"))
        or _str_or_none(command.get("delete"))
        or _str_or_none(command.get("insert"))
        or _str_or_none(command.get("count"))
        or _str_or_none(command.get("distinct"))
        or col_name
    )

    # Index information
    plan_summary = attr.get("planSummary", "")
    index_used = _extract_index_from_plan(plan_summary)

    fp = fingerprint_mongo(
        operation=op,
        collection=col_from_cmd or col_name,
        filter_doc=filter_doc,
        sort_doc=sort_doc,
        project_doc=project_doc,
        pipeline=pipeline,
    )

    ts = _safe_get(doc, "t", "$date") or doc.get("t", {})
    if isinstance(ts, dict):
        ts = ts.get("$date", "")

    entry = QueryEntry(
        db_type=DBType.MONGODB,
        timestamp=str(ts),
        database=db_name,
        collection=col_from_cmd or col_name,
        operation=op,
        raw_query=json.dumps(command, default=str)[:2000],
        fingerprint=fp,
        duration_ms=float(dur),
        keys_examined=attr.get("keysExamined", 0),
        docs_examined=attr.get("docsExamined", 0),
        n_returned=attr.get("nreturned", 0),
        plan_summary=plan_summary,
        query_hash=attr.get("queryHash"),
        plan_cache_key=attr.get("planCacheKey"),
        index_used=index_used,
        filter_clause=filter_doc,
        sort_clause=sort_doc,
        project_clause=project_doc,
        limit=limit,
        skip=skip,
        pipeline=pipeline,
        user=_safe_get(attr, "remote", default=None),
        app_name=_safe_get(command, "comment", default=None)
              or _safe_get(attr, "appName", default=None),
    )
    return entry


def _detect_operation(command: dict, attr: dict) -> str:
    """Infer the operation type from the command document."""
    op_map = {
        "find": "find",
        "aggregate": "aggregate",
        "count": "count",
        "distinct": "distinct",
        "insert": "insert",
        "update": "update",
        "delete": "delete",
        "findandmodify": "findAndModify",
        "mapreduce": "mapReduce",
        "getmore": "getMore",
    }
    for key, opname in op_map.items():
        if key in command:
            return opname
    # Fallback: attr.type
    return attr.get("type", "command")


def _extract_index_from_plan(plan_summary: str) -> Optional[str]:
    """
    Extract the index name/keys from a planSummary string.

    Examples:
      "IXSCAN { a: 1, b: 1 }"   → "{ a: 1, b: 1 }"
      "COLLSCAN"                  → None
      "FETCH IXSCAN { _id: 1 }"  → "{ _id: 1 }"
    """
    m = re.search(r"IXSCAN\s+(\{[^}]+\})", plan_summary)
    if m:
        return m.group(1)
    return None


def _parse_legacy_line(line: str) -> Optional[QueryEntry]:
    """Parse an older (pre-4.4 text) MongoDB log line – best effort."""
    m = _LEGACY_RE.match(line)
    if not m:
        return None
    rest = m.group("rest")
    sm = _LEGACY_SLOW_RE.search(rest)
    if not sm:
        return None

    ns = sm.group("ns")
    db_name, _, col_name = ns.partition(".")
    op = sm.group("op").lower()
    dur = float(sm.group("dur"))

    fp = fingerprint_mongo(operation=op, collection=col_name)

    return QueryEntry(
        db_type=DBType.MONGODB,
        timestamp=m.group("ts"),
        database=db_name,
        collection=col_name,
        operation=op,
        raw_query=rest[:2000],
        fingerprint=fp,
        duration_ms=dur,
    )


def parse_mongodb_log(
    path: str,
    min_duration_ms: float = 0,
    max_entries: Optional[int] = None,
) -> Generator[QueryEntry, None, None]:
    """
    Parse a MongoDB log file and yield QueryEntry objects.

    Args:
        path: Path to the mongod.log file.
        min_duration_ms: Only yield entries >= this threshold.
        max_entries: Stop after this many entries (useful for large logs).
    """
    count = 0
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue

            entry: Optional[QueryEntry] = None

            if line.startswith("{"):
                entry = _parse_json_line(line)
            else:
                # Try legacy format only if "ms" appears
                if "ms" in line and ("command" in line or "query" in line):
                    entry = _parse_legacy_line(line)

            if entry is None:
                continue
            if entry.duration_ms < min_duration_ms:
                continue

            yield entry
            count += 1
            if max_entries and count >= max_entries:
                break


def parse_mongodb_log_list(
    path: str,
    min_duration_ms: float = 0,
    max_entries: Optional[int] = None,
) -> List[QueryEntry]:
    return list(parse_mongodb_log(path, min_duration_ms, max_entries))
