"""
Query fingerprinting / normalization.

Produces a stable, normalized "shape" for each query so that queries
that differ only in their literal parameter values are grouped together.

MongoDB  → normalizes the filter/sort/project BSON documents
MySQL    → strips literals from SQL text (like pt-query-digest)
PostgreSQL → same as MySQL
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Union


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def _hash(text: str) -> str:
    return hashlib.sha1(text.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# MongoDB fingerprinting
# ---------------------------------------------------------------------------

def _normalize_bson_value(v: Any) -> Any:
    """Replace concrete values with type placeholders."""
    if isinstance(v, bool):
        return "<bool>"
    if isinstance(v, int):
        return "<int>"
    if isinstance(v, float):
        return "<float>"
    if isinstance(v, str):
        return "<str>"
    if v is None:
        return "<null>"
    if isinstance(v, list):
        return [_normalize_bson_value(i) for i in v]
    if isinstance(v, dict):
        return _normalize_bson_dict(v)
    return "<val>"


_MONGO_OPERATORS = {
    "$eq", "$ne", "$gt", "$gte", "$lt", "$lte",
    "$in", "$nin", "$exists", "$type", "$regex",
    "$and", "$or", "$nor", "$not",
    "$elemMatch", "$all", "$size",
    "$mod", "$text", "$where",
}


def _normalize_bson_dict(doc: Dict) -> Dict:
    result = {}
    for key, val in sorted(doc.items()):
        if key in _MONGO_OPERATORS:
            # Keep operator, normalize operand
            if key in ("$in", "$nin", "$all"):
                result[key] = ["<val>"]
            elif key in ("$and", "$or", "$nor"):
                result[key] = [_normalize_bson_dict(c) if isinstance(c, dict) else _normalize_bson_value(c) for c in val]
            else:
                result[key] = _normalize_bson_value(val)
        else:
            # Field name is kept; value is normalized
            if isinstance(val, dict):
                result[key] = _normalize_bson_dict(val)
            elif isinstance(val, list):
                result[key] = [_normalize_bson_value(i) for i in val]
            else:
                result[key] = _normalize_bson_value(val)
    return result


def fingerprint_mongo(
    operation: str,
    collection: str,
    filter_doc: Any = None,
    sort_doc: Any = None,
    project_doc: Any = None,
    pipeline: Any = None,
) -> str:
    """Return a stable fingerprint for a MongoDB query."""
    parts: Dict[str, Any] = {"op": operation, "ns": collection}
    if filter_doc:
        parts["filter"] = _normalize_bson_dict(filter_doc) if isinstance(filter_doc, dict) else filter_doc
    if sort_doc:
        parts["sort"] = sort_doc  # keep sort fields/directions (not values)
    if project_doc:
        parts["project"] = {k: (1 if v else 0) for k, v in project_doc.items()}
    if pipeline:
        parts["pipeline"] = _normalize_pipeline(pipeline)
    canonical = json.dumps(parts, sort_keys=True, default=str)
    return _hash(canonical)


def _normalize_pipeline(pipeline: List) -> List:
    """Normalize an aggregation pipeline to a structural fingerprint."""
    normalized = []
    for stage in pipeline:
        if not isinstance(stage, dict):
            normalized.append(str(stage))
            continue
        for op, body in stage.items():
            if op == "$match":
                normalized.append({"$match": _normalize_bson_dict(body) if isinstance(body, dict) else body})
            elif op == "$group":
                # Keep _id structure, normalize accumulators
                gid = body.get("_id")
                normalized.append({"$group": {"_id": gid}})
            elif op == "$sort":
                normalized.append({"$sort": body})  # sort spec is structural
            elif op == "$limit":
                normalized.append({"$limit": "<int>"})
            elif op == "$skip":
                normalized.append({"$skip": "<int>"})
            elif op in ("$lookup", "$unwind", "$project", "$addFields", "$set", "$unset"):
                normalized.append({op: "<stage>"})
            else:
                normalized.append({op: "<stage>"})
    return normalized


# ---------------------------------------------------------------------------
# SQL fingerprinting (MySQL + PostgreSQL)
# ---------------------------------------------------------------------------

# Patterns ordered from most-specific to least-specific
_SQL_PATTERNS = [
    # Single-quoted strings  'value'
    (re.compile(r"'(?:[^'\\]|\\.)*'", re.DOTALL), "'?'"),
    # Double-quoted strings (MySQL mode / identifiers that look like values)
    (re.compile(r'"(?:[^"\\]|\\.)*"', re.DOTALL), '"?"'),
    # Hex literals  0x1A2B
    (re.compile(r'\b0x[0-9a-fA-F]+\b'), '0x?'),
    # Floats   3.14
    (re.compile(r'\b\d+\.\d+\b'), '?'),
    # Integers
    (re.compile(r'\b\d+\b'), '?'),
    # IN lists  IN (1, 2, 3)  →  IN (?)
    (re.compile(r'\bIN\s*\([^)]+\)', re.IGNORECASE), 'IN (?)'),
    # VALUES lists  VALUES (1,'a'), (2,'b')  →  VALUES (?)
    (re.compile(r'\bVALUES\s*\([^)]+\)(?:\s*,\s*\([^)]+\))*', re.IGNORECASE), 'VALUES (?)'),
    # NULL
    (re.compile(r'\bNULL\b', re.IGNORECASE), 'NULL'),
    # TRUE / FALSE
    (re.compile(r'\b(TRUE|FALSE)\b', re.IGNORECASE), '?'),
    # Extra whitespace
    (re.compile(r'\s+'), ' '),
]

_SQL_COMMENT_RE = re.compile(
    r'(/\*.*?\*/|--[^\r\n]*)',
    re.DOTALL
)


def fingerprint_sql(sql: str) -> str:
    """
    Normalize a SQL string into a canonical fingerprint.

    - strips comments
    - replaces literals with '?'
    - collapses whitespace
    - upper-cases keywords
    """
    # Strip comments
    sql = _SQL_COMMENT_RE.sub(' ', sql).strip()
    for pattern, replacement in _SQL_PATTERNS:
        sql = pattern.sub(replacement, sql)
    # Normalize keyword casing: upper-case SQL keywords
    sql = _normalize_sql_keywords(sql.strip())
    return _hash(sql), sql   # returns (hash, readable_fingerprint)


_SQL_KEYWORDS = re.compile(
    r'\b(SELECT|FROM|WHERE|JOIN|LEFT|RIGHT|INNER|OUTER|FULL|CROSS|ON|AND|OR|NOT|IN|IS|'
    r'LIKE|BETWEEN|EXISTS|ALL|ANY|HAVING|GROUP\s+BY|ORDER\s+BY|LIMIT|OFFSET|UNION|'
    r'INSERT|UPDATE|DELETE|SET|VALUES|INTO|AS|DISTINCT|COUNT|SUM|AVG|MIN|MAX|'
    r'CASE|WHEN|THEN|ELSE|END|EXPLAIN|ANALYZE)\b',
    re.IGNORECASE,
)


def _normalize_sql_keywords(sql: str) -> str:
    return _SQL_KEYWORDS.sub(lambda m: m.group(0).upper(), sql)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def make_fingerprint(db_type: str, entry_dict: Dict) -> str:
    """
    Dispatch to the correct fingerprinting function.

    entry_dict keys depend on db_type:
      mongodb  → operation, collection, filter, sort, project, pipeline
      mysql    → sql
      postgresql → sql
    """
    if db_type == "mongodb":
        return fingerprint_mongo(
            operation=entry_dict.get("operation", ""),
            collection=entry_dict.get("collection", ""),
            filter_doc=entry_dict.get("filter"),
            sort_doc=entry_dict.get("sort"),
            project_doc=entry_dict.get("project"),
            pipeline=entry_dict.get("pipeline"),
        )
    elif db_type in ("mysql", "postgresql"):
        fp_hash, _ = fingerprint_sql(entry_dict.get("sql", ""))
        return fp_hash
    raise ValueError(f"Unknown db_type: {db_type}")


def readable_fingerprint_sql(sql: str) -> str:
    _, readable = fingerprint_sql(sql)
    return readable
