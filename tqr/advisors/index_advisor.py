"""
Index advisor: generates index suggestions for MongoDB, MySQL, and PostgreSQL.

For MongoDB:
  - Uses the ESR rule engine
  - Checks for COLLSCAN vs IXSCAN
  - Estimates benefit of adding indexes
  - Detects missing covered-query opportunities

For MySQL:
  - Analyzes EXPLAIN output (if provided)
  - Suggests composite indexes based on WHERE + ORDER BY + GROUP BY columns
  - Detects full table scans (type=ALL)
  - Identifies potential for covering indexes

For PostgreSQL:
  - Analyzes EXPLAIN output or pg_stat_statements
  - Suggests BTREE / partial / expression indexes
  - Detects sequential scans with high cost
  - Suggests partial indexes for low-cardinality filtered columns
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from tqr.advisors.esr import (
    ESRSuggestion,
    analyze_projection,
    generate_esr_suggestion,
)
from tqr.models import DBType, IndexInfo, QueryEntry, QueryGroup, Severity, Suggestion


# ---------------------------------------------------------------------------
# MongoDB advisor
# ---------------------------------------------------------------------------

def advise_mongodb(group: QueryGroup, indexes: Optional[List[IndexInfo]] = None) -> List[Suggestion]:
    suggestions: List[Suggestion] = []

    if not group.sample:
        return suggestions

    sample = group.sample
    filter_doc = sample.filter_clause
    sort_doc = sample.sort_clause
    project_doc = sample.project_clause
    pipeline = sample.pipeline

    # --- 1. COLLSCAN detection ---
    collscan_pct = group.full_scan_pct
    if collscan_pct > 0:
        sev = Severity.CRITICAL if collscan_pct > 80 else Severity.HIGH
        suggestions.append(Suggestion(
            severity=sev,
            category="index",
            title="Collection scan detected",
            detail=(
                f"{collscan_pct:.0f}% of executions use COLLSCAN "
                f"(examining avg {group.avg_docs_examined:.0f} docs to return "
                f"avg {group.avg_returned:.0f}). "
                f"Query hash: {sample.query_hash or 'N/A'}"
            ),
            recommendation=(
                "Create an index on the filter fields following the ESR rule "
                "(Equality → Sort → Range). See the suggested index below."
            ),
            doc_url="https://www.mongodb.com/docs/manual/indexes/",
        ))

    # --- 2. ESR analysis ---
    esr = generate_esr_suggestion(
        collection=sample.collection or "collection",
        filter_doc=filter_doc,
        sort_doc=sort_doc,
        project_doc=project_doc,
        existing_index=_best_existing_index(sample, indexes),
    )
    if esr:
        for issue in esr.issues:
            suggestions.append(Suggestion(
                severity=Severity.HIGH,
                category="index",
                title="ESR rule violation in index",
                detail=issue,
                recommendation=esr.explanation,
                example=esr.example_create,
                doc_url="https://www.mongodb.com/docs/manual/tutorial/create-queries-that-ensure-selectivity/",
            ))
        if not esr.issues and esr.severity in ("CRITICAL", "HIGH"):
            suggestions.append(Suggestion(
                severity=Severity(esr.severity),
                category="index",
                title="Suggested ESR-ordered compound index",
                detail=esr.explanation,
                recommendation=f"Create the following index:\n{esr.example_create}",
                example=esr.example_create,
                doc_url="https://www.mongodb.com/docs/manual/indexes/",
            ))

    # --- 3. In-memory SORT stage ---
    if _has_sort_stage(group):
        suggestions.append(Suggestion(
            severity=Severity.HIGH,
            category="index",
            title="In-memory SORT stage detected",
            detail=(
                "MongoDB is performing an in-memory sort because the sort fields "
                "are not covered by an index prefix. This can exhaust the 100MB "
                "sort memory limit on large result sets."
            ),
            recommendation=(
                "Add sort fields to the index immediately after equality fields "
                "(ESR rule). Example: if filter uses {status: 'active'} and sort "
                "uses {created_at: -1}, create: "
                "db.col.createIndex({status: 1, created_at: -1})"
            ),
            doc_url="https://www.mongodb.com/docs/manual/reference/operator/aggregation/sort/#sort-by-an-index",
        ))

    # --- 4. Covered query analysis ---
    if esr and project_doc:
        index_fields = [f for f, _ in (esr.suggested_index or [])]
        cov = analyze_projection(filter_doc, sort_doc, project_doc, index_fields)
        if not cov["is_covered"] and cov["missing_from_index"]:
            suggestions.append(Suggestion(
                severity=Severity.LOW,
                category="index",
                title="Covered query opportunity",
                detail=(
                    f"Query uses a projection but is not fully covered by the index. "
                    f"Fields missing from index: {cov['missing_from_index']}"
                ),
                recommendation=cov["recommendation"],
                doc_url="https://www.mongodb.com/docs/manual/core/query-optimization/#covered-query",
            ))

    # --- 5. Selectivity warning ---
    ratio = group.selectivity_ratio
    if ratio < 0.01 and group.avg_docs_examined > 1000:
        suggestions.append(Suggestion(
            severity=Severity.CRITICAL,
            category="index",
            title="Very low index selectivity",
            detail=(
                f"Returning {ratio*100:.2f}% of examined documents "
                f"(avg {group.avg_returned:.0f} returned / "
                f"avg {group.avg_docs_examined:.0f} examined). "
                f"The index or query filter has poor selectivity."
            ),
            recommendation=(
                "Consider a more selective index prefix. "
                "If the field has low cardinality (e.g. boolean, enum with few values), "
                "add a higher-cardinality field before it in the compound index."
            ),
        ))

    # --- 6. Aggregation pipeline analysis ---
    if pipeline:
        suggestions.extend(_advise_pipeline(pipeline, sample.collection or ""))

    # --- 7. Skip + Limit deep pagination ---
    if sample.skip and sample.skip > 1000:
        suggestions.append(Suggestion(
            severity=Severity.MEDIUM,
            category="query",
            title="Deep pagination via skip()",
            detail=(
                f"Query uses skip={sample.skip}. Deep pagination with skip() "
                f"forces MongoDB to scan and discard all preceding documents."
            ),
            recommendation=(
                "Use range-based pagination: instead of skip/limit, record the last "
                "_id (or sorted field value) from the previous page and use "
                "db.col.find({_id: {$gt: lastId}}).limit(N). "
                "This is O(1) regardless of page depth."
            ),
            doc_url="https://www.mongodb.com/docs/manual/reference/operator/query/gt/",
        ))

    return suggestions


def _best_existing_index(
    entry: QueryEntry,
    indexes: Optional[List[IndexInfo]],
) -> Optional[List[Tuple[str, int]]]:
    if not indexes or not entry.index_used:
        return None
    for idx in indexes:
        if idx.name == entry.index_used or str(idx.key_fields) in (entry.index_used or ""):
            return idx.key_fields
    return None


def _has_sort_stage(group: QueryGroup) -> bool:
    for plan, _ in group.plan_summaries.items():
        if "SORT" in plan.upper() and "IXSCAN" not in plan.upper():
            return True
    return False


def _advise_pipeline(pipeline: list, collection: str) -> List[Suggestion]:
    suggestions = []
    stages = [list(s.keys())[0] if isinstance(s, dict) else "" for s in pipeline]

    # $match not first
    if stages and stages[0] != "$match":
        suggestions.append(Suggestion(
            severity=Severity.HIGH,
            category="query",
            title="$match stage is not the first pipeline stage",
            detail=(
                f"Pipeline starts with '{stages[0]}' before $match. "
                f"Processing documents without early filtering wastes CPU and memory."
            ),
            recommendation=(
                "Always place $match as the first stage to leverage indexes and "
                "reduce the number of documents processed by subsequent stages."
            ),
            doc_url="https://www.mongodb.com/docs/manual/reference/operator/aggregation/match/",
        ))

    # $sort after $group without $limit before
    for i, stage in enumerate(stages):
        if stage == "$sort":
            if i > 0 and stages[i - 1] == "$group":
                suggestions.append(Suggestion(
                    severity=Severity.MEDIUM,
                    category="query",
                    title="$sort after $group may be expensive",
                    detail="Sorting after a $group can be slow if the group produces many documents.",
                    recommendation=(
                        "Consider adding a $limit before $sort if only the top N results "
                        "are needed, or ensure the $group output is small."
                    ),
                ))

    # $unwind without $match filter to limit documents
    if "$unwind" in stages and "$match" not in stages:
        suggestions.append(Suggestion(
            severity=Severity.MEDIUM,
            category="query",
            title="$unwind without preceding $match",
            detail="$unwind on an array can multiply documents significantly.",
            recommendation=(
                "Add a $match stage before $unwind to reduce the number of "
                "documents being unwound."
            ),
        ))

    # $lookup without limiting pipeline
    if "$lookup" in stages:
        suggestions.append(Suggestion(
            severity=Severity.LOW,
            category="query",
            title="$lookup detected – ensure joined collection is indexed",
            detail="$lookup performs a join; without an index on the foreign field it will scan.",
            recommendation=(
                "Ensure the 'foreignField' in the $lookup stage has an index on "
                "the joined collection."
            ),
            doc_url="https://www.mongodb.com/docs/manual/reference/operator/aggregation/lookup/",
        ))

    return suggestions


# ---------------------------------------------------------------------------
# MySQL advisor
# ---------------------------------------------------------------------------

# MySQL EXPLAIN output columns we care about
_MYSQL_BAD_TYPES = {"ALL", "index"}  # full scans
_MYSQL_GOOD_TYPES = {"system", "const", "eq_ref", "ref", "range", "index_merge"}

# Parse WHERE clause columns (simple heuristic)
_WHERE_COL_RE = re.compile(
    r'(?:WHERE|AND|OR|ON)\s+`?(?P<col>[\w.]+)`?\s*(?:[=<>!]+|LIKE|IN|BETWEEN|IS)',
    re.IGNORECASE,
)
_ORDER_COL_RE = re.compile(
    r'ORDER\s+BY\s+(?P<cols>`?[\w.]+`?(?:\s*(?:ASC|DESC)?\s*,\s*`?[\w.]+`?(?:\s*(?:ASC|DESC)?)?)*)',
    re.IGNORECASE,
)
_GROUP_COL_RE = re.compile(
    r'GROUP\s+BY\s+(?P<cols>`?[\w.]+`?(?:\s*,\s*`?[\w.]+`?)*)',
    re.IGNORECASE,
)


def advise_mysql(group: QueryGroup, indexes: Optional[List[IndexInfo]] = None) -> List[Suggestion]:
    suggestions: List[Suggestion] = []

    if not group.sample:
        return suggestions

    sample = group.sample
    sql = sample.raw_query
    plan_type = (sample.plan_summary or "").upper()

    # --- 1. Full table scan ---
    if plan_type in _MYSQL_BAD_TYPES or group.full_scan_pct > 50:
        sev = Severity.CRITICAL if group.full_scan_pct > 80 else Severity.HIGH
        suggestions.append(Suggestion(
            severity=sev,
            category="index",
            title="Full table scan detected (type=ALL)",
            detail=(
                f"Query examines avg {group.avg_docs_examined:.0f} rows to return "
                f"avg {group.avg_returned:.0f} rows ({group.selectivity_ratio*100:.2f}% selectivity). "
                f"Full scans occurred in {group.full_scan_pct:.0f}% of executions."
            ),
            recommendation=(
                "Add an index on the WHERE clause columns. Run EXPLAIN to see which "
                "columns are used in the WHERE/JOIN/ORDER BY clauses and create a "
                "composite index in that order."
            ),
            doc_url="https://www.percona.com/blog/mysql-101-how-to-find-and-tune-a-slow-sql-query/",
        ))

    # --- 2. Suggest composite index ---
    index_suggestion = _suggest_mysql_index(sql, sample.collection)
    if index_suggestion:
        suggestions.append(index_suggestion)

    # --- 3. High rows_examined / rows_sent ratio ---
    ratio = group.selectivity_ratio
    if ratio < 0.1 and group.avg_docs_examined > 100:
        suggestions.append(Suggestion(
            severity=Severity.HIGH,
            category="index",
            title="Poor index selectivity or missing index",
            detail=(
                f"Avg rows examined: {group.avg_docs_examined:.0f}, "
                f"avg rows returned: {group.avg_returned:.0f} "
                f"(ratio {ratio*100:.1f}%). "
                f"MySQL is doing excessive work per query."
            ),
            recommendation=(
                "Use EXPLAIN ANALYZE to identify which step causes the row explosion. "
                "Consider: (1) a more selective index prefix, (2) adding a partial/prefix "
                "index, (3) rewriting the query to use covering indexes."
            ),
        ))

    # --- 4. Filesort / temporary table ---
    if "filesort" in sql.lower() or "temporary" in sql.lower():
        suggestions.append(Suggestion(
            severity=Severity.MEDIUM,
            category="query",
            title="Possible filesort or temporary table",
            detail="Query may be using a filesort or temporary table for ORDER BY / GROUP BY.",
            recommendation=(
                "Ensure the ORDER BY and GROUP BY columns are the trailing part of "
                "an appropriate composite index. Avoid ORDER BY on expressions or "
                "functions as they prevent index use."
            ),
        ))

    # --- 5. SELECT * warning ---
    if re.search(r'\bSELECT\s+\*', sql, re.IGNORECASE):
        suggestions.append(Suggestion(
            severity=Severity.LOW,
            category="query",
            title="SELECT * fetches all columns",
            detail="Using SELECT * prevents covering index optimization and transfers unnecessary data.",
            recommendation=(
                "List only the columns you need. This enables covering index scans "
                "and reduces network/memory overhead."
            ),
        ))

    # --- 6. Lock time ---
    if sample.lock_time_ms > 100:
        suggestions.append(Suggestion(
            severity=Severity.HIGH,
            category="query",
            title=f"High lock time: {sample.lock_time_ms:.0f}ms",
            detail=(
                f"Query waited {sample.lock_time_ms:.0f}ms for a lock. "
                f"This indicates contention on the table or row."
            ),
            recommendation=(
                "Check for long-running transactions holding locks. "
                "Consider: (1) shorter transactions, (2) optimistic locking, "
                "(3) partitioning hot tables, (4) READ COMMITTED isolation level."
            ),
        ))

    return suggestions


def _suggest_mysql_index(sql: str, table: Optional[str]) -> Optional[Suggestion]:
    """Heuristically extract WHERE/ORDER BY/GROUP BY columns and suggest an index."""
    where_cols = [m.group("col").split(".")[-1] for m in _WHERE_COL_RE.finditer(sql)]
    order_m = _ORDER_COL_RE.search(sql)
    group_m = _GROUP_COL_RE.search(sql)

    order_cols = []
    if order_m:
        raw = order_m.group("cols")
        order_cols = [c.strip().strip("`").split()[0] for c in raw.split(",")]

    group_cols = []
    if group_m:
        raw = group_m.group("cols")
        group_cols = [c.strip().strip("`") for c in raw.split(",")]

    if not where_cols and not order_cols and not group_cols:
        return None

    # Deduplicate while preserving order
    seen = set()
    index_cols = []
    for col in where_cols + group_cols + order_cols:
        col_clean = col.strip().strip("`")
        if col_clean and col_clean.lower() not in seen:
            seen.add(col_clean.lower())
            index_cols.append(col_clean)

    if not index_cols:
        return None

    tbl = table or "<table>"
    cols_sql = ", ".join(f"`{c}`" for c in index_cols[:6])  # MySQL max 16 cols, practical limit ~6
    create_sql = f"ALTER TABLE `{tbl}` ADD INDEX `idx_tqr_suggested` ({cols_sql});"

    return Suggestion(
        severity=Severity.HIGH,
        category="index",
        title=f"Suggested composite index for {tbl}",
        detail=(
            f"WHERE columns: {where_cols or 'none'} | "
            f"ORDER BY: {order_cols or 'none'} | "
            f"GROUP BY: {group_cols or 'none'}"
        ),
        recommendation=(
            f"Consider creating the following index (validate with EXPLAIN first):\n"
            f"{create_sql}\n\n"
            f"Column order matters: put equality columns first, then GROUP BY, "
            f"then ORDER BY, then range columns last."
        ),
        example=create_sql,
        doc_url="https://www.percona.com/blog/improving-mysql-query-performance/",
    )


# ---------------------------------------------------------------------------
# PostgreSQL advisor
# ---------------------------------------------------------------------------

_PG_WHERE_RE = re.compile(
    r'(?:WHERE|AND|OR)\s+(?:"?(?P<schema>[\w]+)"?\.)?'
    r'"?(?P<col>[\w]+)"?\s*(?:[=<>!]+|LIKE|ILIKE|IN|BETWEEN|IS)',
    re.IGNORECASE,
)
_PG_ORDER_RE = re.compile(
    r'ORDER\s+BY\s+(?P<cols>"?[\w.]+"?(?:\s*(?:ASC|DESC|NULLS\s+(?:FIRST|LAST))?\s*,\s*"?[\w.]+"?(?:\s*(?:ASC|DESC|NULLS\s+(?:FIRST|LAST))?)?)*)',
    re.IGNORECASE,
)


def advise_postgresql(group: QueryGroup, indexes: Optional[List[IndexInfo]] = None) -> List[Suggestion]:
    suggestions: List[Suggestion] = []

    if not group.sample:
        return suggestions

    sample = group.sample
    sql = sample.raw_query
    plan = sample.plan_summary or ""
    explain = sample.explain_plan or {}

    # pg_stat_statements aggregate data
    pgss = explain.get("_pgss", False)

    # --- 1. Sequential scan ---
    if "Seq Scan" in plan or group.full_scan_pct > 50:
        sev = Severity.CRITICAL if group.full_scan_pct > 80 else Severity.HIGH
        suggestions.append(Suggestion(
            severity=sev,
            category="index",
            title="Sequential scan detected",
            detail=(
                f"Query performs a sequential scan. "
                f"Cache hit ratio: {_cache_hit_ratio(sample)*100:.1f}% "
                f"(hit={sample.shared_blks_hit}, read={sample.shared_blks_read}). "
                f"Temp blocks written: {sample.temp_blks_written}."
            ),
            recommendation=(
                "Create a BTREE index on the columns in the WHERE clause. "
                "Use EXPLAIN (ANALYZE, BUFFERS) to confirm the planner chooses the index."
            ),
            doc_url="https://docs.percona.com/percona-monitoring-and-management/3/reference/dashboards/dashboard-postgresql-topqueries.html",
        ))

    # --- 2. Suggest index ---
    pg_sugg = _suggest_pg_index(sql, sample.collection)
    if pg_sugg:
        suggestions.append(pg_sugg)

    # --- 3. Temp disk usage ---
    if sample.temp_blks_written > 0:
        suggestions.append(Suggestion(
            severity=Severity.HIGH,
            category="config",
            title="Disk-based sort/hash detected (temp blocks written)",
            detail=(
                f"Query wrote {sample.temp_blks_written} temp blocks to disk during "
                f"sorting or hashing. This is much slower than in-memory operations."
            ),
            recommendation=(
                "Increase work_mem for this session/query: SET work_mem = '256MB'. "
                "Or rewrite query to avoid full sorts: add an index that supports "
                "ORDER BY, use streaming aggregation instead of hash aggregation."
            ),
        ))

    # --- 4. Low cache hit ratio ---
    hit_ratio = _cache_hit_ratio(sample)
    if hit_ratio < 0.9 and (sample.shared_blks_hit + sample.shared_blks_read) > 100:
        suggestions.append(Suggestion(
            severity=Severity.MEDIUM,
            category="config",
            title=f"Low buffer cache hit ratio: {hit_ratio*100:.1f}%",
            detail=(
                f"Cache hit: {sample.shared_blks_hit}, disk read: {sample.shared_blks_read}. "
                f"Low hit ratio means many disk I/O operations."
            ),
            recommendation=(
                "Increase shared_buffers (typically 25% of RAM). "
                "Consider enabling huge_pages for large deployments. "
                "Verify that frequently-accessed tables/indexes fit in shared_buffers."
            ),
        ))

    # --- 5. High stddev (from pg_stat_statements) ---
    if pgss:
        stddev_ms = explain.get("stddev_exec_time_ms", 0)
        mean_ms = explain.get("mean_exec_time_ms", 0)
        if mean_ms > 0 and stddev_ms / mean_ms > 1.0:
            suggestions.append(Suggestion(
                severity=Severity.MEDIUM,
                category="query",
                title="High execution time variance",
                detail=(
                    f"Mean: {mean_ms:.1f}ms, StdDev: {stddev_ms:.1f}ms "
                    f"(CV={stddev_ms/mean_ms:.2f}). "
                    f"Erratic performance suggests parameter sniffing, lock waits, "
                    f"or varying data distributions."
                ),
                recommendation=(
                    "Investigate with pg_stat_activity during slow periods. "
                    "Check for lock contention (pg_locks). "
                    "Consider custom statistics (CREATE STATISTICS) for correlated columns."
                ),
            ))

    # --- 6. SELECT * ---
    if re.search(r'\bSELECT\s+\*', sql, re.IGNORECASE):
        suggestions.append(Suggestion(
            severity=Severity.LOW,
            category="query",
            title="SELECT * fetches all columns",
            detail="Using SELECT * prevents index-only scans and transfers unnecessary data.",
            recommendation=(
                "Specify only needed columns. For index-only scans, ensure the projected "
                "columns are included in the index (INCLUDE clause in PostgreSQL 11+)."
            ),
        ))

    return suggestions


def _cache_hit_ratio(entry: QueryEntry) -> float:
    total = entry.shared_blks_hit + entry.shared_blks_read
    if total == 0:
        return 1.0
    return entry.shared_blks_hit / total


def _suggest_pg_index(sql: str, table: Optional[str]) -> Optional[Suggestion]:
    where_cols = [m.group("col") for m in _PG_WHERE_RE.finditer(sql)]
    order_m = _PG_ORDER_RE.search(sql)
    order_cols = []
    if order_m:
        raw = order_m.group("cols")
        order_cols = [
            re.sub(r'\s*(ASC|DESC|NULLS\s+(FIRST|LAST))\s*', '', c, flags=re.IGNORECASE).strip().strip('"')
            for c in raw.split(",")
        ]

    seen = set()
    index_cols = []
    for col in where_cols + order_cols:
        col_clean = col.strip().strip('"').split(".")[-1]
        if col_clean and col_clean.lower() not in seen:
            seen.add(col_clean.lower())
            index_cols.append(col_clean)

    if not index_cols:
        return None

    tbl = table or "<table>"
    cols_sql = ", ".join(f'"{c}"' for c in index_cols[:8])
    create_sql = f'CREATE INDEX CONCURRENTLY "idx_tqr_suggested" ON "{tbl}" ({cols_sql});'

    include_note = ""
    if re.search(r'\bSELECT\s+\*', sql, re.IGNORECASE):
        pass  # can't know which cols to INCLUDE
    else:
        # Suggest INCLUDE for projected columns
        select_m = re.search(r'\bSELECT\s+(.*?)\s+FROM\b', sql, re.IGNORECASE | re.DOTALL)
        if select_m:
            proj_raw = select_m.group(1)
            proj_cols = [c.strip().strip('"').split(".")[-1].split()[0] for c in proj_raw.split(",")]
            extra = [c for c in proj_cols if c not in seen and re.match(r'^\w+$', c)]
            if extra:
                include_sql = ", ".join(f'"{c}"' for c in extra[:4])
                create_sql = (
                    f'CREATE INDEX CONCURRENTLY "idx_tqr_suggested" '
                    f'ON "{tbl}" ({cols_sql}) INCLUDE ({include_sql});'
                )
                include_note = (
                    f"\nINCLUDE ({include_sql}) enables an index-only scan "
                    f"(PostgreSQL 11+), eliminating heap fetches entirely."
                )

    return Suggestion(
        severity=Severity.HIGH,
        category="index",
        title=f"Suggested BTREE index for {tbl}",
        detail=(
            f"WHERE columns: {where_cols or 'none'} | "
            f"ORDER BY: {order_cols or 'none'}"
        ),
        recommendation=(
            f"Consider creating the following index (validate with EXPLAIN ANALYZE):\n"
            f"{create_sql}"
            f"{include_note}\n\n"
            f"Use CONCURRENTLY to avoid locking the table during creation."
        ),
        example=create_sql,
        doc_url="https://www.postgresql.org/docs/current/sql-createindex.html",
    )
