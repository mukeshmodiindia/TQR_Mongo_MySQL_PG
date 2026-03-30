"""
Redundant and duplicate index detector.

An index B is redundant with respect to index A if:
  - A's key prefix covers all of B's fields
  - B provides no additional benefit (unique, partial, different index type)

Examples:
  A = {a: 1, b: 1, c: 1}
  B = {a: 1}           → B is redundant (A starts with B's prefix)
  B = {a: 1, b: 1}     → B is redundant (A starts with B's prefix)
  B = {b: 1, a: 1}     → NOT redundant (different field order)

  A = {a: 1, b: 1}  UNIQUE
  B = {a: 1, b: 1}       → B is redundant (A covers B and enforces uniqueness too)

For MongoDB specifically:
  - {a: 1, b: 1} covers {a: 1} for range queries on 'a' and equality on 'a'
  - {a: -1} and {a: 1} are NOT redundant (direction matters for sort)
  - TTL indexes and partial indexes are never considered redundant

For MySQL/PostgreSQL:
  - Composite index (a, b, c) makes standalone index (a) redundant
  - Covering indexes (with INCLUDE) may supersede simpler indexes
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from tqr.models import DBType, IndexInfo, Severity, Suggestion


@dataclass
class RedundancyResult:
    redundant_index: IndexInfo
    covered_by: IndexInfo
    reason: str
    can_drop: bool = True
    drop_command: str = ""
    savings_estimate: Optional[str] = None


def find_redundant_indexes(
    indexes: List[IndexInfo],
    db_type: DBType = DBType.MONGODB,
) -> List[RedundancyResult]:
    """
    Detect redundant indexes in the provided list.

    Returns a list of RedundancyResult, one per redundant index found.
    """
    results: List[RedundancyResult] = []
    n = len(indexes)

    for i in range(n):
        b = indexes[i]

        # Skip special indexes that should never be dropped
        if _is_protected(b):
            continue

        for j in range(n):
            if i == j:
                continue
            a = indexes[j]

            if _is_redundant(b, a, db_type):
                drop_cmd = _build_drop_command(b, db_type)
                results.append(RedundancyResult(
                    redundant_index=b,
                    covered_by=a,
                    reason=_redundancy_reason(b, a),
                    can_drop=not b.is_unique or a.is_unique,
                    drop_command=drop_cmd,
                    savings_estimate=_size_estimate(b),
                ))
                break  # Found one covering index is enough

    return results


def _is_protected(idx: IndexInfo) -> bool:
    """Some indexes should never be flagged as redundant."""
    if idx.name == "_id_":
        return True
    if idx.is_ttl:
        return True
    if idx.is_partial:
        return True
    if idx.index_type in ("TEXT", "GEO", "GEOSPHERE", "GEOINDEX", "FULLTEXT", "SPATIAL"):
        return True
    return False


def _is_redundant(b: IndexInfo, a: IndexInfo, db_type: DBType) -> bool:
    """Return True if index B is made redundant by index A."""
    if b.collection != a.collection:
        return False
    if b.database != a.database and b.database is not None and a.database is not None:
        return False
    if b.index_type != a.index_type:
        return False

    b_fields = b.key_fields
    a_fields = a.key_fields

    if not b_fields or not a_fields:
        return False

    # B's fields must be a prefix of A's fields
    if len(b_fields) > len(a_fields):
        return False

    # Check prefix match (field name + direction)
    for k in range(len(b_fields)):
        b_field, b_dir = b_fields[k]
        a_field, a_dir = a_fields[k]
        if b_field != a_field:
            return False
        if db_type == DBType.MONGODB:
            # Direction matters for sort optimization
            if b_dir != a_dir:
                return False

    # B is a prefix of A — B is redundant
    # Extra checks:
    # If B is UNIQUE but A is not, dropping B removes the uniqueness constraint
    if b.is_unique and not a.is_unique:
        return False  # can't drop — uniqueness would be lost

    return True


def _redundancy_reason(b: IndexInfo, a: IndexInfo) -> str:
    b_desc = _describe_index(b)
    a_desc = _describe_index(a)
    return (
        f"Index '{b.name}' ({b_desc}) is a prefix of '{a.name}' ({a_desc}). "
        f"Any query that uses '{b.name}' can be served by '{a.name}' instead, "
        f"since it starts with the same field(s) in the same order."
    )


def _describe_index(idx: IndexInfo) -> str:
    fields_str = ", ".join(f"{f}:{d}" for f, d in idx.key_fields)
    flags = []
    if idx.is_unique:
        flags.append("UNIQUE")
    if idx.is_sparse:
        flags.append("SPARSE")
    if idx.is_partial:
        flags.append("PARTIAL")
    flag_str = f" [{','.join(flags)}]" if flags else ""
    return f"{{{fields_str}}}{flag_str}"


def _build_drop_command(idx: IndexInfo, db_type: DBType) -> str:
    if db_type == DBType.MONGODB:
        return f'db.{idx.collection}.dropIndex("{idx.name}")'
    elif db_type == DBType.MYSQL:
        return f"ALTER TABLE `{idx.collection}` DROP INDEX `{idx.name}`;"
    elif db_type == DBType.POSTGRESQL:
        return f'DROP INDEX CONCURRENTLY "{idx.name}";'
    return f"DROP INDEX {idx.name};"


def _size_estimate(idx: IndexInfo) -> Optional[str]:
    if idx.size_bytes:
        mb = idx.size_bytes / (1024 * 1024)
        return f"~{mb:.1f} MB"
    return None


def redundancy_suggestions(results: List[RedundancyResult]) -> List[Suggestion]:
    """Convert redundancy results into Suggestion objects for the report."""
    suggestions = []
    for r in results:
        if not r.can_drop:
            detail_extra = (
                " NOTE: This index enforces a UNIQUE constraint that is not "
                "replicated by the covering index — verify before dropping."
            )
            sev = Severity.MEDIUM
        else:
            detail_extra = ""
            sev = Severity.MEDIUM

        savings = f" Potential space savings: {r.savings_estimate}." if r.savings_estimate else ""
        suggestions.append(Suggestion(
            severity=sev,
            category="index",
            title=f"Redundant index: '{r.redundant_index.name}'",
            detail=r.reason + detail_extra + savings,
            recommendation=(
                f"Consider dropping this index to reduce write overhead and storage.\n"
                f"Drop command: {r.drop_command}\n\n"
                f"Before dropping: verify with .explain('executionStats') or "
                f"check index usage stats that no query relies solely on this index."
            ),
            example=r.drop_command,
        ))
    return suggestions


# ---------------------------------------------------------------------------
# Index usage analysis (when usage stats are available)
# ---------------------------------------------------------------------------

def find_unused_indexes(
    indexes: List[IndexInfo],
    min_usage_threshold: int = 0,
) -> List[IndexInfo]:
    """
    Return indexes whose usage_count is at or below the threshold.

    Note: usage counts reset on server restart. Only meaningful if the
    server has been running long enough to see representative traffic.
    """
    unused = []
    for idx in indexes:
        if _is_protected(idx):
            continue
        if idx.usage_count is not None and idx.usage_count <= min_usage_threshold:
            unused.append(idx)
    return unused


def unused_index_suggestions(unused: List[IndexInfo], db_type: DBType) -> List[Suggestion]:
    suggestions = []
    for idx in unused:
        drop_cmd = _build_drop_command(idx, db_type)
        suggestions.append(Suggestion(
            severity=Severity.MEDIUM,
            category="index",
            title=f"Potentially unused index: '{idx.name}'",
            detail=(
                f"Index '{idx.name}' on {idx.collection} "
                f"({_describe_index(idx)}) has been used "
                f"{idx.usage_count} times since last reset."
            ),
            recommendation=(
                f"If this index is consistently unused, dropping it reduces write "
                f"overhead on INSERT/UPDATE/DELETE operations.\n"
                f"Drop command: {drop_cmd}\n\n"
                f"Caution: usage counters reset on server restart. Monitor over a "
                f"representative period (≥1 week) before dropping."
            ),
            example=drop_cmd,
        ))
    return suggestions
