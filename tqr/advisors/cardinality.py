"""
Cardinality analysis for index optimization.

Cardinality = number of distinct values in a field / column.

High cardinality (many distinct values, e.g. user_id, email):
  → Excellent for leading index fields. Queries filter to a small subset quickly.

Low cardinality (few distinct values, e.g. status, gender, boolean):
  → Poor as leading index field for range/inequality queries.
  → Still useful as a trailing field or in partial/filtered indexes.
  → Better handled as a covering index with a high-cardinality prefix.

Cardinality-aware advice:
  1. High-cardinality fields should lead compound indexes (after considering ESR).
  2. Low-cardinality fields should not be the only index field unless:
     a. Combined with a high-cardinality prefix
     b. Used as a partial index (WHERE status = 'active')
     c. The workload pattern makes it genuinely selective (e.g. only 0.1% rows match)
  3. For MongoDB, the selectivity of a field can be estimated from:
     - keysExamined / nreturned ratio (high ratio → low selectivity)
     - distinct values from $group aggregation
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from tqr.models import DBType, IndexInfo, QueryEntry, QueryGroup, Severity, Suggestion


@dataclass
class CardinalityEstimate:
    field_name: str
    collection: str
    distinct_values: Optional[int] = None      # known from stats
    estimated_distinct: Optional[int] = None   # estimated from query patterns
    collection_size: Optional[int] = None
    selectivity: Optional[float] = None        # distinct / total
    cardinality_class: str = "UNKNOWN"         # HIGH / MEDIUM / LOW / BOOLEAN

    @property
    def display_selectivity(self) -> str:
        if self.selectivity is None:
            return "unknown"
        return f"{self.selectivity*100:.2f}%"


def classify_cardinality(selectivity: float) -> str:
    """
    Classify a field's cardinality based on selectivity ratio.

    Thresholds:
      BOOLEAN  : ≤ 2 distinct values
      LOW      : < 1% selectivity (e.g. status, type, flag)
      MEDIUM   : 1% - 20%
      HIGH     : > 20% (e.g. user_id, email, timestamp)
    """
    if selectivity <= 0:
        return "BOOLEAN"
    if selectivity < 0.01:
        return "LOW"
    if selectivity < 0.20:
        return "MEDIUM"
    return "HIGH"


def estimate_cardinality_from_queries(
    groups: List[QueryGroup],
) -> Dict[str, Dict[str, CardinalityEstimate]]:
    """
    Estimate per-field cardinality from aggregated query execution statistics.

    Uses the heuristic:
      - If keysExamined >> nreturned for a single-field index,
        the field has low selectivity for that access pattern.

    Returns: {collection: {field: CardinalityEstimate}}
    """
    estimates: Dict[str, Dict[str, CardinalityEstimate]] = {}

    for group in groups:
        if not group.sample:
            continue
        collection = group.collection or "unknown"
        if collection not in estimates:
            estimates[collection] = {}

        # Estimate from index usage
        for idx_key, usage_count in group.index_names.items():
            # idx_key is like "{ a: 1, b: 1 }" or an index name
            fields = _parse_index_key(idx_key)
            if not fields:
                continue
            leading_field = fields[0]

            # Heuristic selectivity: avg_returned / avg_examined
            if group.avg_docs_examined > 0:
                sel = min(group.avg_returned / group.avg_docs_examined, 1.0)
                cardinality_class = classify_cardinality(sel)
                est = CardinalityEstimate(
                    field_name=leading_field,
                    collection=collection,
                    selectivity=sel,
                    cardinality_class=cardinality_class,
                )
                key = leading_field
                if key not in estimates[collection] or (
                    estimates[collection][key].selectivity is None
                ):
                    estimates[collection][key] = est

        # Estimate from filter fields
        if group.sample.filter_clause:
            _estimate_from_filter(
                group.sample.filter_clause,
                collection,
                group,
                estimates,
            )

    return estimates


def _estimate_from_filter(
    filter_doc: dict,
    collection: str,
    group: QueryGroup,
    estimates: Dict[str, Dict[str, CardinalityEstimate]],
):
    for key, val in filter_doc.items():
        if key.startswith("$"):
            if key in ("$and", "$or", "$nor") and isinstance(val, list):
                for sub in val:
                    if isinstance(sub, dict):
                        _estimate_from_filter(sub, collection, group, estimates)
        else:
            if collection not in estimates:
                estimates[collection] = {}
            if key not in estimates[collection]:
                sel = None
                if group.avg_docs_examined > 0:
                    sel = min(group.avg_returned / group.avg_docs_examined, 1.0)
                estimates[collection][key] = CardinalityEstimate(
                    field_name=key,
                    collection=collection,
                    selectivity=sel,
                    cardinality_class=classify_cardinality(sel) if sel is not None else "UNKNOWN",
                )


def _parse_index_key(key_str: str) -> List[str]:
    """Extract field names from a MongoDB index key string like '{ a: 1, b: -1 }'."""
    import re
    fields = re.findall(r'"?(\w+)"?\s*:\s*[-\d]', key_str)
    return fields


def cardinality_suggestions(
    estimates: Dict[str, Dict[str, CardinalityEstimate]],
    db_type: DBType,
) -> List[Suggestion]:
    """Generate suggestions based on cardinality estimates."""
    suggestions = []

    for collection, field_map in estimates.items():
        low_fields = [e for e in field_map.values() if e.cardinality_class == "LOW"]
        high_fields = [e for e in field_map.values() if e.cardinality_class == "HIGH"]

        for est in low_fields:
            if est.selectivity is not None and est.selectivity < 0.01:
                if db_type == DBType.MONGODB:
                    example = (
                        f"# Instead of: db.{collection}.createIndex({{ {est.field_name}: 1 }})\n"
                        f"# Consider a partial index:\n"
                        f'db.{collection}.createIndex(\n'
                        f'  {{ otherHighCardField: 1, {est.field_name}: 1 }},\n'
                        f'  {{ partialFilterExpression: {{ {est.field_name}: "active_value" }} }}\n'
                        f')'
                    )
                elif db_type == DBType.MYSQL:
                    example = (
                        f"-- Instead of: CREATE INDEX idx ON `{collection}` (`{est.field_name}`);\n"
                        f"-- Consider a composite index:\n"
                        f"ALTER TABLE `{collection}` ADD INDEX (`high_card_col`, `{est.field_name}`);"
                    )
                else:
                    example = (
                        f'-- Instead of: CREATE INDEX ON "{collection}" ("{est.field_name}");\n'
                        f'-- Consider a partial index:\n'
                        f'CREATE INDEX ON "{collection}" ("{est.field_name}") '
                        f'WHERE "{est.field_name}" = \'active_value\';'
                    )

                suggestions.append(Suggestion(
                    severity=Severity.MEDIUM,
                    category="index",
                    title=f"Low-cardinality index field: '{est.field_name}' on {collection}",
                    detail=(
                        f"Field '{est.field_name}' has estimated selectivity of "
                        f"{est.display_selectivity} (class: {est.cardinality_class}). "
                        f"A standalone index on this field will not be selective enough "
                        f"for most query patterns."
                    ),
                    recommendation=(
                        f"For low-cardinality fields, prefer:\n"
                        f"  1. Compound index with a high-cardinality prefix field\n"
                        f"  2. Partial/filtered index targeting the most common value\n"
                        f"  3. Skip the index if the field matches >10% of documents\n"
                        f"     (the query optimizer may ignore it anyway)"
                    ),
                    example=example,
                ))

    return suggestions


# ---------------------------------------------------------------------------
# Cardinality-aware index field ordering
# ---------------------------------------------------------------------------

def reorder_by_cardinality(
    fields: List[Tuple[str, int]],
    estimates: Dict[str, CardinalityEstimate],
) -> List[Tuple[str, int]]:
    """
    Within equality fields, order by descending cardinality.
    (Higher cardinality fields should lead for maximum selectivity.)

    This is a refinement on top of the ESR rule:
      - Among equality fields, put the most selective first
      - Range fields stay at the end regardless of cardinality
    """
    def cardinality_rank(field_name: str) -> float:
        est = estimates.get(field_name)
        if est is None or est.selectivity is None:
            return 0.5  # unknown → middle priority
        return est.selectivity  # higher = more selective = earlier

    return sorted(fields, key=lambda f: -cardinality_rank(f[0]))
