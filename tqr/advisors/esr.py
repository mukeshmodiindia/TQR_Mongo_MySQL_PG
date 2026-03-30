"""
ESR Rule Engine for MongoDB index optimization.

The ESR Rule (Equality → Sort → Range) is MongoDB's recommended guideline
for ordering fields within a compound index:

  1. EQUALITY   fields first  – fields tested with exact match ($eq, specific value)
  2. SORT       fields next   – fields used in the sort clause
  3. RANGE      fields last   – fields tested with range operators ($gt, $lt, $gte,
                                $lte, $ne, $in with multiple values, $exists, $regex)

Background:
  - Equality fields maximally reduce the working set up front.
  - Sort fields placed after equality allow MongoDB to use an index-backed sort
    (avoiding in-memory SORT stage), which is critical for large result sets.
  - Range fields at the end can still be satisfied by the index but cannot
    support an index-backed sort if placed before sort fields.

References:
  https://www.mongodb.com/docs/manual/tutorial/create-queries-that-ensure-selectivity/
  https://www.mongodb.com/blog/post/performance-best-practices-indexing
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


class FieldRole(str, Enum):
    EQUALITY = "EQUALITY"
    SORT = "SORT"
    RANGE = "RANGE"
    PROJECTION = "PROJECTION"  # covered-query candidate
    UNKNOWN = "UNKNOWN"


# Operators that constitute a range predicate
_RANGE_OPERATORS: Set[str] = {
    "$gt", "$gte", "$lt", "$lte",
    "$ne", "$nin", "$not",
    "$exists", "$type", "$mod",
    "$regex", "$text", "$where",
}

# Operators that indicate an equality predicate
_EQUALITY_OPERATORS: Set[str] = {"$eq"}

# Multi-value operators — generally treated as RANGE unless single element
_MULTI_OPERATORS: Set[str] = {"$in", "$all"}


@dataclass
class FieldAnalysis:
    name: str
    role: FieldRole
    operators: List[str] = field(default_factory=list)
    in_sort: bool = False
    sort_direction: int = 1   # 1 = asc, -1 = desc
    in_projection: bool = False


def _classify_field(field_name: str, predicate: Any) -> FieldRole:
    """
    Classify a query predicate as EQUALITY or RANGE.

    predicate can be:
      - a scalar value (implicit $eq)
      - a dict of operators, e.g. {"$gt": 10, "$lt": 100}
      - an $in list
    """
    if not isinstance(predicate, dict):
        # Direct value comparison = equality
        return FieldRole.EQUALITY

    operators = set(predicate.keys())

    if operators == {"$eq"}:
        return FieldRole.EQUALITY

    # $in with exactly one element behaves like equality
    if operators == {"$in"}:
        val = predicate["$in"]
        if isinstance(val, list) and len(val) == 1:
            return FieldRole.EQUALITY
        return FieldRole.RANGE

    if operators.intersection(_RANGE_OPERATORS):
        return FieldRole.RANGE

    # Mixed or unknown operators
    return FieldRole.RANGE


def analyze_query_fields(
    filter_doc: Optional[Dict],
    sort_doc: Optional[Dict],
    project_doc: Optional[Dict],
) -> List[FieldAnalysis]:
    """
    Return a list of FieldAnalysis objects classifying each field used in
    filter, sort, and projection.
    """
    analyses: Dict[str, FieldAnalysis] = {}

    def _get_or_create(name: str) -> FieldAnalysis:
        if name not in analyses:
            analyses[name] = FieldAnalysis(name=name, role=FieldRole.UNKNOWN)
        return analyses[name]

    # --- Process filter ---
    if filter_doc:
        _process_filter(filter_doc, analyses)

    # --- Process sort ---
    if sort_doc:
        for fname, direction in sort_doc.items():
            fa = _get_or_create(fname)
            fa.in_sort = True
            fa.sort_direction = direction
            # Sort field: if not already classified as equality/range, mark SORT
            if fa.role == FieldRole.UNKNOWN:
                fa.role = FieldRole.SORT

    # --- Process projection ---
    if project_doc:
        for fname, include in project_doc.items():
            if fname == "_id":
                continue
            if include:
                fa = _get_or_create(fname)
                fa.in_projection = True
                if fa.role == FieldRole.UNKNOWN:
                    fa.role = FieldRole.PROJECTION

    return list(analyses.values())


def _process_filter(filter_doc: Dict, analyses: Dict[str, FieldAnalysis], prefix: str = ""):
    for key, val in filter_doc.items():
        if key in ("$and", "$or", "$nor"):
            if isinstance(val, list):
                for sub in val:
                    if isinstance(sub, dict):
                        _process_filter(sub, analyses, prefix)
        elif key == "$not":
            if isinstance(val, dict):
                _process_filter(val, analyses, prefix)
        elif key.startswith("$"):
            # Top-level operator without field name — skip
            pass
        else:
            field_path = f"{prefix}{key}" if not prefix else f"{prefix}.{key}"
            role = _classify_field(field_path, val)
            ops = list(val.keys()) if isinstance(val, dict) else []
            fa = analyses.get(field_path)
            if fa is None:
                fa = FieldAnalysis(name=field_path, role=role, operators=ops)
                analyses[field_path] = fa
            else:
                fa.role = role
                fa.operators.extend(ops)
            # Recurse into nested subdoc predicates
            if isinstance(val, dict):
                non_op_keys = [k for k in val if not k.startswith("$")]
                if non_op_keys:
                    _process_filter(val, analyses, prefix=field_path)


# ---------------------------------------------------------------------------
# ESR suggestion generation
# ---------------------------------------------------------------------------

@dataclass
class ESRSuggestion:
    """Structured ESR index suggestion for a MongoDB query."""
    original_index: Optional[List[Tuple[str, int]]]    # existing index (if any)
    suggested_index: List[Tuple[str, int]]              # recommended compound index
    field_roles: List[FieldAnalysis]
    issues: List[str]
    explanation: str
    example_create: str                                  # db.col.createIndex(...)
    severity: str = "HIGH"                               # CRITICAL/HIGH/MEDIUM/LOW


def generate_esr_suggestion(
    collection: str,
    filter_doc: Optional[Dict] = None,
    sort_doc: Optional[Dict] = None,
    project_doc: Optional[Dict] = None,
    existing_index: Optional[List[Tuple[str, int]]] = None,
    collection_size: Optional[int] = None,
) -> Optional[ESRSuggestion]:
    """
    Given a query's filter/sort/projection, produce an ESR-ordered compound
    index suggestion.

    Returns None if the query doesn't need index advice (e.g. _id-only lookup).
    """
    field_analyses = analyze_query_fields(filter_doc, sort_doc, project_doc)

    if not field_analyses:
        return None

    # Partition into ESR buckets
    equality_fields: List[FieldAnalysis] = []
    sort_fields: List[FieldAnalysis] = []
    range_fields: List[FieldAnalysis] = []
    projection_only: List[FieldAnalysis] = []

    for fa in field_analyses:
        if fa.role == FieldRole.EQUALITY:
            equality_fields.append(fa)
        elif fa.in_sort and fa.role != FieldRole.RANGE:
            sort_fields.append(fa)
        elif fa.role == FieldRole.RANGE:
            range_fields.append(fa)
        elif fa.role == FieldRole.PROJECTION:
            projection_only.append(fa)

    # Sort fields that are also in equality → move to equality
    sort_eq = [fa for fa in sort_fields if fa.role == FieldRole.EQUALITY]
    sort_fields = [fa for fa in sort_fields if fa.role != FieldRole.EQUALITY]

    # Build ESR-ordered index
    suggested: List[Tuple[str, int]] = []
    # 1. Equality
    for fa in equality_fields + sort_eq:
        suggested.append((fa.name, 1))  # direction doesn't matter for equality
    # 2. Sort (preserve direction)
    for fa in sort_fields:
        suggested.append((fa.name, fa.sort_direction))
    # 3. Range
    for fa in range_fields:
        suggested.append((fa.name, 1))
    # 4. Projection (for covered queries)
    for fa in projection_only:
        suggested.append((fa.name, 1))

    if not suggested:
        return None

    # Detect issues with existing index
    issues = _check_esr_violations(existing_index, equality_fields, sort_fields, range_fields)

    # Check for missing index
    if existing_index is None:
        issues.append("No suitable index found – query will perform a COLLSCAN")

    explanation = _build_explanation(equality_fields, sort_fields, range_fields, projection_only)

    example = _build_create_index(collection, suggested, project_doc, sort_fields)
    severity = "CRITICAL" if existing_index is None else ("HIGH" if issues else "LOW")

    return ESRSuggestion(
        original_index=existing_index,
        suggested_index=suggested,
        field_roles=field_analyses,
        issues=issues,
        explanation=explanation,
        example_create=example,
        severity=severity,
    )


def _check_esr_violations(
    existing: Optional[List[Tuple[str, int]]],
    equality: List[FieldAnalysis],
    sort: List[FieldAnalysis],
    range_: List[FieldAnalysis],
) -> List[str]:
    issues = []
    if not existing:
        return issues

    existing_names = [f for f, _ in existing]
    eq_names = {fa.name for fa in equality}
    sort_names = {fa.name for fa in sort}
    range_names = {fa.name for fa in range_}

    # Check if range fields appear before sort fields in existing index
    for i, fname in enumerate(existing_names):
        if fname in range_names:
            for j, fname2 in enumerate(existing_names):
                if j > i and fname2 in sort_names:
                    issues.append(
                        f"ESR violation: range field '{fname}' appears before sort field "
                        f"'{fname2}' in the existing index. This prevents an index-backed sort."
                    )

    # Check if sort fields appear before equality fields
    for i, fname in enumerate(existing_names):
        if fname in sort_names:
            for j, fname2 in enumerate(existing_names):
                if j > i and fname2 in eq_names:
                    issues.append(
                        f"ESR violation: sort field '{fname}' appears before equality field "
                        f"'{fname2}'. Equality fields should lead the index."
                    )

    return issues


def _build_explanation(
    equality: List[FieldAnalysis],
    sort: List[FieldAnalysis],
    range_: List[FieldAnalysis],
    projection_only: List[FieldAnalysis],
) -> str:
    parts = []
    if equality:
        parts.append(
            f"EQUALITY ({len(equality)}): [{', '.join(fa.name for fa in equality)}] "
            f"– These exact-match predicates go first to maximally narrow the working set."
        )
    if sort:
        parts.append(
            f"SORT ({len(sort)}): [{', '.join(fa.name for fa in sort)}] "
            f"– Sort fields follow equality to enable an index-backed sort and avoid "
            f"a blocking in-memory SORT stage."
        )
    if range_:
        ops_str = ", ".join(
            f"{fa.name}({', '.join(fa.operators)})" for fa in range_
        )
        parts.append(
            f"RANGE ({len(range_)}): [{ops_str}] "
            f"– Range predicates go last because they cannot support an index-backed "
            f"sort and benefit most from a narrow prefix provided by equality fields."
        )
    if projection_only:
        parts.append(
            f"PROJECTION ({len(projection_only)}): [{', '.join(fa.name for fa in projection_only)}] "
            f"– Including projected fields in the index enables a covered query "
            f"(no document fetch needed)."
        )
    return " | ".join(parts)


def _build_create_index(
    collection: str,
    fields: List[Tuple[str, int]],
    project_doc: Optional[Dict],
    sort_fields: List[FieldAnalysis],
) -> str:
    fields_str = ", ".join(f'"{f}": {d}' for f, d in fields)
    options = []
    if sort_fields and any(fa.sort_direction == -1 for fa in sort_fields):
        options.append('"name": "idx_esr_suggested"')
    else:
        options.append('"name": "idx_esr_suggested"')
    opt_str = ", ".join(options)
    return (
        f'db.{collection}.createIndex(\n'
        f'  {{ {fields_str} }},\n'
        f'  {{ {opt_str} }}\n'
        f')'
    )


# ---------------------------------------------------------------------------
# Projection analysis
# ---------------------------------------------------------------------------

def analyze_projection(
    filter_doc: Optional[Dict],
    sort_doc: Optional[Dict],
    project_doc: Optional[Dict],
    index_fields: Optional[List[str]],
) -> Dict:
    """
    Determine if the query can be served as a covered query (no document fetch).

    A covered query requires:
      1. All queried fields are in the index.
      2. All projected fields are in the index (or _id is excluded).
      3. No array fields are involved (they prevent covering).

    Returns a dict with:
      is_covered: bool
      missing_from_index: List[str]   – fields needed but not in index
      recommendation: str
    """
    if index_fields is None:
        return {"is_covered": False, "reason": "No index specified", "recommendation": ""}

    index_set = set(index_fields)
    filter_fields = set(_extract_filter_fields(filter_doc or {}))
    sort_set = set(sort_doc.keys()) if sort_doc else set()
    project_set = set()
    exclude_id = False
    if project_doc:
        for k, v in project_doc.items():
            if k == "_id":
                if not v:
                    exclude_id = True
            elif v:
                project_set.add(k)

    needed = filter_fields | sort_set | project_set
    if not exclude_id:
        needed.add("_id")

    missing = needed - index_set
    if "_id" in missing and exclude_id:
        missing.discard("_id")

    is_covered = len(missing) == 0

    rec = ""
    if not is_covered:
        rec = (
            f"To enable a covered query, add these fields to the index: "
            f"{sorted(missing)}. Also ensure _id is excluded from projection "
            f"with {{ _id: 0 }} unless _id is in the index."
        )
    else:
        rec = (
            "This query can be served as a covered query – MongoDB will not "
            "need to fetch any documents from the collection."
        )

    return {
        "is_covered": is_covered,
        "missing_from_index": sorted(missing),
        "recommendation": rec,
    }


def _extract_filter_fields(doc: Dict, prefix: str = "") -> List[str]:
    fields = []
    for key, val in doc.items():
        if key in ("$and", "$or", "$nor"):
            if isinstance(val, list):
                for sub in val:
                    if isinstance(sub, dict):
                        fields.extend(_extract_filter_fields(sub, prefix))
        elif key == "$not":
            if isinstance(val, dict):
                fields.extend(_extract_filter_fields(val, prefix))
        elif not key.startswith("$"):
            field_path = f"{prefix}{key}"
            fields.append(field_path)
            if isinstance(val, dict):
                non_op = {k: v for k, v in val.items() if not k.startswith("$")}
                if non_op:
                    fields.extend(_extract_filter_fields(non_op, f"{field_path}."))
    return fields
