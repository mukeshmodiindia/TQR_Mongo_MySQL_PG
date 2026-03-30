"""
JSON reporter — serializes TQRReport to a structured JSON document.
"""
from __future__ import annotations

import json
from typing import Any, Dict

from tqr.models import TQRReport
from tqr.utils.stats import format_ms


def report_to_dict(report: TQRReport) -> Dict[str, Any]:
    """Convert a TQRReport to a plain dict suitable for JSON serialization."""
    return {
        "meta": {
            "db_type": report.db_type.value,
            "source_file": report.source_file,
            "generated_at": report.generated_at,
            "total_queries_parsed": report.total_queries_parsed,
            "total_unique_fingerprints": report.total_unique_fingerprints,
            "total_duration_ms": report.total_duration_ms,
        },
        "top_queries": [
            {
                "rank": i + 1,
                "fingerprint": g.fingerprint,
                "operation": g.operation,
                "collection": g.collection,
                "database": g.database,
                "count": g.count,
                "total_duration_ms": round(g.total_duration_ms, 2),
                "avg_duration_ms": round(g.avg_duration_ms, 2),
                "min_duration_ms": round(g.min_duration_ms, 2),
                "max_duration_ms": round(g.max_duration_ms, 2),
                "p95_duration_ms": round(g.p95_duration_ms, 2),
                "p99_duration_ms": round(g.p99_duration_ms, 2),
                "time_share_pct": round(g.total_time_share, 2),
                "full_scan_pct": round(g.full_scan_pct, 2),
                "avg_docs_examined": round(g.avg_docs_examined, 2),
                "avg_returned": round(g.avg_returned, 2),
                "selectivity_ratio": round(g.selectivity_ratio, 4),
                "plan_summaries": g.plan_summaries,
                "index_names": g.index_names,
                "sample_query": g.sample.raw_query[:500] if g.sample else None,
                "sample_filter": g.sample.filter_clause if g.sample else None,
                "sample_sort": g.sample.sort_clause if g.sample else None,
                "sample_project": g.sample.project_clause if g.sample else None,
                "suggestions": [
                    {
                        "severity": s.severity.value,
                        "category": s.category,
                        "title": s.title,
                        "detail": s.detail,
                        "recommendation": s.recommendation,
                        "example": s.example,
                        "doc_url": s.doc_url,
                    }
                    for s in report.query_suggestions.get(g.fingerprint, [])
                ],
            }
            for i, g in enumerate(report.top_queries)
        ],
        "indexes": [
            {
                "name": idx.name,
                "collection": idx.collection,
                "database": idx.database,
                "fields": [{"field": f, "direction": d} for f, d in idx.key_fields],
                "type": idx.index_type,
                "is_unique": idx.is_unique,
                "is_sparse": idx.is_sparse,
                "is_partial": idx.is_partial,
                "is_ttl": idx.is_ttl,
                "cardinality": idx.cardinality,
                "size_bytes": idx.size_bytes,
                "usage_count": idx.usage_count,
            }
            for idx in report.indexes
        ],
        "redundant_indexes": report.redundant_indexes,
        "unused_indexes": [
            {
                "name": idx.name,
                "collection": idx.collection,
                "fields": [{"field": f, "direction": d} for f, d in idx.key_fields],
                "usage_count": idx.usage_count,
            }
            for idx in report.unused_indexes
        ],
        "global_suggestions": [
            {
                "severity": s.severity.value,
                "category": s.category,
                "title": s.title,
                "detail": s.detail,
                "recommendation": s.recommendation,
                "example": s.example,
                "doc_url": s.doc_url,
            }
            for s in report.global_suggestions
        ],
    }


def save_json(report: TQRReport, path: str, indent: int = 2):
    data = report_to_dict(report)
    with open(path, "w") as fh:
        json.dump(data, fh, indent=indent, default=str)


def report_to_json(report: TQRReport, indent: int = 2) -> str:
    data = report_to_dict(report)
    return json.dumps(data, indent=indent, default=str)
