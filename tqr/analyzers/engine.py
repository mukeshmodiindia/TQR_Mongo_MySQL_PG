"""
Main TQR analysis engine.

Orchestrates parsing → fingerprinting → grouping → advising → reporting.
"""
from __future__ import annotations

import datetime
import os
from pathlib import Path
from typing import Dict, List, Optional

from tqr.advisors.cardinality import (
    cardinality_suggestions,
    estimate_cardinality_from_queries,
)
from tqr.advisors.index_advisor import advise_mongodb, advise_mysql, advise_postgresql
from tqr.advisors.redundancy import (
    find_redundant_indexes,
    find_unused_indexes,
    redundancy_suggestions,
    unused_index_suggestions,
)
from tqr.models import DBType, IndexInfo, QueryEntry, QueryGroup, TQRReport
from tqr.utils.stats import (
    format_ms,
    top_n_by_avg_time,
    top_n_by_count,
    top_n_by_total_time,
)


class TQREngine:
    """
    Central analysis engine.

    Usage:
        engine = TQREngine(db_type=DBType.MONGODB)
        engine.load_entries(entries)
        engine.load_indexes(indexes)  # optional
        report = engine.analyze(top_n=20)
    """

    def __init__(
        self,
        db_type: DBType,
        min_duration_ms: float = 0,
        top_n: int = 20,
        sort_by: str = "total_time",   # total_time | avg_time | count
    ):
        self.db_type = db_type
        self.min_duration_ms = min_duration_ms
        self.top_n = top_n
        self.sort_by = sort_by

        self._entries: List[QueryEntry] = []
        self._indexes: List[IndexInfo] = []

    def load_entries(self, entries: List[QueryEntry]):
        self._entries = [e for e in entries if e.duration_ms >= self.min_duration_ms]

    def add_entry(self, entry: QueryEntry):
        if entry.duration_ms >= self.min_duration_ms:
            self._entries.append(entry)

    def load_indexes(self, indexes: List[IndexInfo]):
        self._indexes = indexes

    # ------------------------------------------------------------------
    # Core analysis
    # ------------------------------------------------------------------

    def analyze(self, source_file: Optional[str] = None) -> TQRReport:
        groups = self._group_entries()
        self._compute_time_shares(groups)
        for g in groups.values():
            g.compute_percentiles()

        sorted_groups = self._sort_groups(list(groups.values()))
        top = sorted_groups[: self.top_n]

        report = TQRReport(
            db_type=self.db_type,
            source_file=source_file,
            generated_at=datetime.datetime.utcnow().isoformat() + "Z",
            total_queries_parsed=len(self._entries),
            total_unique_fingerprints=len(groups),
            total_duration_ms=sum(e.duration_ms for e in self._entries),
            top_queries=top,
            indexes=self._indexes,
        )

        # --- Per-query suggestions ---
        for group in top:
            suggs = self._advise(group)
            if suggs:
                report.query_suggestions[group.fingerprint] = suggs

        # --- Redundant indexes ---
        if self._indexes:
            redundancies = find_redundant_indexes(self._indexes, self.db_type)
            report.redundant_indexes = [
                {
                    "redundant": r.redundant_index.name,
                    "covered_by": r.covered_by.name,
                    "reason": r.reason,
                    "drop_command": r.drop_command,
                    "savings": r.savings_estimate,
                }
                for r in redundancies
            ]
            report.global_suggestions.extend(redundancy_suggestions(redundancies))

            # --- Unused indexes ---
            unused = find_unused_indexes(self._indexes)
            report.unused_indexes = unused
            report.global_suggestions.extend(
                unused_index_suggestions(unused, self.db_type)
            )

        # --- Cardinality analysis ---
        card_estimates = estimate_cardinality_from_queries(list(groups.values()))
        # Flatten estimates for suggestions
        flat_estimates = {}
        for col, field_map in card_estimates.items():
            flat_estimates[col] = field_map
        report.global_suggestions.extend(
            cardinality_suggestions(flat_estimates, self.db_type)
        )

        return report

    def _group_entries(self) -> Dict[str, QueryGroup]:
        groups: Dict[str, QueryGroup] = {}
        for entry in self._entries:
            fp = entry.fingerprint
            if fp not in groups:
                groups[fp] = QueryGroup(
                    fingerprint=fp,
                    db_type=entry.db_type,
                )
            groups[fp].add(entry)
        return groups

    def _compute_time_shares(self, groups: Dict[str, QueryGroup]):
        total = sum(g.total_duration_ms for g in groups.values()) or 1
        for g in groups.values():
            g.total_time_share = g.total_duration_ms / total * 100

    def _sort_groups(self, groups: List[QueryGroup]) -> List[QueryGroup]:
        if self.sort_by == "avg_time":
            return top_n_by_avg_time(groups, len(groups))
        if self.sort_by == "count":
            return top_n_by_count(groups, len(groups))
        return top_n_by_total_time(groups, len(groups))

    def _advise(self, group: QueryGroup) -> list:
        if self.db_type == DBType.MONGODB:
            return advise_mongodb(group, self._indexes or None)
        if self.db_type == DBType.MYSQL:
            return advise_mysql(group, self._indexes or None)
        if self.db_type == DBType.POSTGRESQL:
            return advise_postgresql(group, self._indexes or None)
        return []
