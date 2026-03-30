"""
Core data models used across all parsers, analyzers, and reporters.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class DBType(str, Enum):
    MONGODB = "mongodb"
    MYSQL = "mysql"
    POSTGRESQL = "postgresql"


class PlanType(str, Enum):
    COLLSCAN = "COLLSCAN"          # Full collection / table scan
    IXSCAN = "IXSCAN"              # Index scan
    FETCH = "FETCH"                # Document fetch after index scan
    SORT = "SORT"                  # In-memory sort
    SEQSCAN = "Seq Scan"           # PostgreSQL seq scan
    INDEXSCAN = "Index Scan"       # PostgreSQL index scan
    INDEXONLYSCAN = "Index Only Scan"
    ALL = "ALL"                    # MySQL full table scan
    INDEX = "INDEX"                # MySQL full index scan (still bad)
    REF = "ref"
    RANGE = "range"
    EQ_REF = "eq_ref"
    CONST = "const"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"   # Must fix immediately
    HIGH = "HIGH"           # Fix soon
    MEDIUM = "MEDIUM"       # Worth investigating
    LOW = "LOW"             # Minor improvement possible
    INFO = "INFO"           # Informational


@dataclass
class QueryEntry:
    """A single query occurrence parsed from a log file."""
    db_type: DBType
    timestamp: Optional[str] = None
    database: Optional[str] = None
    collection: Optional[str] = None     # table for MySQL/PG
    operation: Optional[str] = None      # find/aggregate/insert/select/update
    raw_query: str = ""
    fingerprint: str = ""                # normalized query pattern
    duration_ms: float = 0.0
    # MongoDB specific
    keys_examined: int = 0
    docs_examined: int = 0
    n_returned: int = 0
    plan_summary: str = ""
    query_hash: Optional[str] = None
    plan_cache_key: Optional[str] = None
    index_used: Optional[str] = None
    filter_clause: Optional[Dict] = None
    sort_clause: Optional[Dict] = None
    project_clause: Optional[Dict] = None
    limit: Optional[int] = None
    skip: Optional[int] = None
    pipeline: Optional[List] = None      # for aggregations
    # MySQL / PG specific
    rows_examined: int = 0
    rows_sent: int = 0
    rows_affected: int = 0
    lock_time_ms: float = 0.0
    # PG specific
    shared_blks_hit: int = 0
    shared_blks_read: int = 0
    temp_blks_written: int = 0
    # Explain output (if available)
    explain_plan: Optional[Dict] = None
    # Metadata
    user: Optional[str] = None
    host: Optional[str] = None
    app_name: Optional[str] = None

    def selectivity_ratio(self) -> float:
        """docs/rows returned vs examined. Lower = worse (more waste)."""
        examined = self.keys_examined or self.rows_examined or self.docs_examined
        returned = self.n_returned or self.rows_sent or 1
        if examined == 0:
            return 1.0
        return returned / examined

    def is_full_scan(self) -> bool:
        plan = self.plan_summary.upper()
        return (
            "COLLSCAN" in plan
            or "Seq Scan" in plan
            or plan == "ALL"
            or plan == "INDEX"
        )


@dataclass
class QueryGroup:
    """Aggregated statistics for queries sharing the same fingerprint."""
    fingerprint: str
    db_type: DBType
    operation: Optional[str] = None
    collection: Optional[str] = None
    database: Optional[str] = None

    count: int = 0
    total_duration_ms: float = 0.0
    min_duration_ms: float = float("inf")
    max_duration_ms: float = 0.0
    p95_duration_ms: float = 0.0
    p99_duration_ms: float = 0.0

    total_keys_examined: int = 0
    total_docs_examined: int = 0
    total_rows_examined: int = 0
    total_n_returned: int = 0
    total_rows_sent: int = 0

    full_scan_count: int = 0
    plan_summaries: Dict[str, int] = field(default_factory=dict)
    index_names: Dict[str, int] = field(default_factory=dict)

    # Representative sample query
    sample: Optional[QueryEntry] = None
    all_entries: List[QueryEntry] = field(default_factory=list)

    @property
    def avg_duration_ms(self) -> float:
        return self.total_duration_ms / self.count if self.count else 0.0

    @property
    def avg_docs_examined(self) -> float:
        total = self.total_keys_examined or self.total_docs_examined or self.total_rows_examined
        return total / self.count if self.count else 0.0

    @property
    def avg_returned(self) -> float:
        total = self.total_n_returned or self.total_rows_sent
        return total / self.count if self.count else 0.0

    @property
    def selectivity_ratio(self) -> float:
        examined = self.avg_docs_examined
        returned = self.avg_returned or 1
        if examined == 0:
            return 1.0
        return returned / examined

    @property
    def full_scan_pct(self) -> float:
        return (self.full_scan_count / self.count * 100) if self.count else 0.0

    @property
    def total_time_share(self) -> float:
        """Populated by the analyzer after all groups are known."""
        return getattr(self, "_total_time_share", 0.0)

    @total_time_share.setter
    def total_time_share(self, v: float):
        self._total_time_share = v

    def compute_percentiles(self):
        if not self.all_entries:
            return
        durations = sorted(e.duration_ms for e in self.all_entries)
        n = len(durations)
        self.p95_duration_ms = durations[int(n * 0.95)]
        self.p99_duration_ms = durations[int(n * 0.99)]

    def add(self, entry: QueryEntry):
        self.count += 1
        self.total_duration_ms += entry.duration_ms
        self.min_duration_ms = min(self.min_duration_ms, entry.duration_ms)
        self.max_duration_ms = max(self.max_duration_ms, entry.duration_ms)
        self.total_keys_examined += entry.keys_examined
        self.total_docs_examined += entry.docs_examined
        self.total_rows_examined += entry.rows_examined
        self.total_n_returned += entry.n_returned
        self.total_rows_sent += entry.rows_sent
        if entry.is_full_scan():
            self.full_scan_count += 1
        if entry.plan_summary:
            self.plan_summaries[entry.plan_summary] = (
                self.plan_summaries.get(entry.plan_summary, 0) + 1
            )
        if entry.index_used:
            self.index_names[entry.index_used] = (
                self.index_names.get(entry.index_used, 0) + 1
            )
        if self.sample is None or entry.duration_ms > self.sample.duration_ms:
            self.sample = entry
        self.all_entries.append(entry)
        # Update group metadata from first entry
        if self.count == 1:
            self.operation = entry.operation
            self.collection = entry.collection
            self.database = entry.database


@dataclass
class IndexInfo:
    """Metadata about a single index, provided by the user or introspected."""
    name: str
    collection: str
    database: Optional[str] = None
    db_type: DBType = DBType.MONGODB
    # For MongoDB: list of (field, direction) pairs, e.g. [("a",1),("b",-1)]
    # For MySQL/PG: list of (column, order) pairs
    key_fields: List[tuple] = field(default_factory=list)
    is_unique: bool = False
    is_sparse: bool = False
    is_partial: bool = False
    partial_filter: Optional[Dict] = None
    is_ttl: bool = False
    ttl_seconds: Optional[int] = None
    index_type: str = "BTREE"   # BTREE, HASH, TEXT, GEO, etc.
    # Statistics (filled from db or estimated)
    cardinality: Optional[int] = None   # distinct values
    size_bytes: Optional[int] = None
    usage_count: Optional[int] = None   # times used since reset


@dataclass
class Suggestion:
    """A single optimization suggestion."""
    severity: Severity
    category: str          # "index", "query", "schema", "config"
    title: str
    detail: str
    recommendation: str
    example: Optional[str] = None
    doc_url: Optional[str] = None

    def __str__(self) -> str:
        return f"[{self.severity.value}] {self.title}: {self.recommendation}"


@dataclass
class TQRReport:
    """Top-level report object containing all analysis results."""
    db_type: DBType
    source_file: Optional[str] = None
    generated_at: Optional[str] = None

    total_queries_parsed: int = 0
    total_unique_fingerprints: int = 0
    total_duration_ms: float = 0.0
    top_queries: List[QueryGroup] = field(default_factory=list)

    # Index analysis
    indexes: List[IndexInfo] = field(default_factory=list)
    redundant_indexes: List[Dict] = field(default_factory=list)
    unused_indexes: List[IndexInfo] = field(default_factory=list)
    missing_index_suggestions: List[Suggestion] = field(default_factory=list)

    # Per-query suggestions
    query_suggestions: Dict[str, List[Suggestion]] = field(default_factory=dict)

    # Global suggestions
    global_suggestions: List[Suggestion] = field(default_factory=list)

    metadata: Dict[str, Any] = field(default_factory=dict)
