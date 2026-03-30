"""
Basic smoke tests for TQR — validates parsers, fingerprinting, and advisors.
Run with: python -m pytest tests/ -v
"""
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

SAMPLE_DIR = os.path.join(os.path.dirname(__file__), "sample_logs")


# ---------------------------------------------------------------------------
# Fingerprinting
# ---------------------------------------------------------------------------

def test_mongo_fingerprint_stable():
    from tqr.utils.fingerprint import fingerprint_mongo
    fp1 = fingerprint_mongo("find", "orders", {"status": "pending", "total": {"$gt": 100}}, {"created_at": -1})
    fp2 = fingerprint_mongo("find", "orders", {"status": "active", "total": {"$gt": 999}}, {"created_at": -1})
    assert fp1 == fp2, "Different literal values should produce the same fingerprint"


def test_mongo_fingerprint_different_operators():
    from tqr.utils.fingerprint import fingerprint_mongo
    fp1 = fingerprint_mongo("find", "orders", {"status": "pending", "total": {"$gt": 100}})
    fp2 = fingerprint_mongo("find", "orders", {"status": "pending", "total": {"$lt": 100}})
    assert fp1 != fp2, "Different operators should produce different fingerprints"


def test_sql_fingerprint_stable():
    from tqr.utils.fingerprint import fingerprint_sql
    h1, r1 = fingerprint_sql("SELECT * FROM users WHERE id = 1")
    h2, r2 = fingerprint_sql("SELECT * FROM users WHERE id = 999")
    assert h1 == h2


def test_sql_fingerprint_in_list():
    from tqr.utils.fingerprint import fingerprint_sql
    h1, _ = fingerprint_sql("SELECT * FROM users WHERE id IN (1, 2, 3)")
    h2, _ = fingerprint_sql("SELECT * FROM users WHERE id IN (4, 5, 6, 7, 8)")
    assert h1 == h2


# ---------------------------------------------------------------------------
# MongoDB parser
# ---------------------------------------------------------------------------

def test_mongodb_parser_sample_log():
    from tqr.parsers.mongodb_parser import parse_mongodb_log_list
    log_path = os.path.join(SAMPLE_DIR, "mongodb_slow.log")
    entries = parse_mongodb_log_list(log_path)
    assert len(entries) > 0, "Should parse at least one entry"
    # Check first entry fields
    e = entries[0]
    assert e.duration_ms > 0
    assert e.collection is not None
    assert e.operation is not None


def test_mongodb_parser_collscan():
    from tqr.parsers.mongodb_parser import parse_mongodb_log_list
    log_path = os.path.join(SAMPLE_DIR, "mongodb_slow.log")
    entries = parse_mongodb_log_list(log_path)
    collscans = [e for e in entries if "COLLSCAN" in e.plan_summary]
    assert len(collscans) > 0, "Sample log should contain COLLSCAN entries"


def test_mongodb_parser_fingerprint_groups():
    from tqr.parsers.mongodb_parser import parse_mongodb_log_list
    log_path = os.path.join(SAMPLE_DIR, "mongodb_slow.log")
    entries = parse_mongodb_log_list(log_path)
    # Multiple identical queries should share a fingerprint
    fps = [e.fingerprint for e in entries]
    # The first 3 entries are identical queries
    assert fps[0] == fps[1] == fps[2], "Repeated queries should have same fingerprint"


# ---------------------------------------------------------------------------
# MySQL parser
# ---------------------------------------------------------------------------

def test_mysql_parser_sample_log():
    from tqr.parsers.mysql_parser import parse_mysql_slow_log_list
    log_path = os.path.join(SAMPLE_DIR, "mysql_slow.log")
    entries = parse_mysql_slow_log_list(log_path)
    assert len(entries) > 0
    e = entries[0]
    assert e.duration_ms > 0
    assert e.rows_examined > 0


def test_mysql_parser_lock_time():
    from tqr.parsers.mysql_parser import parse_mysql_slow_log_list
    log_path = os.path.join(SAMPLE_DIR, "mysql_slow.log")
    entries = parse_mysql_slow_log_list(log_path)
    # Entry with lock_time
    update_entry = [e for e in entries if e.operation == "update"]
    assert len(update_entry) > 0
    assert update_entry[0].lock_time_ms > 0


# ---------------------------------------------------------------------------
# PostgreSQL parser
# ---------------------------------------------------------------------------

def test_pg_parser_sample_log():
    from tqr.parsers.pg_parser import parse_pg_log_list
    log_path = os.path.join(SAMPLE_DIR, "postgresql_slow.log")
    entries = parse_pg_log_list(log_path)
    assert len(entries) > 0
    e = entries[0]
    assert e.duration_ms > 0


def test_pg_stat_statements_parser():
    from tqr.parsers.pg_parser import parse_pg_stat_statements_list
    csv_path = os.path.join(SAMPLE_DIR, "pgss_export.csv")
    entries = parse_pg_stat_statements_list(csv_path)
    assert len(entries) > 0
    e = entries[0]
    assert e.duration_ms > 0
    pgss_data = e.explain_plan or {}
    assert pgss_data.get("_pgss") is True
    assert pgss_data.get("calls", 0) > 0


# ---------------------------------------------------------------------------
# ESR advisor
# ---------------------------------------------------------------------------

def test_esr_equality_sort_range():
    from tqr.advisors.esr import generate_esr_suggestion, FieldRole
    result = generate_esr_suggestion(
        collection="orders",
        filter_doc={"status": "active", "total": {"$gt": 100}},
        sort_doc={"created_at": -1},
    )
    assert result is not None
    fields = {fa.name: fa.role for fa in result.field_roles}
    assert fields["status"] == FieldRole.EQUALITY
    assert fields["total"] == FieldRole.RANGE
    # Suggested index should be: status (E) → created_at (S) → total (R)
    idx_fields = [f for f, _ in result.suggested_index]
    assert idx_fields.index("status") < idx_fields.index("total"), \
        "Equality field 'status' should come before range field 'total'"


def test_esr_sort_before_range():
    from tqr.advisors.esr import generate_esr_suggestion
    result = generate_esr_suggestion(
        collection="orders",
        filter_doc={"status": "active", "total": {"$gt": 100}},
        sort_doc={"created_at": -1},
    )
    assert result is not None
    idx_fields = [f for f, _ in result.suggested_index]
    # created_at (Sort) should come before total (Range)
    if "created_at" in idx_fields and "total" in idx_fields:
        assert idx_fields.index("created_at") < idx_fields.index("total"), \
            "Sort field should come before range field"


def test_esr_in_operator_single_value():
    from tqr.advisors.esr import generate_esr_suggestion, FieldRole
    result = generate_esr_suggestion(
        collection="orders",
        filter_doc={"status": {"$in": ["active"]}},  # single value = EQUALITY
    )
    assert result is not None
    fields = {fa.name: fa.role for fa in result.field_roles}
    assert fields["status"] == FieldRole.EQUALITY


def test_esr_covered_query():
    from tqr.advisors.esr import analyze_projection
    result = analyze_projection(
        filter_doc={"status": "active"},
        sort_doc={"created_at": -1},
        project_doc={"order_id": 1, "_id": 0},
        index_fields=["status", "created_at", "order_id"],
    )
    assert result["is_covered"] is True


# ---------------------------------------------------------------------------
# Redundancy detection
# ---------------------------------------------------------------------------

def test_redundant_index_detection():
    from tqr.advisors.redundancy import find_redundant_indexes
    from tqr.models import DBType, IndexInfo
    indexes = [
        IndexInfo(name="idx_a", collection="orders", db_type=DBType.MONGODB,
                  key_fields=[("a", 1)]),
        IndexInfo(name="idx_a_b", collection="orders", db_type=DBType.MONGODB,
                  key_fields=[("a", 1), ("b", 1)]),
    ]
    results = find_redundant_indexes(indexes, DBType.MONGODB)
    assert len(results) == 1
    assert results[0].redundant_index.name == "idx_a"
    assert results[0].covered_by.name == "idx_a_b"


def test_non_redundant_different_order():
    from tqr.advisors.redundancy import find_redundant_indexes
    from tqr.models import DBType, IndexInfo
    indexes = [
        IndexInfo(name="idx_a_b", collection="orders", db_type=DBType.MONGODB,
                  key_fields=[("a", 1), ("b", 1)]),
        IndexInfo(name="idx_b_a", collection="orders", db_type=DBType.MONGODB,
                  key_fields=[("b", 1), ("a", 1)]),
    ]
    results = find_redundant_indexes(indexes, DBType.MONGODB)
    assert len(results) == 0, "Different field order = not redundant"


def test_protected_id_index():
    from tqr.advisors.redundancy import find_redundant_indexes
    from tqr.models import DBType, IndexInfo
    indexes = [
        IndexInfo(name="_id_", collection="orders", db_type=DBType.MONGODB,
                  key_fields=[("_id", 1)], is_unique=True),
        IndexInfo(name="idx_id_status", collection="orders", db_type=DBType.MONGODB,
                  key_fields=[("_id", 1), ("status", 1)]),
    ]
    results = find_redundant_indexes(indexes, DBType.MONGODB)
    # _id_ should be protected, not flagged
    redundant_names = [r.redundant_index.name for r in results]
    assert "_id_" not in redundant_names


# ---------------------------------------------------------------------------
# Full engine analysis
# ---------------------------------------------------------------------------

def test_engine_mongodb_analysis():
    from tqr.parsers.mongodb_parser import parse_mongodb_log_list
    from tqr.analyzers.engine import TQREngine
    from tqr.models import DBType
    log_path = os.path.join(SAMPLE_DIR, "mongodb_slow.log")
    entries = parse_mongodb_log_list(log_path)
    engine = TQREngine(DBType.MONGODB, top_n=10)
    engine.load_entries(entries)
    report = engine.analyze(source_file=log_path)
    assert report.total_queries_parsed > 0
    assert report.total_unique_fingerprints > 0
    assert len(report.top_queries) > 0
    # Should have suggestions for COLLSCAN queries
    all_suggs = [s for suggs in report.query_suggestions.values() for s in suggs]
    assert len(all_suggs) > 0


def test_engine_mysql_analysis():
    from tqr.parsers.mysql_parser import parse_mysql_slow_log_list
    from tqr.analyzers.engine import TQREngine
    from tqr.models import DBType
    log_path = os.path.join(SAMPLE_DIR, "mysql_slow.log")
    entries = parse_mysql_slow_log_list(log_path)
    engine = TQREngine(DBType.MYSQL, top_n=5)
    engine.load_entries(entries)
    report = engine.analyze(source_file=log_path)
    assert report.total_queries_parsed > 0
    assert len(report.top_queries) > 0


def test_engine_with_indexes():
    from tqr.parsers.mongodb_parser import parse_mongodb_log_list
    from tqr.analyzers.engine import TQREngine
    from tqr.models import DBType, IndexInfo
    log_path = os.path.join(SAMPLE_DIR, "mongodb_slow.log")
    entries = parse_mongodb_log_list(log_path)
    indexes_path = os.path.join(SAMPLE_DIR, "indexes_mongodb.json")
    import json
    with open(indexes_path) as f:
        idx_data = json.load(f)
    indexes = [
        IndexInfo(
            name=i["name"],
            collection=i["collection"],
            db_type=DBType.MONGODB,
            key_fields=[(f["field"], f["direction"]) for f in i["fields"]],
            is_unique=i.get("is_unique", False),
            usage_count=i.get("usage_count"),
            size_bytes=i.get("size_bytes"),
        )
        for i in idx_data
    ]
    engine = TQREngine(DBType.MONGODB, top_n=10)
    engine.load_entries(entries)
    engine.load_indexes(indexes)
    report = engine.analyze(source_file=log_path)
    # Should detect redundant indexes
    assert len(report.redundant_indexes) > 0
    # Should detect unused indexes
    assert len(report.unused_indexes) > 0


# ---------------------------------------------------------------------------
# Reporters
# ---------------------------------------------------------------------------

def test_json_reporter():
    from tqr.parsers.mongodb_parser import parse_mongodb_log_list
    from tqr.analyzers.engine import TQREngine
    from tqr.reporters.json_reporter import report_to_json
    from tqr.models import DBType
    log_path = os.path.join(SAMPLE_DIR, "mongodb_slow.log")
    entries = parse_mongodb_log_list(log_path)
    engine = TQREngine(DBType.MONGODB)
    engine.load_entries(entries)
    report = engine.analyze()
    json_str = report_to_json(report)
    data = json.loads(json_str)
    assert "meta" in data
    assert "top_queries" in data
    assert data["meta"]["db_type"] == "mongodb"
