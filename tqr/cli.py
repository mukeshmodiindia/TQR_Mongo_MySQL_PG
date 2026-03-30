"""
TQR Command-Line Interface

Usage examples:
  # MongoDB log
  tqr mongodb mongod.log
  tqr mongodb mongod.log --slow-ms 100 --top 20 --output report.html --format html
  tqr mongodb mongod.log --indexes indexes.json --format json --output report.json

  # MySQL slow query log
  tqr mysql slow-query.log
  tqr mysql slow-query.log --slow-ms 500 --sort avg_time

  # PostgreSQL log
  tqr postgresql pg.log
  tqr postgresql pgss.csv --source pgss  # pg_stat_statements CSV

  # Index introspection (live DB)
  tqr mongodb mongod.log --connect "mongodb://localhost:27017" --db myapp

  # Index list from JSON file
  tqr mysql slow.log --indexes indexes.json

Index JSON format:
  [
    {
      "name": "idx_user_status",
      "collection": "users",
      "fields": [{"field": "user_id", "direction": 1}, {"field": "status", "direction": 1}],
      "is_unique": false,
      "usage_count": 42500
    }
  ]
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import List, Optional

import click

from tqr import __version__
from tqr.analyzers.engine import TQREngine
from tqr.models import DBType, IndexInfo


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_indexes_from_json(path: str, db_type: DBType) -> List[IndexInfo]:
    with open(path) as fh:
        raw = json.load(fh)
    indexes = []
    for item in raw:
        fields = [
            (f["field"], f.get("direction", 1))
            for f in item.get("fields", item.get("key_fields", []))
        ]
        idx = IndexInfo(
            name=item.get("name", "unnamed"),
            collection=item.get("collection", item.get("table", "")),
            database=item.get("database", item.get("db")),
            db_type=db_type,
            key_fields=fields,
            is_unique=item.get("is_unique", False),
            is_sparse=item.get("is_sparse", False),
            is_partial=item.get("is_partial", False),
            is_ttl=item.get("is_ttl", False),
            index_type=item.get("type", item.get("index_type", "BTREE")),
            cardinality=item.get("cardinality"),
            size_bytes=item.get("size_bytes"),
            usage_count=item.get("usage_count"),
        )
        indexes.append(idx)
    return indexes


def _fetch_mongo_indexes(uri: str, database: str) -> List[IndexInfo]:
    """Live MongoDB index introspection via pymongo."""
    try:
        import pymongo
    except ImportError:
        raise click.ClickException(
            "pymongo is required for live index introspection. "
            "Install: pip install pymongo"
        )
    client = pymongo.MongoClient(uri, serverSelectionTimeoutMS=5000)
    db = client[database]
    indexes = []
    for col_name in db.list_collection_names():
        col = db[col_name]
        try:
            for idx_info in col.list_indexes():
                key = [(f, d) for f, d in idx_info["key"].items()]
                idx = IndexInfo(
                    name=idx_info["name"],
                    collection=col_name,
                    database=database,
                    db_type=DBType.MONGODB,
                    key_fields=key,
                    is_unique=idx_info.get("unique", False),
                    is_sparse=idx_info.get("sparse", False),
                    is_partial="partialFilterExpression" in idx_info,
                    partial_filter=idx_info.get("partialFilterExpression"),
                    is_ttl="expireAfterSeconds" in idx_info,
                    ttl_seconds=idx_info.get("expireAfterSeconds"),
                    index_type="TEXT" if any(d == "text" for _, d in key)
                               else "GEO" if any(d in ("2dsphere", "2d") for _, d in key)
                               else "BTREE",
                )
                indexes.append(idx)
        except Exception:
            pass
    return indexes


def _fetch_mysql_indexes(host: str, port: int, user: str, password: str, database: str) -> List[IndexInfo]:
    """Live MySQL index introspection."""
    try:
        import mysql.connector
    except ImportError:
        raise click.ClickException(
            "mysql-connector-python is required. Install: pip install mysql-connector-python"
        )
    conn = mysql.connector.connect(
        host=host, port=port, user=user, password=password, database=database
    )
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT TABLE_NAME, INDEX_NAME, COLUMN_NAME, SEQ_IN_INDEX, "
        "NON_UNIQUE, CARDINALITY, INDEX_TYPE "
        "FROM information_schema.STATISTICS "
        "WHERE TABLE_SCHEMA = %s ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX",
        (database,),
    )
    rows = cursor.fetchall()
    conn.close()

    # Group by (table, index_name)
    from collections import defaultdict
    grouped = defaultdict(list)
    for row in rows:
        key = (row["TABLE_NAME"], row["INDEX_NAME"])
        grouped[key].append(row)

    indexes = []
    for (table, idx_name), cols in grouped.items():
        key_fields = [(c["COLUMN_NAME"], 1) for c in sorted(cols, key=lambda x: x["SEQ_IN_INDEX"])]
        cardinality = cols[0].get("CARDINALITY")
        is_unique = cols[0]["NON_UNIQUE"] == 0
        idx = IndexInfo(
            name=idx_name,
            collection=table,
            database=database,
            db_type=DBType.MYSQL,
            key_fields=key_fields,
            is_unique=is_unique,
            index_type=cols[0].get("INDEX_TYPE", "BTREE"),
            cardinality=cardinality,
        )
        indexes.append(idx)
    return indexes


def _fetch_pg_indexes(dsn: str, database: str) -> List[IndexInfo]:
    """Live PostgreSQL index introspection."""
    try:
        import psycopg2
        import psycopg2.extras
    except ImportError:
        raise click.ClickException(
            "psycopg2-binary is required. Install: pip install psycopg2-binary"
        )
    conn = psycopg2.connect(dsn)
    cursor = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cursor.execute("""
        SELECT
            t.relname AS table_name,
            i.relname AS index_name,
            ix.indisunique AS is_unique,
            ix.indisprimary AS is_primary,
            am.amname AS index_type,
            pg_relation_size(i.oid) AS size_bytes,
            array_agg(a.attname ORDER BY k.ordinality) AS columns,
            ix.indpred IS NOT NULL AS is_partial
        FROM
            pg_class t
            JOIN pg_index ix ON t.oid = ix.indrelid
            JOIN pg_class i ON ix.indexrelid = i.oid
            JOIN pg_am am ON i.relam = am.oid
            JOIN LATERAL unnest(ix.indkey) WITH ORDINALITY AS k(attnum, ordinality)
                 ON TRUE
            JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.attnum
            JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE
            n.nspname NOT IN ('pg_catalog', 'information_schema')
            AND n.nspname = 'public'
        GROUP BY
            t.relname, i.relname, ix.indisunique, ix.indisprimary, am.amname,
            i.oid, ix.indpred
        ORDER BY t.relname, i.relname
    """)
    rows = cursor.fetchall()
    conn.close()

    indexes = []
    for row in rows:
        key_fields = [(col, 1) for col in (row["columns"] or [])]
        idx = IndexInfo(
            name=row["index_name"],
            collection=row["table_name"],
            database=database,
            db_type=DBType.POSTGRESQL,
            key_fields=key_fields,
            is_unique=row["is_unique"],
            is_partial=row["is_partial"],
            index_type=row["index_type"].upper(),
            size_bytes=row["size_bytes"],
        )
        indexes.append(idx)
    return indexes


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

@click.group()
@click.version_option(version=__version__, prog_name="tqr")
def main():
    """TQR — Top Query Report.

    Analyze slow queries for MongoDB, MySQL, and PostgreSQL.
    Get index suggestions, ESR rule advice, redundancy detection, and more.
    """
    pass


_common_options = [
    click.argument("logfile"),
    click.option("--slow-ms", default=0, type=float, show_default=True,
                 help="Minimum query duration in ms to include."),
    click.option("--top", "top_n", default=20, type=int, show_default=True,
                 help="Number of top queries to show."),
    click.option("--sort", "sort_by", default="total_time", show_default=True,
                 type=click.Choice(["total_time", "avg_time", "count"]),
                 help="Sort top queries by this metric."),
    click.option("--format", "output_format", default="text", show_default=True,
                 type=click.Choice(["text", "json", "html"]),
                 help="Output format."),
    click.option("--output", "-o", default=None,
                 help="Output file path (default: stdout for text/json)."),
    click.option("--indexes", "index_file", default=None,
                 help="JSON file with existing index definitions."),
    click.option("--no-color", is_flag=True, default=False,
                 help="Disable color output (text format)."),
    click.option("--max-entries", default=None, type=int,
                 help="Stop after parsing this many log entries."),
]


def add_options(options):
    def decorator(f):
        for opt in reversed(options):
            f = opt(f)
        return f
    return decorator


@main.command("mongodb")
@add_options(_common_options)
@click.option("--mongo-version", default="7", type=click.Choice(["4", "5", "6", "7", "8"]),
              show_default=True, help="MongoDB version (affects log format hints).")
@click.option("--connect", default=None, help="MongoDB URI for live index introspection.")
@click.option("--db", "database", default=None,
              help="Database name (required with --connect).")
def cmd_mongodb(logfile, slow_ms, top_n, sort_by, output_format, output,
                index_file, no_color, max_entries, mongo_version, connect, database):
    """Analyze a MongoDB slow query log (mongod.log)."""
    from tqr.parsers.mongodb_parser import parse_mongodb_log
    from tqr.reporters.text_reporter import print_report
    from tqr.reporters.json_reporter import report_to_json
    from tqr.reporters.html_reporter import save_html, render_html

    click.echo(f"[TQR] Parsing MongoDB log: {logfile}", err=True)
    entries = list(parse_mongodb_log(logfile, min_duration_ms=slow_ms, max_entries=max_entries))
    click.echo(f"[TQR] Parsed {len(entries):,} entries.", err=True)

    engine = TQREngine(DBType.MONGODB, min_duration_ms=slow_ms, top_n=top_n, sort_by=sort_by)
    engine.load_entries(entries)

    # Load indexes
    indexes = []
    if connect:
        if not database:
            raise click.ClickException("--db is required with --connect")
        click.echo(f"[TQR] Fetching indexes from {connect} ...", err=True)
        indexes = _fetch_mongo_indexes(connect, database)
        click.echo(f"[TQR] Found {len(indexes)} indexes.", err=True)
    elif index_file:
        indexes = _load_indexes_from_json(index_file, DBType.MONGODB)
        click.echo(f"[TQR] Loaded {len(indexes)} indexes from file.", err=True)
    engine.load_indexes(indexes)

    report = engine.analyze(source_file=logfile)
    _output_report(report, output_format, output, no_color)


@main.command("mysql")
@add_options(_common_options)
@click.option("--connect", default=None,
              help="MySQL DSN: host:port:user:password:database for live index introspection.")
def cmd_mysql(logfile, slow_ms, top_n, sort_by, output_format, output,
              index_file, no_color, max_entries, connect):
    """Analyze a MySQL slow query log."""
    from tqr.parsers.mysql_parser import parse_mysql_slow_log
    from tqr.reporters.text_reporter import print_report

    click.echo(f"[TQR] Parsing MySQL slow query log: {logfile}", err=True)
    entries = list(parse_mysql_slow_log(logfile, min_duration_ms=slow_ms, max_entries=max_entries))
    click.echo(f"[TQR] Parsed {len(entries):,} entries.", err=True)

    engine = TQREngine(DBType.MYSQL, min_duration_ms=slow_ms, top_n=top_n, sort_by=sort_by)
    engine.load_entries(entries)

    indexes = []
    if connect:
        parts = connect.split(":")
        if len(parts) != 5:
            raise click.ClickException("--connect format: host:port:user:password:database")
        host, port, user, password, database = parts
        indexes = _fetch_mysql_indexes(host, int(port), user, password, database)
        click.echo(f"[TQR] Found {len(indexes)} indexes.", err=True)
    elif index_file:
        indexes = _load_indexes_from_json(index_file, DBType.MYSQL)
    engine.load_indexes(indexes)

    report = engine.analyze(source_file=logfile)
    _output_report(report, output_format, output, no_color)


@main.command("postgresql")
@add_options(_common_options)
@click.option("--source", default="log", type=click.Choice(["log", "pgss"]),
              show_default=True,
              help="'log' = pg log file, 'pgss' = pg_stat_statements CSV export.")
@click.option("--connect", default=None,
              help="PostgreSQL DSN for live index introspection (e.g. 'host=localhost dbname=mydb').")
@click.option("--db", "database", default="postgres",
              help="Database name (used with --connect).")
def cmd_postgresql(logfile, slow_ms, top_n, sort_by, output_format, output,
                   index_file, no_color, max_entries, source, connect, database):
    """Analyze a PostgreSQL log file or pg_stat_statements CSV export."""
    from tqr.parsers.pg_parser import parse_pg_log, parse_pg_stat_statements

    click.echo(f"[TQR] Parsing PostgreSQL {source}: {logfile}", err=True)
    if source == "pgss":
        entries = list(parse_pg_stat_statements(logfile, min_duration_ms=slow_ms,
                                                max_entries=max_entries, database=database))
    else:
        entries = list(parse_pg_log(logfile, min_duration_ms=slow_ms, max_entries=max_entries))
    click.echo(f"[TQR] Parsed {len(entries):,} entries.", err=True)

    engine = TQREngine(DBType.POSTGRESQL, min_duration_ms=slow_ms, top_n=top_n, sort_by=sort_by)
    engine.load_entries(entries)

    indexes = []
    if connect:
        indexes = _fetch_pg_indexes(connect, database)
        click.echo(f"[TQR] Found {len(indexes)} indexes.", err=True)
    elif index_file:
        indexes = _load_indexes_from_json(index_file, DBType.POSTGRESQL)
    engine.load_indexes(indexes)

    report = engine.analyze(source_file=logfile)
    _output_report(report, output_format, output, no_color)


# ---------------------------------------------------------------------------
# ESR standalone advisor
# ---------------------------------------------------------------------------

@main.command("esr")
@click.option("--filter", "filter_json", required=True,
              help='MongoDB filter document as JSON, e.g. \'{"status":"active","age":{"$gt":18}}\'')
@click.option("--sort", "sort_json", default=None,
              help='Sort document as JSON, e.g. \'{"created_at":-1}\'')
@click.option("--project", "project_json", default=None,
              help='Projection document as JSON.')
@click.option("--collection", default="collection",
              help="Collection name.")
@click.option("--index", "index_json", default=None,
              help='Existing index key as JSON, e.g. \'{"age":1,"status":1}\'')
def cmd_esr(filter_json, sort_json, project_json, collection, index_json):
    """Analyze a MongoDB query against the ESR rule and suggest an index.

    Example:
      tqr esr --collection orders \\
        --filter '{"status":"active","total":{"$gt":100}}' \\
        --sort '{"created_at":-1}' \\
        --project '{"_id":0,"order_id":1,"total":1}'
    """
    from tqr.advisors.esr import generate_esr_suggestion, analyze_projection

    try:
        filter_doc = json.loads(filter_json)
        sort_doc = json.loads(sort_json) if sort_json else None
        project_doc = json.loads(project_json) if project_json else None
        existing = None
        if index_json:
            idx_raw = json.loads(index_json)
            existing = list(idx_raw.items())
    except json.JSONDecodeError as e:
        raise click.ClickException(f"Invalid JSON: {e}")

    result = generate_esr_suggestion(
        collection=collection,
        filter_doc=filter_doc,
        sort_doc=sort_doc,
        project_doc=project_doc,
        existing_index=existing,
    )

    if not result:
        click.echo("No suggestions — query may not benefit from compound index.")
        return

    click.echo()
    click.echo("=" * 60)
    click.echo("ESR Analysis")
    click.echo("=" * 60)
    click.echo()
    click.echo(f"Severity : {result.severity}")
    click.echo()
    click.echo("Field Roles:")
    for fa in result.field_roles:
        click.echo(f"  {fa.name:30s}  {fa.role.value}")
    click.echo()
    click.echo("Suggested Index:")
    click.echo(result.example_create)
    click.echo()
    click.echo("Explanation:")
    for part in result.explanation.split(" | "):
        click.echo(f"  • {part}")
    click.echo()
    if result.issues:
        click.echo("Issues with existing index:")
        for issue in result.issues:
            click.echo(f"  [!] {issue}")
    else:
        click.echo("No ESR violations detected in existing index.")

    # Covered query analysis
    if project_doc:
        click.echo()
        index_fields = [f for f, _ in result.suggested_index]
        cov = analyze_projection(filter_doc, sort_doc, project_doc, index_fields)
        click.echo(f"Covered query: {'YES' if cov['is_covered'] else 'NO'}")
        if not cov["is_covered"]:
            click.echo(f"  Missing from index: {cov['missing_from_index']}")
        click.echo(f"  {cov['recommendation']}")


# ---------------------------------------------------------------------------
# Index redundancy check
# ---------------------------------------------------------------------------

@main.command("check-indexes")
@click.argument("index_file")
@click.option("--db-type", default="mongodb",
              type=click.Choice(["mongodb", "mysql", "postgresql"]))
def cmd_check_indexes(index_file, db_type):
    """Check an index JSON file for redundant and duplicate indexes.

    Example:
      tqr check-indexes indexes.json --db-type mongodb
    """
    from tqr.advisors.redundancy import find_redundant_indexes, find_unused_indexes

    db = DBType(db_type)
    indexes = _load_indexes_from_json(index_file, db)
    click.echo(f"Loaded {len(indexes)} indexes from {index_file}")
    click.echo()

    redundancies = find_redundant_indexes(indexes, db)
    if redundancies:
        click.echo(f"Found {len(redundancies)} redundant index(es):\n")
        for r in redundancies:
            click.echo(f"  [REDUNDANT] '{r.redundant_index.name}'")
            click.echo(f"    Covered by: '{r.covered_by.name}'")
            click.echo(f"    Reason: {r.reason}")
            click.echo(f"    Drop:   {r.drop_command}")
            click.echo()
    else:
        click.echo("No redundant indexes found.")

    unused = find_unused_indexes(indexes)
    if unused:
        click.echo(f"\nFound {len(unused)} potentially unused index(es):")
        for idx in unused:
            click.echo(f"  [UNUSED] '{idx.name}' on {idx.collection} (used {idx.usage_count}x)")
    else:
        click.echo("No unused indexes found.")


# ---------------------------------------------------------------------------
# Output helper
# ---------------------------------------------------------------------------

def _output_report(report, output_format: str, output_path: Optional[str], no_color: bool):
    if output_format == "json":
        from tqr.reporters.json_reporter import report_to_json, save_json
        if output_path:
            save_json(report, output_path)
            click.echo(f"[TQR] JSON report saved to: {output_path}", err=True)
        else:
            click.echo(report_to_json(report))

    elif output_format == "html":
        from tqr.reporters.html_reporter import save_html, render_html
        if output_path:
            save_html(report, output_path)
            click.echo(f"[TQR] HTML report saved to: {output_path}", err=True)
        else:
            click.echo(render_html(report))

    else:  # text
        from tqr.reporters.text_reporter import print_report
        if output_path:
            with open(output_path, "w") as fh:
                print_report(report, output_file=fh, no_color=True)
            click.echo(f"[TQR] Text report saved to: {output_path}", err=True)
        else:
            print_report(report, no_color=no_color)


if __name__ == "__main__":
    main()
