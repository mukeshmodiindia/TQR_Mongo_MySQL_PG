# TQR — Top Query Report

A comprehensive slow-query analyzer for **MongoDB** (v6/7/8), **MySQL** (5.7/8.0/8.4), and **PostgreSQL** (12+).

Inspired by tools like Percona PMM/QAN and pt-query-digest — but with deeper index intelligence.

---

## Features

| Feature | MongoDB | MySQL | PostgreSQL |
|---------|---------|-------|------------|
| Log file parsing | ✅ JSON + legacy | ✅ Slow query log | ✅ Log file + pg_stat_statements |
| Query fingerprinting | ✅ | ✅ | ✅ |
| Top-N query ranking | ✅ | ✅ | ✅ |
| Full scan detection | ✅ COLLSCAN | ✅ type=ALL | ✅ Seq Scan |
| ESR rule analysis | ✅ | — | — |
| Index suggestions | ✅ | ✅ | ✅ (with INCLUDE) |
| Covered query advice | ✅ | — | ✅ Index-Only Scan |
| Redundant index detection | ✅ | ✅ | ✅ |
| Unused index detection | ✅ | ✅ | ✅ |
| Cardinality analysis | ✅ | ✅ | ✅ |
| Projection optimization | ✅ | ✅ | ✅ |
| Deep pagination detection | ✅ skip() | ✅ OFFSET | ✅ OFFSET |
| Live DB index introspection | ✅ pymongo | ✅ mysql-connector | ✅ psycopg2 |
| Output formats | text, JSON, HTML | text, JSON, HTML | text, JSON, HTML |

---

## Installation

```bash
pip install -r requirements.txt

# Optional: live DB connectivity
pip install pymongo               # MongoDB
pip install mysql-connector-python # MySQL
pip install psycopg2-binary       # PostgreSQL
```

---

## Quick Start

### MongoDB

```bash
# Analyze MongoDB slow query log
tqr mongodb /var/log/mongodb/mongod.log

# With index file and HTML output
tqr mongodb mongod.log --indexes indexes.json --format html --output report.html

# With live index introspection
tqr mongodb mongod.log --connect "mongodb://localhost:27017" --db myapp

# Filter by minimum duration, show top 30
tqr mongodb mongod.log --slow-ms 100 --top 30 --sort avg_time
```

### MySQL

```bash
# Analyze MySQL slow query log
tqr mysql /var/log/mysql/slow.log

# With live index introspection
tqr mysql slow.log --connect "localhost:3306:root:password:mydb"

# JSON output
tqr mysql slow.log --format json --output report.json
```

### PostgreSQL

```bash
# Analyze PostgreSQL log file (log_min_duration_statement must be set)
tqr postgresql /var/log/postgresql/postgresql.log

# Analyze pg_stat_statements CSV export
tqr postgresql pgss.csv --source pgss --db mydb

# Generate the CSV with:
# COPY (SELECT * FROM pg_stat_statements) TO '/tmp/pgss.csv' CSV HEADER;

# With live index introspection
tqr postgresql pg.log --connect "host=localhost dbname=mydb user=postgres"
```

### ESR Rule Advisor (standalone)

```bash
# Analyze a MongoDB query against the ESR rule
tqr esr \
  --collection orders \
  --filter '{"status":"active","total":{"$gt":100}}' \
  --sort '{"created_at":-1}' \
  --project '{"order_id":1,"total":1,"_id":0}'
```

Output:
```
ESR Analysis
============
Severity: CRITICAL

Field Roles:
  status      EQUALITY
  total       RANGE
  created_at  SORT
  order_id    PROJECTION

Suggested Index:
db.orders.createIndex(
  { "status": 1, "created_at": -1, "total": 1, "order_id": 1 },
  { "name": "idx_esr_suggested" }
)

Explanation:
  • EQUALITY (1): [status] – Exact-match predicates go first to maximally narrow working set.
  • SORT (1): [created_at] – Sort fields follow equality to enable index-backed sort.
  • RANGE (1): [total($gt)] – Range predicates go last.
  • PROJECTION (1): [order_id] – Enables a covered query (no document fetch).

Covered query: YES
```

### Index Redundancy Check

```bash
# Check a JSON file of indexes for redundancy
tqr check-indexes indexes.json --db-type mongodb
```

---

## Index JSON Format

Provide existing indexes for deeper analysis:

```json
[
  {
    "name": "idx_status",
    "collection": "orders",
    "fields": [{"field": "status", "direction": 1}],
    "is_unique": false,
    "usage_count": 0,
    "size_bytes": 4194304
  },
  {
    "name": "idx_status_created",
    "collection": "orders",
    "fields": [
      {"field": "status", "direction": 1},
      {"field": "created_at", "direction": -1}
    ],
    "is_unique": false,
    "usage_count": 8500
  }
]
```

---

## ESR Rule Reference

MongoDB compound index field ordering:

```
[E] Equality  → Fields with exact-match predicates ($eq, direct value)
[S] Sort      → Fields in the .sort() clause
[R] Range     → Fields with range predicates ($gt, $lt, $gte, $lte, $ne, $in, $regex, $exists)
```

**Example violation:**
```javascript
// BAD: Range before Sort — prevents index-backed sort
db.orders.createIndex({ total: 1, created_at: -1, status: 1 })

// GOOD: Equality → Sort → Range
db.orders.createIndex({ status: 1, created_at: -1, total: 1 })
```

---

## Cardinality Guidance

| Cardinality Class | Selectivity | Guidance |
|-------------------|-------------|----------|
| HIGH | > 20% | Ideal as leading index field |
| MEDIUM | 1-20% | OK as secondary field |
| LOW | < 1% | Avoid as standalone index; use compound or partial |
| BOOLEAN | ≤ 2 values | Never as standalone; always use partial/filtered index |

---

## Architecture

```
tqr/
├── parsers/
│   ├── mongodb_parser.py   # MongoDB JSON log (v4.4-v8) + legacy
│   ├── mysql_parser.py     # MySQL slow query log + Percona extensions
│   └── pg_parser.py        # PostgreSQL log file + pg_stat_statements CSV
├── advisors/
│   ├── esr.py              # ESR rule engine + covered query analysis
│   ├── index_advisor.py    # Per-DB index suggestion generators
│   ├── redundancy.py       # Redundant/unused index detection
│   └── cardinality.py      # Cardinality estimation + advice
├── analyzers/
│   └── engine.py           # Orchestration: parse → group → advise
├── reporters/
│   ├── text_reporter.py    # Rich terminal output
│   ├── json_reporter.py    # Structured JSON
│   └── html_reporter.py    # Self-contained HTML with dark theme
├── utils/
│   ├── fingerprint.py      # Query normalization (MongoDB + SQL)
│   └── stats.py            # Percentiles, format helpers
├── models.py               # Core data classes
└── cli.py                  # Click CLI entry point
```

---

## References

- [MongoDB ESR Rule](https://www.mongodb.com/docs/manual/tutorial/create-queries-that-ensure-selectivity/)
- [Percona PMM QAN](https://docs.percona.com/percona-monitoring-and-management/3/reference/dashboards/dashboard-postgresql-topqueries.html)
- [MySQL Slow Query Tuning](https://www.percona.com/blog/mysql-101-how-to-find-and-tune-a-slow-sql-query/)
- [pt-query-digest](https://www.percona.com/blog/identifying-high-load-mysql-slow-query-log-pt-query-digest/)
- [PostgreSQL EXPLAIN](https://www.postgresql.org/docs/current/sql-explain.html)
