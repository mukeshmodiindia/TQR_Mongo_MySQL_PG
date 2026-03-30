"""
TQR - Top Query Report
======================
A comprehensive slow-query analyzer for MongoDB, MySQL and PostgreSQL.

Inspired by tools like Percona PMM/QAN and pt-query-digest, TQR goes further
by providing:
  - ESR (Equality -> Sort -> Range) index ordering advice for MongoDB
  - Cardinality-aware index recommendations
  - Redundant / duplicate index detection
  - Projection pushdown analysis
  - Query fingerprinting and pattern aggregation
  - Rich HTML, JSON, and terminal reports
"""

__version__ = "1.0.0"
__author__ = "TQR Contributors"
