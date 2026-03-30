"""
Statistical helpers used by analyzers and reporters.
"""
from __future__ import annotations

import math
import statistics
from typing import List, Optional, Sequence


def percentile(data: Sequence[float], pct: float) -> float:
    """Return the p-th percentile (0-100) of a sorted or unsorted sequence."""
    if not data:
        return 0.0
    sorted_data = sorted(data)
    n = len(sorted_data)
    if n == 1:
        return sorted_data[0]
    rank = pct / 100 * (n - 1)
    lower = int(rank)
    upper = min(lower + 1, n - 1)
    frac = rank - lower
    return sorted_data[lower] + frac * (sorted_data[upper] - sorted_data[lower])


def stddev(data: Sequence[float]) -> float:
    if len(data) < 2:
        return 0.0
    return statistics.stdev(data)


def coefficient_of_variation(data: Sequence[float]) -> float:
    """CV = stddev / mean. High CV means erratic query times."""
    if not data:
        return 0.0
    mean = statistics.mean(data)
    if mean == 0:
        return 0.0
    return stddev(data) / mean


def format_ms(ms: float) -> str:
    if ms >= 60_000:
        return f"{ms/60_000:.1f}m"
    if ms >= 1_000:
        return f"{ms/1_000:.2f}s"
    return f"{ms:.1f}ms"


def format_bytes(b: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024:
            return f"{b:.1f}{unit}"
        b /= 1024
    return f"{b:.1f}PB"


def severity_from_ratio(ratio: float) -> str:
    """
    Map a selectivity ratio (returned / examined) to a severity label.
    ratio == 1.0 → perfect (all examined docs were returned)
    ratio ~= 0   → full scan wasting lots of work
    """
    if ratio >= 0.9:
        return "LOW"
    if ratio >= 0.5:
        return "MEDIUM"
    if ratio >= 0.1:
        return "HIGH"
    return "CRITICAL"


def top_n_by_total_time(groups, n: int = 20):
    return sorted(groups, key=lambda g: g.total_duration_ms, reverse=True)[:n]


def top_n_by_avg_time(groups, n: int = 20):
    return sorted(groups, key=lambda g: g.avg_duration_ms, reverse=True)[:n]


def top_n_by_count(groups, n: int = 20):
    return sorted(groups, key=lambda g: g.count, reverse=True)[:n]
