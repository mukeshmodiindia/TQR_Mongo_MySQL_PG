"""
Rich terminal (text) reporter using the 'rich' library.

Produces a color-coded, table-based report in the terminal.
"""
from __future__ import annotations

import sys
from typing import List, Optional

from tqr.models import DBType, QueryGroup, Severity, Suggestion, TQRReport
from tqr.utils.stats import format_ms

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich import box
    from rich.text import Text
    from rich.rule import Rule
    from rich.padding import Padding
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold yellow",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_SEVERITY_ICON = {
    Severity.CRITICAL: "[X]",
    Severity.HIGH: "[!]",
    Severity.MEDIUM: "[~]",
    Severity.LOW: "[i]",
    Severity.INFO: "[ ]",
}


def _console(file=None) -> "Console":
    return Console(file=file or sys.stdout, highlight=False)


def print_report(report: TQRReport, output_file=None, no_color: bool = False):
    if not HAS_RICH:
        _print_plain(report, output_file)
        return

    console = Console(file=output_file or sys.stdout, highlight=False, no_color=no_color)
    _render_header(console, report)
    _render_summary(console, report)
    _render_top_queries(console, report)
    _render_suggestions(console, report)
    _render_index_section(console, report)
    _render_footer(console, report)


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------

def _render_header(console, report: TQRReport):
    db_label = report.db_type.value.upper()
    title = (
        f"[bold cyan]TQR — Top Query Report[/bold cyan]\n"
        f"[dim]Database:[/dim] [bold]{db_label}[/bold]  "
        f"[dim]Source:[/dim] [bold]{report.source_file or 'stdin'}[/bold]  "
        f"[dim]Generated:[/dim] {report.generated_at or 'N/A'}"
    )
    console.print(Panel(title, expand=False, border_style="cyan"))
    console.print()


def _render_summary(console, report: TQRReport):
    console.print(Rule("[bold]Summary[/bold]", style="cyan"))
    t = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    t.add_column("Key", style="bold")
    t.add_column("Value")
    t.add_row("Total queries parsed", f"{report.total_queries_parsed:,}")
    t.add_row("Unique query fingerprints", f"{report.total_unique_fingerprints:,}")
    t.add_row("Total query time", format_ms(report.total_duration_ms))
    t.add_row("Indexes provided", str(len(report.indexes)))
    t.add_row("Redundant indexes found", str(len(report.redundant_indexes)))
    t.add_row("Unused indexes found", str(len(report.unused_indexes)))
    console.print(t)
    console.print()


def _render_top_queries(console, report: TQRReport):
    if not report.top_queries:
        return
    console.print(Rule(f"[bold]Top {len(report.top_queries)} Queries[/bold]", style="cyan"))

    for rank, group in enumerate(report.top_queries, 1):
        _render_query_group(console, rank, group, report)
    console.print()


def _render_query_group(console, rank: int, group: QueryGroup, report: TQRReport):
    # Header line
    op_str = f"[bold green]{group.operation or 'query'}[/bold green]"
    col_str = f"[bold]{group.collection or 'unknown'}[/bold]"
    console.print(
        f"  [bold cyan]#{rank}[/bold cyan]  {op_str} on {col_str}"
        f"  [dim]fingerprint:[/dim] {group.fingerprint}"
    )

    t = Table(box=box.SIMPLE_HEAVY, padding=(0, 1), show_header=True)
    t.add_column("Metric", style="bold", min_width=22)
    t.add_column("Value", min_width=14)
    t.add_column("Metric", style="bold", min_width=22)
    t.add_column("Value", min_width=14)

    def _ms(v):
        return f"[{'red' if v > 1000 else 'yellow' if v > 100 else 'green'}]{format_ms(v)}[/]"

    t.add_row(
        "Executions", f"{group.count:,}",
        "Total time", _ms(group.total_duration_ms),
    )
    t.add_row(
        "Avg duration", _ms(group.avg_duration_ms),
        "Max duration", _ms(group.max_duration_ms),
    )
    t.add_row(
        "P95 duration", _ms(group.p95_duration_ms),
        "P99 duration", _ms(group.p99_duration_ms),
    )
    t.add_row(
        "Time share", f"{group.total_time_share:.1f}%",
        "Full scans", f"[{'red' if group.full_scan_pct > 50 else 'yellow'}]{group.full_scan_pct:.0f}%[/]",
    )

    if group.db_type == DBType.MONGODB:
        t.add_row(
            "Avg keys examined", f"{group.avg_docs_examined:.0f}",
            "Avg docs returned", f"{group.avg_returned:.0f}",
        )
        t.add_row(
            "Selectivity ratio", f"{group.selectivity_ratio*100:.2f}%",
            "Plan summaries", _top_plan(group),
        )
    else:
        t.add_row(
            "Avg rows examined", f"{group.avg_docs_examined:.0f}",
            "Avg rows returned", f"{group.avg_returned:.0f}",
        )
        t.add_row(
            "Selectivity ratio", f"{group.selectivity_ratio*100:.2f}%",
            "Lock time (avg)", format_ms(
                sum(e.lock_time_ms for e in group.all_entries) / group.count
                if group.count else 0
            ),
        )

    console.print(t)

    # Sample query
    sample = group.sample
    if sample:
        raw = sample.raw_query[:300].replace("\n", " ")
        console.print(f"    [dim]Sample:[/dim] [italic]{raw}[/italic]")

    # Per-query suggestions
    suggs = report.query_suggestions.get(group.fingerprint, [])
    if suggs:
        for s in suggs:
            style = _SEVERITY_STYLE.get(s.severity, "")
            icon = _SEVERITY_ICON.get(s.severity, "")
            console.print(
                f"    [{style}]{icon} [{s.severity.value}][/{style}] "
                f"[bold]{s.title}[/bold]"
            )
            console.print(f"      [dim]{s.detail[:200]}[/dim]")
            console.print(f"      [green]→ {s.recommendation[:300]}[/green]")
            if s.example:
                console.print(f"      [bold blue]Example:[/bold blue]")
                for line in s.example.split("\n"):
                    console.print(f"        [cyan]{line}[/cyan]")

    console.print()


def _top_plan(group: QueryGroup) -> str:
    if not group.plan_summaries:
        return "N/A"
    top = max(group.plan_summaries.items(), key=lambda x: x[1])
    return f"{top[0][:30]} ({top[1]}x)"


def _render_suggestions(console, report: TQRReport):
    global_suggs = report.global_suggestions
    if not global_suggs:
        return
    console.print(Rule("[bold]Global Suggestions[/bold]", style="yellow"))
    for s in global_suggs:
        style = _SEVERITY_STYLE.get(s.severity, "")
        icon = _SEVERITY_ICON.get(s.severity, "")
        console.print(
            f"  [{style}]{icon} [{s.severity.value}][/{style}] "
            f"[bold]{s.title}[/bold]"
        )
        console.print(f"    [dim]{s.detail[:250]}[/dim]")
        console.print(f"    [green]→ {s.recommendation[:300]}[/green]")
        if s.example:
            console.print(f"    [bold blue]Example:[/bold blue] [cyan]{s.example[:150]}[/cyan]")
        console.print()


def _render_index_section(console, report: TQRReport):
    if not report.indexes:
        return

    console.print(Rule("[bold]Index Analysis[/bold]", style="cyan"))

    # All indexes
    t = Table(title="Current Indexes", box=box.SIMPLE_HEAD, show_header=True)
    t.add_column("#", style="dim")
    t.add_column("Name", style="bold")
    t.add_column("Collection")
    t.add_column("Fields")
    t.add_column("Type")
    t.add_column("Unique")
    t.add_column("Partial")
    t.add_column("Usage")
    t.add_column("Size")

    for i, idx in enumerate(report.indexes, 1):
        fields_str = ", ".join(f"{f}:{d}" for f, d in idx.key_fields)
        usage = str(idx.usage_count) if idx.usage_count is not None else "?"
        size = (
            f"{idx.size_bytes / 1024 / 1024:.1f}MB"
            if idx.size_bytes
            else "?"
        )
        redundant = any(
            r["redundant"] == idx.name for r in report.redundant_indexes
        )
        unused = idx in report.unused_indexes
        name_style = "red" if redundant or unused else "bold"
        t.add_row(
            str(i),
            f"[{name_style}]{idx.name}[/{name_style}]",
            idx.collection,
            fields_str[:60],
            idx.index_type,
            "Y" if idx.is_unique else "N",
            "Y" if idx.is_partial else "N",
            usage,
            size,
        )
    console.print(t)
    console.print()

    # Redundant indexes
    if report.redundant_indexes:
        console.print(f"[bold red]Redundant Indexes ({len(report.redundant_indexes)}):[/bold red]")
        for r in report.redundant_indexes:
            console.print(
                f"  [red]• '{r['redundant']}'[/red] is redundant — covered by "
                f"[green]'{r['covered_by']}'[/green]"
            )
            console.print(f"    [dim]{r['reason'][:200]}[/dim]")
            console.print(f"    [cyan]→ {r['drop_command']}[/cyan]")
            if r.get("savings"):
                console.print(f"    [dim]Space savings: {r['savings']}[/dim]")
        console.print()

    # Unused indexes
    if report.unused_indexes:
        console.print(f"[bold yellow]Potentially Unused Indexes ({len(report.unused_indexes)}):[/bold yellow]")
        for idx in report.unused_indexes:
            console.print(
                f"  [yellow]• '{idx.name}'[/yellow] on {idx.collection} "
                f"(used {idx.usage_count} times)"
            )
        console.print()


def _render_footer(console, report: TQRReport):
    console.print(Rule(style="dim"))
    console.print(
        "[dim]TQR — Top Query Report | "
        "https://github.com/mukeshmodiindia/TQR_Mongo_MySQL_PG[/dim]"
    )


# ---------------------------------------------------------------------------
# Plain text fallback
# ---------------------------------------------------------------------------

def _print_plain(report: TQRReport, output_file=None):
    out = output_file or sys.stdout

    def p(*args):
        print(*args, file=out)

    p("=" * 70)
    p("TQR — Top Query Report")
    p(f"DB: {report.db_type.value}  Source: {report.source_file}")
    p(f"Generated: {report.generated_at}")
    p("=" * 70)
    p(f"Total queries: {report.total_queries_parsed:,}")
    p(f"Unique fingerprints: {report.total_unique_fingerprints:,}")
    p(f"Total time: {format_ms(report.total_duration_ms)}")
    p()

    for rank, group in enumerate(report.top_queries, 1):
        p(f"--- #{rank} {group.operation} on {group.collection} ---")
        p(f"  Count: {group.count}  Avg: {format_ms(group.avg_duration_ms)}  "
          f"Max: {format_ms(group.max_duration_ms)}  Total: {format_ms(group.total_duration_ms)}")
        p(f"  Full scans: {group.full_scan_pct:.0f}%  Selectivity: {group.selectivity_ratio*100:.2f}%")
        if group.sample:
            p(f"  Sample: {group.sample.raw_query[:200]}")
        suggs = report.query_suggestions.get(group.fingerprint, [])
        for s in suggs:
            p(f"  [{s.severity.value}] {s.title}: {s.recommendation[:200]}")
        p()
