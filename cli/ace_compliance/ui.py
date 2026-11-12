"""All Rich rendering for the ACE CLI.

Commands collect data and call these functions; scan logic never prints.
Console construction is centralized so ``--no-color``/``NO_COLOR``/non-TTY
behaviour is consistent across every command.
"""

from __future__ import annotations

import os
import sys
from typing import Iterable, Literal

from rich import box
from rich.columns import Columns
from rich.console import Console, Group, RenderableType
from rich.layout import Layout
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from ace_compliance.models import Finding, ScanResult, Severity, guess_language
from ace_compliance.rule_docs import RuleDoc
from ace_compliance.scoring import average_confidence, low_confidence_count

GroupBy = Literal["rule", "file", "severity"]

STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
ICON: dict[Severity, str] = {
    Severity.CRITICAL: "✖",
    Severity.HIGH: "▲",
    Severity.MEDIUM: "●",
    Severity.LOW: "○",
    Severity.INFO: "·",
}
SHORT: dict[Severity, str] = {
    Severity.CRITICAL: "CRIT",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED",
    Severity.LOW: "LOW",
    Severity.INFO: "INFO",
}
GRADE_STYLE = {"A": "green", "B": "green", "C": "yellow", "D": "dark_orange", "F": "red"}
BAR_COLOR = {
    Severity.CRITICAL: "red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "grey50",
}


# ---------------------------------------------------------------------------
# Console / shared bits
# ---------------------------------------------------------------------------

def make_console(
    *,
    no_color: bool = False,
    quiet: bool = False,
    width: int | None = None,
) -> Console:
    """Build a console that honours ``--no-color``, ``NO_COLOR`` and TTY state."""
    color_disabled = (
        no_color
        or bool(os.environ.get("NO_COLOR"))
        or not sys.stdout.isatty()
    )
    return Console(
        no_color=color_disabled,
        highlight=False,
        soft_wrap=False,
        width=width,
    )


def scan_progress(console: Console, enabled: bool) -> Progress | None:
    """Transient spinner used for the real scan stages (never in JSON/quiet)."""
    if not enabled or not console.is_terminal:
        return None
    return Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )


def banner(version: str = "") -> Text:
    line = Text()
    line.append(" ACE ", style="bold black on cyan")
    line.append("  compliance scanner  ", style="bold")
    if version:
        line.append(f"v{version}", style="dim")
    return line


def sev_badge(severity: Severity, *, short: bool = False) -> Text:
    label = SHORT[severity] if short else severity.name
    return Text(f" {ICON[severity]} {label} ", style=STYLE[severity])


def bar(value: int, total: int, width: int = 24, color: str = "red") -> Text:
    ratio = (value / total) if total else 0.0
    filled = max(0, min(width, int(round(width * ratio))))
    out = Text()
    out.append("█" * filled, style=color)
    out.append("░" * (width - filled), style="grey30")
    return out


def _one_line(value: str, limit: int = 160) -> str:
    text = " ".join((value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)].rstrip() + "…"


def _shorten(value: str, width: int = 48) -> str:
    if len(value) <= width:
        return value
    return value[: max(0, width - 1)].rstrip() + "…"


def _confidence_style(confidence: float) -> str:
    if confidence >= 0.7:
        return "green"
    if confidence >= 0.5:
        return "yellow"
    return "red"


def _risk_color(grade: str) -> str:
    return GRADE_STYLE.get(grade, "white")


# ---------------------------------------------------------------------------
# Summary panels
# ---------------------------------------------------------------------------

def score_panel(result: ScanResult) -> Panel:
    color = _risk_color(result.grade)
    body = Table.grid(padding=(0, 2))
    body.add_row(
        Text(f" {result.grade} ", style=f"bold black on {color}"),
        Text(f"{result.risk_index}/10", style=f"bold {color}"),
    )
    body.add_row("", bar(int(round(result.risk_index * 10)), 100, 18, color))
    body.add_row(Text("findings", style="dim"), Text(str(len(result.findings))))
    body.add_row(Text("rules", style="dim"), Text(str(len(result.by_rule()))))
    if result.suppressed:
        body.add_row(Text("suppressed", style="dim"), Text(str(result.suppressed)))
    return Panel(
        body,
        title="Risk",
        border_style=color,
        box=box.ROUNDED,
        padding=(0, 1),
    )


def severity_panel(result: ScanResult) -> Panel:
    counts = result.by_severity()
    total = max(len(result.findings), 1)
    grid = Table.grid(padding=(0, 1))
    for severity in sorted(Severity, reverse=True):
        count = counts.get(severity, 0)
        grid.add_row(
            Text(f"{SHORT[severity]:<4}", style=STYLE[severity].replace("on red", "")),
            bar(count, total, 16, BAR_COLOR[severity]),
            Text(f"{count:>3}"),
        )
    return Panel(
        grid,
        title="Severity",
        border_style="grey50",
        box=box.ROUNDED,
        padding=(0, 1),
    )


def meta_panel(result: ScanResult) -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_row(Text("target", style="dim"), _shorten(result.target, 40))
    grid.add_row(Text("files", style="dim"), str(result.files_scanned))
    grid.add_row(Text("duration", style="dim"), f"{result.duration_s:.1f}s")
    low = low_confidence_count(result.findings)
    pct = result.noise_pct
    grid.add_row(
        Text("noise", style="dim"),
        Text(
            f"{low} low-confidence ({pct}%)",
            style="yellow" if pct > 30 else "green",
        ),
    )
    if result.suppressed:
        grid.add_row(
            Text("suppressed", style="dim"),
            Text(f"{result.suppressed} by .ace.yml", style="dim"),
        )
    return Panel(
        grid,
        title="Scan",
        border_style="grey50",
        box=box.ROUNDED,
        padding=(0, 1),
    )


def summary(result: ScanResult, console: Console) -> RenderableType:
    panels = [score_panel(result), severity_panel(result), meta_panel(result)]
    if console.width < 120:
        return Group(*panels)
    return Columns(panels, equal=True, expand=True)


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------

def rules_table(result: ScanResult, *, top: int = 6) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="bold", expand=True)
    table.add_column("Rule", min_width=14, max_width=28, no_wrap=True, overflow="ellipsis")
    table.add_column("Sev", width=9, no_wrap=True)
    table.add_column("Hits", justify="right", width=5, no_wrap=True)
    table.add_column("Conf", justify="right", width=6, no_wrap=True)
    table.add_column("What", ratio=1, min_width=12, no_wrap=True, overflow="ellipsis")

    for rule_id, items in result.rules_by_risk()[:top]:
        worst = max(f.severity for f in items)
        confidence = average_confidence(items)
        table.add_row(
            Text(rule_id, style="bold"),
            sev_badge(worst, short=True),
            str(len(items)),
            Text(f"{confidence:.0%}", style=_confidence_style(confidence)),
            _one_line(items[0].title, 90),
        )
    return table


def hot_files(result: ScanResult, *, top: int = 5) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="bold", expand=True)
    table.add_column("File", ratio=1, min_width=16, no_wrap=True, overflow="ellipsis")
    table.add_column("Findings", justify="right", width=9, no_wrap=True)
    table.add_column("Worst", width=9, no_wrap=True)

    for filename, items in result.files_by_risk()[:top]:
        worst = max(f.severity for f in items)
        table.add_row(filename, str(len(items)), sev_badge(worst, short=True))
    return table


# ---------------------------------------------------------------------------
# Findings tree
# ---------------------------------------------------------------------------

def _rule_groups(result: ScanResult) -> list[tuple[str, list[Finding]]]:
    return result.rules_by_risk()


def _file_groups(result: ScanResult) -> list[tuple[str, list[Finding]]]:
    return result.files_by_risk()


def _severity_groups(result: ScanResult) -> list[tuple[Severity, list[Finding]]]:
    grouped = result.by_severity_group()
    return sorted(grouped.items(), key=lambda item: (-item[0], -len(item[1])))


def _add_finding(node: Tree, finding: Finding) -> None:
    label = Text(finding.location, style="underline cyan")
    if finding.is_low_confidence:
        label.append(f"  ({finding.confidence:.0%} confidence)", style="yellow")
    leaf = node.add(label)
    if finding.snippet:
        leaf.add(
            Syntax(
                finding.snippet,
                guess_language(finding.file),
                theme="ansi_dark",
                background_color="default",
                word_wrap=False,
                padding=0,
            )
        )


def findings_tree(
    result: ScanResult,
    min_severity: Severity = Severity.INFO,
    *,
    group_by: GroupBy = "rule",
    expand: str | None = None,
    per_group: int = 2,
    title_limit: int = 50,
) -> Tree:
    root = Tree("[bold]Findings[/] [dim](grouped by " + group_by + ")[/]")
    visible = [f for f in result.findings if f.severity >= min_severity]
    expanded_rule = expand.strip().upper() if expand else None

    if group_by == "file":
        groups: list[tuple[str, list[Finding]]] = []
        by_file: dict[str, list[Finding]] = {}
        for finding in visible:
            by_file.setdefault(finding.file, []).append(finding)
        groups = sorted(
            by_file.items(),
            key=lambda item: (-max(f.severity for f in item[1]), -len(item[1]), item[0]),
        )
    elif group_by == "severity":
        by_sev: dict[Severity, list[Finding]] = {}
        for finding in visible:
            by_sev.setdefault(finding.severity, []).append(finding)
        groups = sorted(by_sev.items(), key=lambda item: (-item[0], -len(item[1])))
    else:
        by_rule: dict[str, list[Finding]] = {}
        for finding in visible:
            by_rule.setdefault(finding.rule_id, []).append(finding)
        groups = sorted(
            by_rule.items(),
            key=lambda item: (
                -max(f.severity for f in item[1]),
                -len(item[1]),
                item[0],
            ),
        )

    for key, items in groups:
        worst = max(f.severity for f in items)
        if group_by == "rule":
            rule_id = str(key)
            if expanded_rule and rule_id.upper() != expanded_rule:
                continue
            heading = Text.assemble(
                sev_badge(worst, short=True),
                " ",
                (rule_id, "bold"),
                "  ",
                (_one_line(items[0].title, title_limit), ""),
                (f"  ×{len(items)}", "dim"),
            )
        elif group_by == "file":
            heading = Text.assemble(
                sev_badge(worst, short=True),
                " ",
                (str(key), "bold"),
                (f"  ×{len(items)}", "dim"),
            )
        else:
            severity = Severity(key)
            heading = Text.assemble(
                sev_badge(severity),
                (f"  ×{len(items)}", "dim"),
            )

        node = root.add(heading)
        show_all = bool(expanded_rule) and group_by == "rule"
        shown = items if show_all else items[:per_group]
        for finding in shown:
            _add_finding(node, finding)

        if len(items) > len(shown):
            if group_by == "rule":
                node.add(
                    Text(
                        f"… and {len(items) - len(shown)} more  "
                        f"(ace scan --expand {key})",
                        style="dim",
                    )
                )
            else:
                node.add(Text(f"… and {len(items) - len(shown)} more", style="dim"))

        fix = next((f.fix for f in items if f.fix), "")
        if fix:
            node.add(Text(f"fix: {_one_line(fix, 120)}", style="green"))

    if not visible:
        root.add(Text("No findings at or above the selected severity.", style="dim"))
    elif not groups:
        root.add(Text(f"No findings for rule {expand}.", style="dim"))
    return root


# ---------------------------------------------------------------------------
# Next steps
# ---------------------------------------------------------------------------

def _riskiest(result: ScanResult) -> Finding | None:
    if not result.findings:
        return None
    return max(
        result.findings,
        key=lambda f: (f.severity, f.confidence, -len(f.file)),
    )


def _noisy_rules(result: ScanResult) -> list[str]:
    noisy = [
        (rule_id, items)
        for rule_id, items in result.rules_by_risk()
        if average_confidence(items) < 0.5
    ]
    return [rule_id for rule_id, _ in noisy]


def next_steps(result: ScanResult, *, max_items: int = 3) -> Panel:
    lines: list[Text] = []
    top = _riskiest(result)

    if top is not None:
        lines.append(
            Text.assemble(
                ("1. ", "bold cyan"),
                ("Understand and fix the riskiest finding: ", ""),
                (f"ace explain {top.rule_id}", "bold"),
            )
        )

    noisy = _noisy_rules(result)
    if noisy:
        lines.append(
            Text.assemble(
                (f"{len(lines) + 1}. ", "bold cyan"),
                ("Review likely false positives: ", ""),
                (f"ace ignore {noisy[0]}", "bold"),
            )
        )
    elif top is not None:
        lines.append(
            Text.assemble(
                (f"{len(lines) + 1}. ", "bold cyan"),
                ("See every occurrence: ", ""),
                (f"ace scan --expand {top.rule_id}", "bold"),
            )
        )

    if result.findings:
        lines.append(
            Text.assemble(
                (f"{len(lines) + 1}. ", "bold cyan"),
                ("Auto-fix with the agent: ", ""),
                ("ace agent --backend-path .", "bold"),
            )
        )
    elif not lines:
        lines.append(
            Text.assemble(
                ("1. ", "bold cyan"),
                ("Nothing to fix — keep it clean with ", ""),
                ("ace dashboard", "bold"),
            )
        )

    return Panel(
        Group(*lines[:max_items]),
        title="Next steps",
        border_style="cyan",
        box=box.ROUNDED,
        padding=(0, 1),
    )


# ---------------------------------------------------------------------------
# Top-level renderers
# ---------------------------------------------------------------------------

def render_quiet(console: Console, result: ScanResult) -> None:
    server = result.server_risk_score
    risk = server if server is not None else result.risk_index
    line = (
        f"{result.max_severity.name} risk={risk}/10 "
        f"findings={len(result.findings)} grade={result.grade}"
    )
    if result.suppressed:
        line += f" suppressed={result.suppressed}"
    console.print(line, highlight=False, soft_wrap=False)


def render_report(
    console: Console,
    result: ScanResult,
    min_severity: Severity = Severity.INFO,
    *,
    group_by: GroupBy = "rule",
    expand: str | None = None,
    version: str = "",
) -> None:
    console.print(banner(version))
    console.print()
    console.print(summary(result, console))
    console.print()
    console.print(
        Panel(
            rules_table(result),
            title="Top rules",
            border_style="grey50",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )
    console.print()
    console.print(findings_tree(
        result,
        min_severity,
        group_by=group_by,
        expand=expand,
        title_limit=40 if console.width < 100 else 70,
    ))
    if result.suppressed:
        console.print()
        console.print(
            Text(
                f"{result.suppressed} finding(s) suppressed by .ace.yml",
                style="dim",
            )
        )
    console.print()
    console.print(next_steps(result))
    console.print()


def dashboard_renderable(console: Console, result: ScanResult, version: str = "") -> RenderableType:
    header = Panel(banner(version), box=box.SIMPLE, padding=(0, 1))
    rules_panel = Panel(
        rules_table(result, top=8),
        title="Top rules",
        border_style="grey50",
        box=box.ROUNDED,
        padding=(0, 1),
    )
    files_panel = Panel(
        hot_files(result, top=8),
        title="Hot files",
        border_style="grey50",
        box=box.ROUNDED,
        padding=(0, 1),
    )
    steps = next_steps(result)

    if console.width < 110:
        return Group(
            header,
            score_panel(result),
            severity_panel(result),
            meta_panel(result),
            rules_panel,
            files_panel,
            steps,
        )

    layout = Layout()
    layout.split_column(
        Layout(header, size=3, name="header"),
        Layout(name="summary", size=8),
        Layout(name="middle", size=18),
        Layout(steps, size=6, name="next"),
    )
    layout["summary"].split_row(
        Layout(score_panel(result)),
        Layout(severity_panel(result)),
        Layout(meta_panel(result)),
    )
    if console.width >= 140:
        layout["middle"].split_row(Layout(rules_panel), Layout(files_panel))
    else:
        layout["middle"].split_column(Layout(rules_panel), Layout(files_panel))
    return layout


def render_dashboard(console: Console, result: ScanResult, version: str = "") -> None:
    renderable = dashboard_renderable(console, result, version)
    if isinstance(renderable, Layout):
        console.print(renderable, height=36)
    else:
        console.print(renderable)


def _snippet_language(text: str) -> str:
    lowered = text.lower()
    if any(token in text for token in ("exec.Command", "db.Exec", "fmt.Sprintf")):
        return "go"
    if lowered.lstrip().startswith(("apiVersion:", "kind:", "spec:")):
        return "yaml"
    return "text"


def render_explain(console: Console, doc: RuleDoc, version: str = "") -> None:
    body = Group(
        Text(doc.title, style="bold"),
        Text(f"Rule: {doc.rule_id}    Severity: {doc.severity}", style="dim"),
        Text(),
        Text("Why it fires", style="bold cyan"),
        Text(doc.why),
        Text(),
        Text("Example", style="bold cyan"),
        Syntax(
            doc.example,
            _snippet_language(doc.example),
            theme="ansi_dark",
            background_color="default",
            word_wrap=False,
            padding=0,
        ),
        Text(),
        Text("How to fix", style="bold cyan"),
        Text(doc.fix),
        Text(),
        Text("How to suppress", style="bold cyan"),
        Text(doc.suppress),
    )
    console.print(banner(version))
    console.print()
    console.print(
        Panel(
            body,
            title=f" {doc.rule_id} ",
            border_style="cyan",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )
    console.print()


def render_doctor(console: Console, checks: Iterable, version: str = "") -> None:
    items = list(checks)
    table = Table(box=box.SIMPLE_HEAD, header_style="bold", expand=True)
    table.add_column("Check", min_width=18, max_width=28, no_wrap=True, overflow="ellipsis")
    table.add_column("Status", width=8, no_wrap=True)
    table.add_column("Detail", ratio=1, no_wrap=True, overflow="ellipsis")

    failed = 0
    for check in items:
        ok = bool(check.ok)
        failed += 0 if ok else 1
        status = Text("✔ ok", style="green") if ok else Text("✘ fail", style="red")
        detail: RenderableType = Text(check.detail or "")
        if not ok and getattr(check, "hint", ""):
            detail = Group(Text(check.detail or ""), Text(f"→ {check.hint}", style="dim"))
        table.add_row(check.name, status, detail)

    console.print(banner(version))
    console.print()
    console.print(
        Panel(
            table,
            title="Doctor",
            border_style="green" if failed == 0 else "red",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )
    console.print()
    if failed:
        console.print(Text(f"{failed} check(s) failed.", style="bold red"))
    else:
        console.print(Text("All checks passed.", style="bold green"))
    console.print()


def render_ignore(console: Console, path, suppression, created: bool) -> None:
    verb = "Added" if created else "Already present"
    console.print(Text(f"{verb} suppression", style="bold green"))
    console.print(Text(f"  rule : {suppression.rule_id}"))
    if suppression.file:
        console.print(Text(f"  file : {suppression.file}"))
    if suppression.reason:
        console.print(Text(f"  why  : {suppression.reason}"))
    console.print(Text(f"  file : {path}", style="dim"))
    console.print()
