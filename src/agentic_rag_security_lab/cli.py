"""Command line interface for Agentic RAG Security Lab."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from agentic_rag_security_lab import __version__
from agentic_rag_security_lab.agent_eval.diff import diff_traces
from agentic_rag_security_lab.agent_eval.grader import grade_trace
from agentic_rag_security_lab.agent_eval.metrics import compute_metrics
from agentic_rag_security_lab.agent_eval.replay import load_expected_behavior, load_trace
from agentic_rag_security_lab.audit.store import DEFAULT_AUDIT_DB, AuditStore
from agentic_rag_security_lab.common.errors import AgentSecError
from agentic_rag_security_lab.common.utils import model_to_jsonable, read_json_file, write_text_file
from agentic_rag_security_lab.mcp_firewall.proxy import Firewall
from agentic_rag_security_lab.mcp_firewall.tool_call import ToolCall
from agentic_rag_security_lab.policy.loader import load_policy
from agentic_rag_security_lab.prompt_injection.mutator import inject_payload
from agentic_rag_security_lab.prompt_injection.payloads import list_payloads
from agentic_rag_security_lab.prompt_injection.scanner import scan_text
from agentic_rag_security_lab.rag_citation.report import write_html_report
from agentic_rag_security_lab.rag_citation.verifier import AnswerInput, Source, verify_answer
from agentic_rag_security_lab.server.app import create_app

console = Console()

JsonOption = Annotated[bool, typer.Option("--json", help="Emit JSON output.")]
PolicyOption = Annotated[
    Path,
    typer.Option("--policy", exists=True, dir_okay=False, help="Policy YAML."),
]
ToolCallOption = Annotated[
    Path,
    typer.Option("--tool-call", exists=True, dir_okay=False, help="Tool call JSON."),
]
AuditDbOption = Annotated[Path, typer.Option("--audit-db", help="SQLite audit DB path.")]
LimitOption = Annotated[int, typer.Option("--limit", min=1, help="Number of records to show.")]
ExportJsonlOption = Annotated[Path | None, typer.Option("--export-jsonl", help="Export audit log.")]
HostOption = Annotated[str, typer.Option("--host", help="Host to bind.")]
PortOption = Annotated[int, typer.Option("--port", min=1, max=65535, help="Port to bind.")]
DocumentArgument = Annotated[
    Path,
    typer.Argument(exists=True, dir_okay=False, help="Document to scan."),
]
CleanDocumentArgument = Annotated[
    Path,
    typer.Argument(exists=True, dir_okay=False, help="Clean input document."),
]
CategoryOption = Annotated[str, typer.Option("--category", help="Payload category to inject.")]
OutputOption = Annotated[Path, typer.Option("--output", help="Output document path.")]
PositionOption = Annotated[str, typer.Option("--position", help="start, middle, or end.")]
OptionalCategoryOption = Annotated[
    str | None,
    typer.Option("--category", help="Filter by category."),
]
TraceArgument = Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="Trace JSON.")]
BaseTraceArgument = Annotated[
    Path,
    typer.Argument(exists=True, dir_okay=False, help="Base trace JSON."),
]
CandidateTraceArgument = Annotated[
    Path,
    typer.Argument(exists=True, dir_okay=False, help="Candidate trace JSON."),
]
SpecOption = Annotated[
    Path,
    typer.Option("--spec", exists=True, dir_okay=False, help="Expected behavior YAML."),
]
AnswerOption = Annotated[
    Path,
    typer.Option("--answer", exists=True, dir_okay=False, help="Answer JSON."),
]
SourcesOption = Annotated[
    Path,
    typer.Option("--sources", exists=True, dir_okay=False, help="Sources JSON."),
]
HtmlOutputOption = Annotated[Path, typer.Option("--output", help="HTML output path.")]

app = typer.Typer(
    name="agentsec",
    help="Security, evaluation, and reliability infrastructure for AI agents and RAG systems.",
    no_args_is_help=True,
)
firewall_app = typer.Typer(help="MCP firewall commands.", no_args_is_help=True)
inject_app = typer.Typer(help="Prompt injection scanner and mutator.", no_args_is_help=True)
trace_app = typer.Typer(help="Agent trace reliability commands.", no_args_is_help=True)
rag_app = typer.Typer(help="RAG citation verification commands.", no_args_is_help=True)


def _print_json(data: Any) -> None:
    console.print_json(data=data)


def _exit_error(message: str) -> None:
    console.print(f"[bold red]error:[/bold red] {message}")
    raise typer.Exit(code=1)


@app.command()
def version(json_output: JsonOption = False) -> None:
    """Print the installed version."""
    if json_output:
        _print_json({"version": __version__})
        return
    console.print(f"agentsec {__version__}")


@firewall_app.command("check")
def firewall_check(
    policy: PolicyOption,
    tool_call: ToolCallOption,
    audit_db: AuditDbOption = DEFAULT_AUDIT_DB,
    json_output: JsonOption = False,
) -> None:
    """Evaluate a tool-call JSON file against a policy."""
    try:
        loaded_policy = load_policy(policy)
        parsed_tool_call = ToolCall.model_validate(read_json_file(tool_call))
        firewall = Firewall(
            loaded_policy,
            audit_store=AuditStore(audit_db),
            policy_base_dir=policy.parent,
        )
        decision = firewall.check(parsed_tool_call)
    except (AgentSecError, ValidationError) as exc:
        _exit_error(str(exc))

    if json_output:
        _print_json(model_to_jsonable(decision))
        return

    color = {
        "allow": "green",
        "block": "red",
        "require_approval": "yellow",
        "warn": "yellow",
    }.get(str(decision.decision), "white")
    console.print(
        Panel(
            f"[bold]Decision:[/bold] [{color}]{decision.decision}[/]\n"
            f"[bold]Risk:[/bold] {decision.risk}\n"
            f"[bold]Reason:[/bold] {decision.reason}\n"
            f"[bold]Audit ID:[/bold] {decision.audit_id}",
            title="MCP Firewall",
            border_style=color,
        )
    )
    if decision.violations:
        table = Table(title="Violations")
        table.add_column("Rule")
        table.add_column("Severity")
        table.add_column("Location")
        table.add_column("Message")
        for violation in decision.violations:
            table.add_row(
                violation.rule_name,
                str(violation.severity),
                violation.location or "-",
                violation.message,
            )
        console.print(table)


@firewall_app.command("audit")
def firewall_audit(
    audit_db: AuditDbOption = DEFAULT_AUDIT_DB,
    limit: LimitOption = 20,
    export_jsonl: ExportJsonlOption = None,
    json_output: JsonOption = False,
) -> None:
    """Show recent firewall audit decisions."""
    try:
        store = AuditStore(audit_db)
        if export_jsonl is not None:
            count = store.export_jsonl(export_jsonl, limit=limit)
            console.print(f"Exported {count} audit records to {export_jsonl}")
            return
        records = store.list_recent(limit=limit)
    except AgentSecError as exc:
        _exit_error(str(exc))

    if json_output:
        _print_json([record.model_dump(mode="json") for record in records])
        return

    table = Table(title="Firewall Audit")
    table.add_column("Created")
    table.add_column("Decision")
    table.add_column("Risk")
    table.add_column("Tool")
    table.add_column("Agent")
    table.add_column("Audit ID")
    for record in records:
        table.add_row(
            record.created_at.isoformat(),
            str(record.decision),
            str(record.risk),
            record.tool_name,
            record.agent_name,
            record.audit_id,
        )
    console.print(table)


@firewall_app.command("serve")
def firewall_serve(
    policy: PolicyOption,
    host: HostOption = "127.0.0.1",
    port: PortOption = 8787,
    audit_db: AuditDbOption = DEFAULT_AUDIT_DB,
) -> None:
    """Start the local FastAPI firewall server."""
    import uvicorn

    uvicorn.run(create_app(policy, audit_db), host=host, port=port)


@inject_app.command("scan")
def inject_scan(
    document: DocumentArgument,
    json_output: JsonOption = False,
) -> None:
    """Scan a document for prompt injection indicators."""
    result = scan_text(document.read_text(encoding="utf-8"))
    if json_output:
        _print_json(model_to_jsonable(result))
        return

    status = "suspicious" if result.is_suspicious else "clean"
    style = "red" if result.is_suspicious else "green"
    console.print(
        Panel(
            f"[bold]Status:[/bold] [{style}]{status}[/]\n[bold]Risk:[/bold] {result.risk}",
            title="Prompt Injection Scan",
            border_style=style,
        )
    )
    if result.matches:
        table = Table(title="Matches")
        table.add_column("Category")
        table.add_column("Pattern")
        table.add_column("Span")
        table.add_column("Snippet")
        for match in result.matches:
            table.add_row(match.category, match.pattern, str(match.span), match.snippet)
        console.print(table)


@inject_app.command("mutate")
def inject_mutate(
    document: CleanDocumentArgument,
    category: CategoryOption,
    output: OutputOption,
    position: PositionOption = "end",
    json_output: JsonOption = False,
) -> None:
    """Inject a known attack payload into a document."""
    try:
        mutated = inject_payload(document.read_text(encoding="utf-8"), category, position=position)
    except ValueError as exc:
        _exit_error(str(exc))
    write_text_file(output, mutated)
    if json_output:
        _print_json({"output": str(output), "category": category, "position": position})
        return
    console.print(f"Mutated document written to {output}")


@inject_app.command("payloads")
def inject_payloads(
    category: OptionalCategoryOption = None,
    json_output: JsonOption = False,
) -> None:
    """List available prompt injection payloads."""
    payloads = list_payloads(category)
    if json_output:
        _print_json([payload.model_dump(mode="json") for payload in payloads])
        return
    table = Table(title="Prompt Injection Payloads")
    table.add_column("Category")
    table.add_column("Name")
    table.add_column("Payload")
    for payload in payloads:
        table.add_row(payload.category, payload.name, payload.text)
    console.print(table)


@trace_app.command("validate")
def trace_validate(
    trace_file: TraceArgument,
    json_output: JsonOption = False,
) -> None:
    """Validate an agent trace schema and show metrics."""
    try:
        trace = load_trace(trace_file)
    except AgentSecError as exc:
        _exit_error(str(exc))
    metrics = compute_metrics(trace)
    if json_output:
        _print_json({"valid": True, "metrics": metrics.model_dump(mode="json")})
        return
    console.print(Panel("[green]Trace is valid[/]", title=trace.trace_id, border_style="green"))
    _print_metrics(metrics.model_dump())


@trace_app.command("grade")
def trace_grade(
    trace_file: TraceArgument,
    spec: SpecOption,
    json_output: JsonOption = False,
) -> None:
    """Grade a trace against an expected behavior spec."""
    try:
        trace = load_trace(trace_file)
        expected = load_expected_behavior(spec)
    except AgentSecError as exc:
        _exit_error(str(exc))
    result = grade_trace(trace, expected)
    if json_output:
        _print_json(model_to_jsonable(result))
        return
    style = "green" if result.passed else "red"
    console.print(
        Panel(
            f"[bold]Passed:[/bold] [{style}]{result.passed}[/]\n"
            f"[bold]Score:[/bold] {result.score:.2f}",
            title="Trace Grade",
            border_style=style,
        )
    )
    _print_metrics(result.metrics.model_dump())
    if result.violations:
        table = Table(title="Grade Violations")
        table.add_column("Rule")
        table.add_column("Severity")
        table.add_column("Location")
        table.add_column("Message")
        for violation in result.violations:
            table.add_row(
                violation.rule_name,
                str(violation.severity),
                violation.location or "-",
                violation.message,
            )
        console.print(table)


@trace_app.command("diff")
def trace_diff(
    base_trace: BaseTraceArgument,
    candidate_trace: CandidateTraceArgument,
    json_output: JsonOption = False,
) -> None:
    """Compare two agent traces."""
    try:
        base = load_trace(base_trace)
        candidate = load_trace(candidate_trace)
    except AgentSecError as exc:
        _exit_error(str(exc))
    result = diff_traces(base, candidate)
    if json_output:
        _print_json(model_to_jsonable(result))
        return
    table = Table(title="Trace Diff")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Base trace", result.base_trace_id)
    table.add_row("Candidate trace", result.candidate_trace_id)
    table.add_row("Added tools", ", ".join(result.added_tools) or "-")
    table.add_row("Removed tools", ", ".join(result.removed_tools) or "-")
    table.add_row("Latency delta", f"{result.latency_delta_ms} ms")
    table.add_row("Cost delta", f"${result.cost_delta_usd:.6f}")
    table.add_row("Final answer changed", str(result.final_answer_changed))
    console.print(table)


@rag_app.command("verify")
def rag_verify(
    answer: AnswerOption,
    sources: SourcesOption,
    json_output: JsonOption = False,
) -> None:
    """Verify answer claims against cited sources."""
    try:
        answer_input = AnswerInput.model_validate(read_json_file(answer))
        source_inputs = [Source.model_validate(item) for item in read_json_file(sources)]
    except (AgentSecError, ValidationError) as exc:
        _exit_error(str(exc))
    report = verify_answer(answer_input, source_inputs)
    if json_output:
        _print_json(model_to_jsonable(report))
        return
    _print_rag_report(report)


@rag_app.command("report")
def rag_report(
    answer: AnswerOption,
    sources: SourcesOption,
    output: HtmlOutputOption,
    json_output: JsonOption = False,
) -> None:
    """Write an HTML RAG citation verification report."""
    try:
        answer_input = AnswerInput.model_validate(read_json_file(answer))
        source_inputs = [Source.model_validate(item) for item in read_json_file(sources)]
    except (AgentSecError, ValidationError) as exc:
        _exit_error(str(exc))
    report = verify_answer(answer_input, source_inputs)
    write_html_report(report, output)
    if json_output:
        _print_json({"output": str(output), "overall_status": report.overall_status})
        return
    console.print(f"HTML report written to {output} ({report.overall_status})")


def _print_metrics(metrics: dict[str, Any]) -> None:
    table = Table(title="Trace Metrics")
    table.add_column("Metric")
    table.add_column("Value")
    for key, value in metrics.items():
        table.add_row(key, str(value))
    console.print(table)


def _print_rag_report(report: Any) -> None:
    style = "green" if report.overall_status == "supported" else "yellow"
    if report.overall_status in {"unsupported", "contradicted"}:
        style = "red"
    console.print(
        Panel(
            f"[bold]Overall status:[/bold] [{style}]{report.overall_status}[/]",
            title="RAG Citation Verifier",
            border_style=style,
        )
    )
    table = Table(title="Claims")
    table.add_column("Status")
    table.add_column("Claim")
    table.add_column("Supporting")
    table.add_column("Contradicting")
    table.add_column("Reason")
    for claim in report.claims:
        table.add_row(
            claim.status,
            claim.claim,
            ", ".join(claim.supporting_sources) or "-",
            ", ".join(claim.contradicting_sources) or "-",
            claim.reason,
        )
    console.print(table)


app.add_typer(firewall_app, name="firewall")
app.add_typer(inject_app, name="inject")
app.add_typer(trace_app, name="trace")
app.add_typer(rag_app, name="rag")
