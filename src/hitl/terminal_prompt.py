"""
Terminal HITL Approval Prompt
==============================
Presents a rich, color-coded approval prompt on stderr/console when
running in CLI HITL mode (e.g., local demo or Streamable HTTP transport).
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from rich.console import Console
from rich.table import Table

if TYPE_CHECKING:
    from src.risk.classifier import ClassificationResult

# Write to stderr so stdout remains clean if used alongside stdio JSON-RPC
console = Console(stderr=True)


async def request_terminal_approval(
    result: "ClassificationResult",
    arguments: dict,
    timeout_seconds: int = 120,
) -> tuple[bool, str, bool]:
    """
    Pause execution and display an approval prompt in the terminal.

    Returns:
        (approved: bool, reason: str, timed_out: bool)
    """
    _render_approval_panel(result, arguments)

    try:
        decision = await asyncio.wait_for(
            _async_prompt(),
            timeout=timeout_seconds,
        )
    except asyncio.TimeoutError:
        console.print(
            f"\n[bold red]⏰ Approval timed out after {timeout_seconds}s — action EXPIRED.[/bold red]\n"
        )
        return False, f"Approval timed out after {timeout_seconds} seconds.", True

    if decision.strip().lower() in ("y", "yes", "approve", "a"):
        console.print("[bold green]✅ Action APPROVED by operator.[/bold green]\n")
        return True, "Approved by operator via terminal.", False
    return False, "Rejected by operator via terminal.", False


async def _async_prompt() -> str:
    """Run blocking input() in a thread executor so the event loop stays responsive."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None,
        lambda: input("\n  ▶  Approve? [y/N]: "),
    )


def _render_approval_panel(result: "ClassificationResult", arguments: dict) -> None:
    """Render a rich panel summarizing the pending request."""
    risk_color = {
        "LOW": "green",
        "MODERATE": "yellow",
        "HIGH": "red bold",
    }.get(result.risk_tier.value, "white")

    table = Table(show_header=True, header_style="bold cyan", box=None, padding=(0, 2))
    table.add_column("Argument", style="dim")
    table.add_column("Value")
    for k, v in arguments.items():
        table.add_row(k, str(v))

    console.print()
    console.rule("[bold yellow]🛑 HITL Governance Gate[/bold yellow]")
    console.print(f"\n  Tool:        [bold cyan]{result.tool_name}[/bold cyan]")
    console.print(f"  Description: {result.tool_description}")
    console.print(f"  Risk:        [{risk_color}]{result.risk_tier.emoji()} {result.risk_tier.value}[/{risk_color}]")
    if result.escalation_reason:
        console.print(f"  ⬆️  Escalated: [yellow]{result.escalation_reason}[/yellow]")
    console.print()
    console.print("  [bold]Arguments:[/bold]")
    console.print(table)
    console.rule()
