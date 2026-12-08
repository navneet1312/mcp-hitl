"""
Interactive Demo Script
=======================
Simulates an AI agent calling MCP tools through the full 6-stage governance
pipeline (Validation -> Risk Triage -> HITL Gate -> Execution -> Audit Log).

Run:
  python demo.py            # Automated simulation
  python demo.py --web      # Launches live Web Dashboard at http://127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import asyncio
import json

from fastmcp import Client
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from src.server import create_mcp_server

console = Console()


async def run_demo(interactive_web: bool = False) -> None:
    audit_db = "./data/demo_audit.db"
    business_db = "./data/demo_business.db"

    dev_server = create_mcp_server(
        db_path=audit_db,
        business_db_path=business_db,
        environment="development",
        hitl_mode="web",
        timeout_seconds=120,
        enable_dashboard=interactive_web,
    )

    console.print(Panel.fit(
        "[bold cyan]MCP Server with Human-in-the-Loop — Live Governance Demo[/bold cyan]\n"
        f"Mode: {'Interactive Web Dashboard (http://127.0.0.1:8080)' if interactive_web else 'Automated Scripted Simulation'}",
        border_style="cyan",
    ))

    async with Client(dev_server) as client:
        # 1. LOW RISK (auto-approved)
        console.print("\n[bold]Step 1:[/bold] Agent calls [cyan]database_select[/cyan] (dev server) → Expect [green]LOW / AUTO_APPROVED[/green]")
        r1 = await client.call_tool("database_select", {"query": "SELECT id, title FROM notes"})
        console.print(json.loads(r1.content[0].text))

        # 2. SCHEMA VALIDATION FAILURE (blocked at Stage 2 via sqlglot AST)
        console.print("\n[bold]Step 2:[/bold] Agent attempts SQL injection in [cyan]database_select[/cyan] → Expect [red]Validation Error[/red]")
        r2 = await client.call_tool("database_select", {"query": "SELECT * FROM notes; DROP TABLE notes;"})
        console.print(json.loads(r2.content[0].text))

        # 3. MODERATE RISK (HITL approval)
        console.print("\n[bold]Step 3:[/bold] Agent calls [cyan]database_write[/cyan] (dev server, 1 row) → Expect [yellow]MODERATE[/yellow] (paused for human)")
        t3 = asyncio.create_task(
            client.call_tool("database_write", {
                "query": "INSERT INTO notes (title, content) VALUES ('Demo Entry', 'Inserted after human approval')",
                "affected_rows_estimate": 1,
            })
        )
        if interactive_web:
            console.print("[bold yellow]👉 Open http://127.0.0.1:8080 in your browser and click Approve or Reject![/bold yellow]")
        else:
            await asyncio.sleep(0.1)
            aid = dev_server.approval_manager.get_pending_requests()[0].approval_id
            console.print(f"[dim]   Auto-simulating human APPROVE for approval_id={aid}…[/dim]")
            await dev_server.approval_manager.resolve(aid, approved=True, reason="Looks safe in dev", approver_id="demo_reviewer")
        console.print(json.loads((await t3).content[0].text))

    # 4. SERVER-BOUND PRODUCTION ENVIRONMENT (LLM cannot downgrade environment)
    prod_server = create_mcp_server(
        db_path=audit_db,
        business_db_path=business_db,
        environment="production",
        hmac_secret="demo-prod-hmac-secret",
        hitl_mode="web",
        timeout_seconds=120,
        enable_dashboard=interactive_web,
    )
    async with Client(prod_server) as prod_client:
        console.print("\n[bold]Step 4:[/bold] Agent calls [cyan]database_select[/cyan] against [red]server-bound production[/red] → Escalates LOW → [red]HIGH[/red]")
        t4 = asyncio.create_task(
            prod_client.call_tool("database_select", {"query": "SELECT id, title FROM notes"})
        )
        if interactive_web:
            console.print("[bold yellow]👉 Open http://127.0.0.1:8080 and click Reject (e.g. 'Prod freeze window')![/bold yellow]")
        else:
            await asyncio.sleep(0.1)
            aid = prod_server.approval_manager.get_pending_requests()[0].approval_id
            console.print(f"[dim]   Auto-simulating human REJECT for approval_id={aid}…[/dim]")
            await prod_server.approval_manager.resolve(aid, approved=False, reason="Production change freeze active", approver_id="sre_oncall")
        console.print(json.loads((await t4).content[0].text))

        # 5. Print Audit Trail & verify HMAC chain
        rows = await prod_server.audit_logger.recent(limit=10)
        table = Table(title="Immutable HMAC-Chained Audit Log Summary")
        table.add_column("Tool", style="cyan")
        table.add_column("Base → Final Risk")
        table.add_column("Decision")
        table.add_column("Outcome")
        table.add_column("Latency")
        for row in rows:
            table.add_row(
                row["tool_name"],
                f"{row['base_risk']} → {row['final_risk']}",
                row["approval_state"],
                row["result_status"],
                f"{row['latency_ms']} ms",
            )
        console.print()
        console.print(table)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--web", action="store_true", help="Wait for manual clicks in the Web Dashboard at :8080")
    args = parser.parse_args()
    asyncio.run(run_demo(interactive_web=args.web))
