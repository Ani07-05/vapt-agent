from __future__ import annotations
import argparse
import asyncio
import os
from pathlib import Path

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

from deps import PentestDeps
from agent import agent

console = Console()


async def run(target: str, workdir: Path, wordlist: str, web_wordlist: str) -> None:
    deps = PentestDeps(
        target=target,
        workdir=workdir,
        wordlist=wordlist,
        web_wordlist=web_wordlist,
    )

    console.print(Panel(
        f"[bold red]CTF AGENT[/bold red]\n"
        f"Target: [cyan]{target}[/cyan]\n"
        f"Workdir: [dim]{workdir}[/dim]",
        title="[bold]Autonomous VAPT[/bold]",
        border_style="red",
    ))

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Agent running...", total=None)

        result = await agent.run(
            f"Root the machine at {target}. Retrieve both flags and return a complete report.",
            deps=deps,
        )
        progress.update(task, description="Done.")

    report = result.output
    report_path = report.to_markdown(workdir)

    console.print("\n")
    console.print(Markdown(report_path.read_text()))
    console.print(Panel(
        f"[green]User Flag:[/green] {report.user_flag}\n"
        f"[red]Root Flag:[/red] {report.root_flag}",
        title="FLAGS",
        border_style="green",
    ))
    console.print(f"\n[dim]Full report saved to: {report_path}[/dim]")


def main() -> None:
    parser = argparse.ArgumentParser(description="Autonomous CTF penetration testing agent")
    parser.add_argument("--target", required=True, help="Target IP address")
    parser.add_argument("--workdir", default="/tmp/ctf-agent", help="Working directory")
    parser.add_argument(
        "--wordlist",
        default="/usr/share/wordlists/rockyou.txt",
        help="Password wordlist for hash cracking and brute force",
    )
    parser.add_argument(
        "--web-wordlist",
        default="/usr/share/wordlists/dirb/common.txt",
        help="Wordlist for web directory brute forcing",
    )
    args = parser.parse_args()

    if not os.environ.get("GROQ_API_KEY"):
        console.print("[red]Error: GROQ_API_KEY environment variable not set.[/red]")
        raise SystemExit(1)

    asyncio.run(run(
        target=args.target,
        workdir=Path(args.workdir),
        wordlist=args.wordlist,
        web_wordlist=args.web_wordlist,
    ))


if __name__ == "__main__":
    main()
