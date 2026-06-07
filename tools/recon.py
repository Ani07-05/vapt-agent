from __future__ import annotations
import asyncio
from pydantic_ai import RunContext
from deps import PentestDeps


async def _run(cmd: list[str], timeout: int = 180) -> str:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return stdout.decode(errors="replace")
    except asyncio.TimeoutError:
        proc.kill()
        return f"[TIMEOUT after {timeout}s]"


async def nmap_scan(ctx: RunContext[PentestDeps], flags: str) -> str:
    """
    Run an nmap scan against the target.

    Args:
        flags: nmap flags as a single string, e.g. '-sV -sC -p-' or '-sV -sC -p 21,22,80'
               Always include -sV to get service versions.

    Returns the full nmap output. Parse it to identify open ports, service names,
    and version strings. Update your understanding of what services are running.
    """
    cmd = ["nmap"] + flags.split() + [ctx.deps.target]
    out = await _run(cmd, timeout=300)
    ctx.deps.note(f"nmap({flags}): ran scan")
    return out


async def searchsploit(ctx: RunContext[PentestDeps], query: str) -> str:
    """
    Search Exploit-DB via searchsploit for known exploits matching a service/version string.

    Args:
        query: Service name and version, e.g. 'vsftpd 2.3.4' or 'UnrealIRCd 3.2.8'

    Returns a list of matching exploits with their paths. Use this after identifying
    service versions from nmap to check if any known CVEs exist.
    """
    out = await _run(["searchsploit", "--color", query], timeout=30)
    ctx.deps.note(f"searchsploit({query}): searched exploits")
    return out
