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


async def gobuster_dir(ctx: RunContext[PentestDeps], port: int, extra_flags: str = "") -> str:
    """
    Brute-force web directories on the target using gobuster.

    Args:
        port: Web port to scan, e.g. 80 or 8080
        extra_flags: Optional extra gobuster flags, e.g. '-x php,txt,html'

    Returns gobuster output with discovered paths. Use this on any open HTTP/HTTPS port.
    Look for login pages, admin panels, upload endpoints, and interesting files.
    """
    url = f"http://{ctx.deps.target}:{port}"
    cmd = [
        "gobuster", "dir",
        "-u", url,
        "-w", ctx.deps.web_wordlist,
        "-t", "50",
        "--no-progress",
        "-q",
    ]
    if extra_flags:
        cmd += extra_flags.split()
    out = await _run(cmd, timeout=180)
    ctx.deps.note(f"gobuster(port={port}): directory scan done")
    return out


async def nikto_scan(ctx: RunContext[PentestDeps], port: int) -> str:
    """
    Run nikto web vulnerability scanner on the target web server.

    Args:
        port: Web port to scan, e.g. 80 or 443

    Returns nikto findings including misconfigurations, outdated software,
    and common web vulnerabilities. Use after gobuster on any web port.
    """
    url = f"http://{ctx.deps.target}:{port}"
    out = await _run(["nikto", "-h", url, "-nointeractive"], timeout=120)
    ctx.deps.note(f"nikto(port={port}): web scan done")
    return out


async def http_get(ctx: RunContext[PentestDeps], path: str, port: int = 80) -> str:
    """
    Make an HTTP GET request to the target and return the response body.

    Args:
        path: URL path, e.g. '/robots.txt' or '/admin/login.php'
        port: Port number, default 80

    Use this to read specific pages, check robots.txt, or inspect interesting
    endpoints discovered by gobuster.
    """
    url = f"http://{ctx.deps.target}:{port}{path}"
    out = await _run(["curl", "-sk", "--max-time", "10", url], timeout=15)
    return out[:4000]  # truncate huge responses
