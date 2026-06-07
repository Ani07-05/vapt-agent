from __future__ import annotations
import asyncio
import re
from pathlib import Path
from pydantic_ai import RunContext
from deps import PentestDeps


async def _run(cmd: list[str], timeout: int = 300) -> str:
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


async def extract_hashes(ctx: RunContext[PentestDeps], file_path: str,
                          target_users: list[str] | None = None) -> str:
    """
    Extract shadow-format hash entries from a file and write them to a hashes file.

    Args:
        file_path: Path to a file that may contain /etc/shadow-style lines (user:$hash:...)
        target_users: Optional list of usernames to extract. If None, extracts all.

    Returns the contents of the extracted hashes file ready for john.
    Shadow lines look like: username:$6$salt$hash:... or username:$1$...
    Write ONLY the username:hash portion (first two colon-separated fields).
    """
    content = Path(file_path).read_text(errors="replace")
    shadow_re = re.compile(r"^([^:]+):(\$[156y]\$[^:]+).*$", re.MULTILINE)
    matches = shadow_re.findall(content)

    if target_users:
        matches = [(u, h) for u, h in matches if u in target_users]

    if not matches:
        return "No shadow-format hashes found in this file."

    hashes_file = ctx.deps.workdir / "hashes.txt"
    hashes_file.write_text("\n".join(f"{u}:{h}" for u, h in matches))
    ctx.deps.note(f"extract_hashes: found {len(matches)} hash(es) for: {[m[0] for m in matches]}")
    return f"Extracted {len(matches)} hash(es) to {hashes_file}:\n" + hashes_file.read_text()


async def crack_hashes(ctx: RunContext[PentestDeps],
                        hash_file: str | None = None) -> str:
    """
    Crack password hashes using john the ripper with rockyou.txt.

    Args:
        hash_file: Path to hash file. If None, uses workdir/hashes.txt from extract_hashes.

    Returns cracked username:password pairs. Automatically stores cracked creds
    in session state for use by ssh_exec and other tools.
    Always run this after extract_hashes succeeds.
    """
    path = hash_file or str(ctx.deps.workdir / "hashes.txt")
    if not Path(path).exists():
        return f"Hash file not found: {path}. Run extract_hashes first."

    # crack
    await _run(["john", f"--wordlist={ctx.deps.wordlist}", path], timeout=300)
    # show results
    show_out = await _run(["john", "--show", path], timeout=10)

    # parse and store creds
    for line in show_out.splitlines():
        if ":" in line and not line.startswith("0 "):
            parts = line.split(":")
            if len(parts) >= 2:
                user, pw = parts[0], parts[1]
                if user and pw and not user.startswith(" "):
                    ctx.deps.creds[user] = pw
                    ctx.deps.note(f"crack_hashes: cracked {user}:{pw}")

    return show_out if show_out.strip() else "No hashes cracked. Try a different wordlist."
