from __future__ import annotations
import asyncio
import ftplib
from pathlib import Path
from pydantic_ai import RunContext
from deps import PentestDeps


async def ftp_list(ctx: RunContext[PentestDeps], user: str = "anonymous",
                   password: str = "anonymous") -> str:
    """
    List files available on the FTP server using the given credentials.

    Args:
        user: FTP username. Try 'anonymous' first.
        password: FTP password. For anonymous use 'anonymous' or empty string.

    Returns a newline-separated list of filenames. If anonymous login is allowed,
    this will reveal files that can be downloaded without credentials.
    """
    loop = asyncio.get_event_loop()

    def _list() -> str:
        with ftplib.FTP(ctx.deps.target, timeout=15) as ftp:
            ftp.login(user=user, passwd=password)
            files = ftp.nlst()
        return "\n".join(files) if files else "(empty)"

    try:
        result = await loop.run_in_executor(None, _list)
        ctx.deps.note(f"ftp_list(user={user}): success, files: {result}")
        return result
    except ftplib.error_perm as e:
        return f"FTP error: {e}"
    except Exception as e:
        return f"Error: {e}"


async def ftp_download(ctx: RunContext[PentestDeps], filename: str,
                       user: str = "anonymous", password: str = "anonymous") -> str:
    """
    Download a file from the FTP server to the local workdir.

    Args:
        filename: Remote filename to download, e.g. 'backup'
        user: FTP username
        password: FTP password

    Returns the absolute local path of the downloaded file. After downloading,
    use read_local_file to inspect its contents.
    """
    loop = asyncio.get_event_loop()
    local_path = ctx.deps.workdir / filename

    def _download() -> None:
        with ftplib.FTP(ctx.deps.target, timeout=15) as ftp:
            ftp.login(user=user, passwd=password)
            with open(local_path, "wb") as f:
                ftp.retrbinary(f"RETR {filename}", f.write)

    try:
        await loop.run_in_executor(None, _download)
        ctx.deps.note(f"ftp_download: saved {filename} to {local_path}")
        return str(local_path)
    except Exception as e:
        return f"Download failed: {e}"


async def read_local_file(ctx: RunContext[PentestDeps], file_path: str) -> str:
    """
    Read and return the contents of a local file (downloaded during this session).

    Args:
        file_path: Absolute path to the local file, as returned by ftp_download.

    Returns the file contents as a string. Use this to inspect downloaded files
    for credentials, hashes, configuration data, or other useful information.
    """
    try:
        return Path(file_path).read_text(errors="replace")[:8000]
    except Exception as e:
        return f"Error reading file: {e}"
