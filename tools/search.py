from __future__ import annotations
import asyncio
import httpx
from duckduckgo_search import DDGS
from pydantic_ai import RunContext
from deps import PentestDeps


async def web_search(ctx: RunContext[PentestDeps], query: str) -> str:
    """
    Search the web for information about exploits, CVEs, GTFObins techniques,
    or anything needed to progress the pentest.

    Args:
        query: Search query string, e.g. 'vsftpd 2.3.4 exploit',
               'GTFObins ed sudo', 'CVE-2019-12345 poc',
               'UnrealIRCd 3.2.8.1 backdoor metasploit'

    Use this when:
    - searchsploit returns no results but you suspect a CVE exists
    - You need GTFObins instructions for a specific SUID/sudo binary
    - You need to understand what a service version is vulnerable to
    - You need exploit PoC details or usage instructions

    Returns top 5 search results with titles, URLs, and snippets.
    """
    loop = asyncio.get_event_loop()

    def _search() -> str:
        results = []
        with DDGS() as ddgs:
            for r in ddgs.text(query, max_results=5):
                results.append(
                    f"Title: {r['title']}\nURL: {r['href']}\nSnippet: {r['body']}\n"
                )
        return "\n---\n".join(results) if results else "No results found."

    try:
        return await loop.run_in_executor(None, _search)
    except Exception as e:
        return f"Search error: {e}"


async def fetch_url(ctx: RunContext[PentestDeps], url: str) -> str:
    """
    Fetch the full text content of a URL.

    Args:
        url: Full URL to fetch, e.g. 'https://gtfobins.github.io/gtfobins/ed/'
             or a specific exploit page from Exploit-DB

    Use this after web_search returns an interesting URL - fetch the page to get
    full exploit instructions, PoC code, or GTFObins privesc commands.
    Returns up to 6000 characters of the page text.
    """
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": "Mozilla/5.0"})
            return resp.text[:6000]
    except Exception as e:
        return f"Fetch error: {e}"
