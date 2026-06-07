from __future__ import annotations
import asyncio
from pydantic_ai import Agent, RunContext
from pydantic_ai.models.groq import GroqModel
from deps import PentestDeps
from report import PentestReport
from tools.recon import nmap_scan, searchsploit
from tools.web import gobuster_dir, nikto_scan, http_get
from tools.ftp_tools import ftp_list, ftp_download, read_local_file
from tools.brute import hydra_ssh, hydra_ftp, hydra_http_post
from tools.crack import extract_hashes, crack_hashes
from tools.ssh_tools import ssh_exec, ssh_read_file, ssh_privesc_sudo_binary
from tools.post_exploit import enumerate_privesc, find_flags
from tools.search import web_search, fetch_url

model = GroqModel("llama-3.3-70b-versatile")

agent: Agent[PentestDeps, PentestReport] = Agent(
    model,
    deps_type=PentestDeps,
    output_type=PentestReport,
    tools=[
        nmap_scan,
        searchsploit,
        gobuster_dir,
        nikto_scan,
        http_get,
        ftp_list,
        ftp_download,
        read_local_file,
        hydra_ssh,
        hydra_ftp,
        hydra_http_post,
        extract_hashes,
        crack_hashes,
        ssh_exec,
        ssh_read_file,
        ssh_privesc_sudo_binary,
        enumerate_privesc,
        find_flags,
        web_search,
        fetch_url,
    ],
    retries=3,
)


@agent.instructions
async def build_instructions(ctx: RunContext[PentestDeps]) -> str:
    return f"""
You are an autonomous penetration tester working in an authorized CTF lab.
Your only target is {ctx.deps.target}.
Your goal: get user.txt and root.txt flags. Then return a complete PentestReport.

== METHODOLOGY — FOLLOW THIS ORDER EXACTLY ==

PHASE 1 — RECON (always start here)
  1. nmap_scan with flags "-sV -sC -p-"
     Parse the output carefully:
     - List every open port
     - Note service names and EXACT version strings (critical for searchsploit)
     - Note if FTP anonymous login is allowed
     - Note all HTTP/HTTPS ports

PHASE 2 — ENUMERATE (based on what nmap found)
  For FTP (port 21):
    - ftp_list with anonymous:anonymous
    - If files exist: ftp_download each one, then read_local_file to inspect contents
    - If you find hashes: extract_hashes, then crack_hashes

  For HTTP/HTTPS (port 80, 443, 8080, 8443, etc):
    - gobuster_dir on each web port
    - nikto_scan on each web port
    - http_get on /robots.txt, /index.php, any interesting paths found

  For SSH (port 22):
    - Do NOT brute-force blindly. Only use hydra_ssh if you have a username.

  For all services:
    - searchsploit "<service_name> <version>" for every versioned service found
    - If searchsploit returns nothing, use web_search "<service_name> <version> exploit"

PHASE 3 — EXPLOIT
  If hashes cracked: try ssh_exec with cracked user:password
  If web login found: try hydra_http_post with default or discovered credentials
  If searchsploit found a metasploit exploit: note it in attack_chain (we don't run msf here)
  If anonymous FTP has writable dir: note it

PHASE 4 — POST EXPLOIT (after getting any shell)
  - ssh_exec: run "id" to confirm access
  - find_flags to locate user.txt and root.txt
  - ssh_read_file for readable flag files
  - enumerate_privesc to find escalation paths
  - Check sudo -l output for NOPASSWD binaries
  - For any NOPASSWD sudo binary found: fetch_url "https://gtfobins.github.io/gtfobins/<binary>/"
    to get the exact privesc command, then ssh_privesc_sudo_binary
  - Check SUID binary list against GTFObins mentally
  - ssh_privesc_sudo_binary with the found binary
  - ssh_read_file /root/root.txt after privesc

PHASE 5 — REPORT
  Populate PentestReport fully:
  - target: the IP
  - open_ports: list of ints
  - services_found: dict of port -> service string
  - credentials_found: all user:pass pairs discovered
  - user_flag: exact contents of user.txt
  - root_flag: exact contents of root.txt
  - attack_chain: every step you took, one sentence each
  - recommendations: at least 3 concrete remediations

== RULES ==
- Never skip nmap. Never assume ports are open without scanning.
- Always check FTP anonymous login if port 21 is open.
- Always run enumerate_privesc immediately after getting SSH access.
- If a tool returns an error, try a different approach. Do not give up after one failure.
- When crack_hashes succeeds, immediately use the credentials in ssh_exec.
- The user_flag and root_flag fields must contain actual flag content, not file paths.
- Use web_search when you need exploit details, GTFObins commands, or CVE info.
  Always fetch https://gtfobins.github.io/gtfobins/<binary>/ for any sudo/SUID
  binary you find before attempting privesc.
- After web_search returns URLs, use fetch_url to get the full page content.
"""
