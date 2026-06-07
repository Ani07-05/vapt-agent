from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class PentestDeps:
    target: str
    workdir: Path
    wordlist: str = "/usr/share/wordlists/rockyou.txt"
    web_wordlist: str = "/usr/share/wordlists/dirb/common.txt"
    findings: list[str] = field(default_factory=list)
    creds: dict[str, str] = field(default_factory=dict)   # {user: password}
    open_ports: list[int] = field(default_factory=list)
    services: dict[int, str] = field(default_factory=dict) # {port: service_banner}
    web_ports: list[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.workdir.mkdir(parents=True, exist_ok=True)

    def note(self, finding: str) -> None:
        """Append a finding and print it live."""
        self.findings.append(finding)
