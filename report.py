from __future__ import annotations
from pathlib import Path
from pydantic import BaseModel, Field


class PentestReport(BaseModel):
    """Structured penetration test report. Populate every field."""

    target: str = Field(description="IP address of the target machine")
    open_ports: list[int] = Field(default_factory=list)
    services_found: dict[str, str] = Field(
        default_factory=dict,
        description="port -> service/version string"
    )
    credentials_found: dict[str, str] = Field(
        default_factory=dict,
        description="username -> password"
    )
    user_flag: str = Field(default="NOT FOUND", description="Contents of user.txt")
    root_flag: str = Field(default="NOT FOUND", description="Contents of root.txt")
    attack_chain: list[str] = Field(
        default_factory=list,
        description="Ordered list of every step taken, one sentence each"
    )
    recommendations: list[str] = Field(
        default_factory=list,
        description="At least 3 concrete remediation recommendations"
    )
    notes: str = Field(default="", description="Any additional observations")

    def to_markdown(self, workdir: Path) -> Path:
        lines = [
            f"# Penetration Test Report — {self.target}\n",
            "## Summary",
            f"- **User Flag**: `{self.user_flag}`",
            f"- **Root Flag**: `{self.root_flag}`\n",
            "## Open Ports & Services",
        ]
        for port, svc in self.services_found.items():
            lines.append(f"- `{port}` — {svc}")
        lines += [
            "\n## Credentials Found",
        ]
        for user, pw in self.credentials_found.items():
            lines.append(f"- `{user}` : `{pw}`")
        lines += [
            "\n## Attack Chain",
        ]
        for i, step in enumerate(self.attack_chain, 1):
            lines.append(f"{i}. {step}")
        lines += [
            "\n## Recommendations",
        ]
        for rec in self.recommendations:
            lines.append(f"- {rec}")
        if self.notes:
            lines += ["\n## Notes", self.notes]

        out = workdir / "report.md"
        out.write_text("\n".join(lines))
        return out
