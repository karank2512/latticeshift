"""Deterministic cryptographic verification oracles for LatticeShift."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class OracleCheck:
    """Single deterministic check verdict emitted by an oracle."""

    name: str
    verdict: str  # "PASS", "FAIL", or "BLOCKED"
    code: str
    message: str
    algorithm: str | None = None
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "verdict": self.verdict,
            "code": self.code,
            "message": self.message,
            "algorithm": self.algorithm,
            "details": self.details or {},
        }


@dataclass(frozen=True, slots=True)
class OracleResult:
    """Aggregate deterministic verdict for an oracle run."""

    oracle: str
    verdict: str  # "PASS", "FAIL", or "BLOCKED"
    checks: tuple[OracleCheck, ...]
    summary: dict[str, int]

    @property
    def passed(self) -> bool:
        return self.verdict == "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "oracle": self.oracle,
            "verdict": self.verdict,
            "summary": self.summary,
            "checks": [c.to_dict() for c in self.checks],
        }


def build_oracle_result(oracle: str, checks: list[OracleCheck]) -> OracleResult:
    """Aggregate checks into a deterministic PASS / FAIL / BLOCKED OracleResult."""
    passed = sum(1 for c in checks if c.verdict == "PASS")
    failed = sum(1 for c in checks if c.verdict == "FAIL")
    blocked = sum(1 for c in checks if c.verdict == "BLOCKED")

    if failed > 0:
        verdict = "FAIL"
    elif blocked > 0 or not checks:
        verdict = "BLOCKED"
    else:
        verdict = "PASS"

    return OracleResult(
        oracle=oracle,
        verdict=verdict,
        checks=tuple(checks),
        summary={
            "total": len(checks),
            "passed": passed,
            "failed": failed,
            "blocked": blocked,
        },
    )


__all__ = ["OracleCheck", "OracleResult", "build_oracle_result"]
