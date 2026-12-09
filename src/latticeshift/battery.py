"""Local failure-mode battery: run all four oracles over before/after migration pairs.

The battery is a deterministic, offline regression harness. A JSON manifest lists
fixture pairs (a ``before`` tree and an ``after`` tree, optionally with a PQC adapter
and/or a local ephemeral TLS server). For every case the runner executes the same
oracle suite as ``latticeshift verify`` and compares the actual verdict, the oracles
that fired, and the failure codes against what the manifest expects.

It is our own synthetic battery. It is not an external benchmark, and it says nothing
about how any model or tool performs. It only checks that LatticeShift's oracles keep
catching the seeded failures (and keep passing the controls) on this machine.

Zero network access, zero model calls, zero third-party dependencies.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from latticeshift.cbom import export_cbom
from latticeshift.doctor import resolve_openssl
from latticeshift.mcp_server import run_verification_suite
from latticeshift.oracles import OracleResult
from latticeshift.oracles.tls_oracle import LocalTLSServer
from latticeshift.profiles import DEFAULT_PROFILE_ID
from latticeshift.scanner import scan_path

RESULTS_SCHEMA = "latticeshift-battery/1"
MANIFEST_SCHEMA = "latticeshift-battery-manifest/1"
VERDICTS = ("PASS", "FAIL", "BLOCKED")
ORACLE_LETTERS = ("A", "B", "C", "D")
NOTICE = (
    "Synthetic fixtures written for this repository. This is not PQCMigrate-Bench and not a "
    "measure of lift over any model; it only checks that the oracles keep flagging the seeded "
    "failures and keep passing the controls."
)

DEFAULT_RESULTS_JSON = "battery-results.json"
DEFAULT_RESULTS_MD = "battery-results.md"


@dataclass(frozen=True, slots=True)
class TLSServerSpec:
    """Ephemeral localhost ``openssl s_server`` configuration for one case."""

    groups: str
    tls13_only: bool = True
    key_algorithm: str = "ML-DSA-87"


@dataclass(frozen=True, slots=True)
class BatteryCase:
    """One before/after fixture pair with its expected outcome."""

    case_id: str
    category: str
    description: str
    before: Path
    after: Path
    expected_verdict: str
    profile: str = DEFAULT_PROFILE_ID
    adapter: Path | None = None
    acvp: bool = True
    tls_server: TLSServerSpec | None = None
    strict_no_fallback: bool | None = None
    expected_oracles: tuple[str, ...] = ()
    expected_codes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def needs_openssl(self) -> bool:
        return self.adapter is not None or self.tls_server is not None


def _require(cond: bool, message: str) -> None:
    if not cond:
        raise ValueError(message)


def _parse_case(raw: Any, base: Path, index: int) -> BatteryCase:
    _require(isinstance(raw, dict), f"cases[{index}] must be an object.")
    case_id = raw.get("id")
    _require(
        isinstance(case_id, str) and bool(case_id),
        f"cases[{index}] needs a non-empty string 'id'.",
    )
    where = f"case {case_id!r}"

    for key in ("category", "description", "before", "after", "expected_verdict"):
        _require(isinstance(raw.get(key), str) and bool(raw[key]), f"{where} needs string {key!r}.")

    expected_verdict = raw["expected_verdict"]
    _require(expected_verdict in VERDICTS, f"{where}: expected_verdict must be one of {VERDICTS}.")

    expected_oracles = tuple(raw.get("expected_oracles", []))
    _require(
        all(o in ORACLE_LETTERS for o in expected_oracles),
        f"{where}: expected_oracles entries must be drawn from {ORACLE_LETTERS}.",
    )
    expected_codes = tuple(raw.get("expected_codes", []))
    _require(
        all(isinstance(c, str) for c in expected_codes),
        f"{where}: expected_codes must be strings.",
    )
    if expected_verdict == "PASS":
        _require(
            not expected_oracles and not expected_codes,
            f"{where}: a PASS case must not list expected oracles or codes.",
        )
    else:
        _require(bool(expected_oracles), f"{where}: a non-PASS case must list expected_oracles.")

    before = (base / raw["before"]).resolve()
    after = (base / raw["after"]).resolve()
    _require(before.exists(), f"{where}: before path does not exist: {raw['before']}")
    _require(after.exists(), f"{where}: after path does not exist: {raw['after']}")

    adapter: Path | None = None
    if raw.get("adapter") is not None:
        adapter = (base / raw["adapter"]).resolve()
        _require(adapter.is_file(), f"{where}: adapter does not exist: {raw['adapter']}")

    tls_server: TLSServerSpec | None = None
    tls_raw = raw.get("tls_server")
    if tls_raw is not None:
        _require(
            isinstance(tls_raw, dict) and isinstance(tls_raw.get("groups"), str),
            f"{where}: tls_server needs a string 'groups'.",
        )
        tls_server = TLSServerSpec(
            groups=tls_raw["groups"],
            tls13_only=bool(tls_raw.get("tls13_only", True)),
            key_algorithm=str(tls_raw.get("key_algorithm", "ML-DSA-87")),
        )

    strict = raw.get("strict_no_fallback")
    _require(strict is None or isinstance(strict, bool), f"{where}: strict_no_fallback is bool.")

    return BatteryCase(
        case_id=case_id,
        category=raw["category"],
        description=raw["description"],
        before=before,
        after=after,
        expected_verdict=expected_verdict,
        profile=str(raw.get("profile", DEFAULT_PROFILE_ID)),
        adapter=adapter,
        acvp=bool(raw.get("acvp", True)),
        tls_server=tls_server,
        strict_no_fallback=strict,
        expected_oracles=tuple(sorted(set(expected_oracles))),
        expected_codes=tuple(sorted(set(expected_codes))),
    )


def load_manifest(path: Path | str) -> list[BatteryCase]:
    """Load and validate a battery manifest. Paths inside it resolve relative to it."""
    manifest_path = Path(path).resolve()
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Battery manifest does not exist: {path}")
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Battery manifest is not valid JSON: {exc}") from exc

    _require(isinstance(doc, dict), "Battery manifest must be a JSON object.")
    _require(
        doc.get("schema") == MANIFEST_SCHEMA,
        f"Battery manifest schema must be {MANIFEST_SCHEMA!r}.",
    )
    raw_cases = doc.get("cases")
    _require(isinstance(raw_cases, list) and bool(raw_cases), "Manifest needs a non-empty 'cases'.")

    cases = [_parse_case(raw, manifest_path.parent, i) for i, raw in enumerate(raw_cases)]
    ids = [c.case_id for c in cases]
    _require(len(ids) == len(set(ids)), "Battery case ids must be unique.")
    return cases


def oracle_letter(oracle_key: str) -> str:
    """Map an oracle result key such as ``oracle_a_kem_interop`` to its letter."""
    parts = oracle_key.split("_")
    return parts[1].upper() if len(parts) > 1 and parts[0] == "oracle" else "?"


def aggregate_verdict(oracles: dict[str, OracleResult]) -> str:
    """Overall verdict with the same rule as ``latticeshift verify``."""
    verdicts = [res.verdict for res in oracles.values()]
    if any(v == "FAIL" for v in verdicts):
        return "FAIL"
    if any(v == "BLOCKED" for v in verdicts) or not verdicts:
        return "BLOCKED"
    return "PASS"


def _run_suite(case: BatteryCase, before_cbom: dict[str, Any]) -> dict[str, OracleResult]:
    common: dict[str, Any] = {
        "profile_id": case.profile,
        "before_cbom": before_cbom,
        "adapter_module": case.adapter,
        "exec_adapter": case.adapter is not None,
        "run_acvp": case.adapter is not None and case.acvp,
        "strict_no_fallback": case.strict_no_fallback,
    }
    if case.tls_server is None:
        oracles, _diff = run_verification_suite(case.after, **common)
        return oracles
    spec = case.tls_server
    with LocalTLSServer(
        groups=spec.groups,
        tls13_only=spec.tls13_only,
        key_algorithm=spec.key_algorithm,
    ) as server:
        oracles, _diff = run_verification_suite(
            case.after,
            tls_host=server.host,
            tls_port=server.port,
            **common,
        )
    return oracles


def run_case(case: BatteryCase, *, openssl_ready: bool) -> dict[str, Any]:
    """Run one case and return its deterministic result record."""
    actual = "ERROR"
    error: str | None = None
    oracle_verdicts: dict[str, str] = {}
    fired: list[str] = []
    fail_codes: list[str] = []

    if case.needs_openssl and not openssl_ready:
        actual = "BLOCKED"
        error = "OpenSSL >= 3.5 is required for this case and was not found."
    else:
        try:
            before_cbom = export_cbom(scan_path(case.before))
            oracles = _run_suite(case, before_cbom)
        except Exception as exc:  # one broken case must not hide the others
            error = f"{type(exc).__name__}: {exc}"
        else:
            actual = aggregate_verdict(oracles)
            oracle_verdicts = {k: v.verdict for k, v in sorted(oracles.items())}
            fired = sorted({oracle_letter(k) for k, v in oracles.items() if v.verdict != "PASS"})
            fail_codes = sorted(
                {c.code for v in oracles.values() for c in v.checks if c.verdict != "PASS"}
            )

    verdict_match = actual == case.expected_verdict
    oracle_match = tuple(fired) == case.expected_oracles
    codes_match = set(case.expected_codes) <= set(fail_codes)
    return {
        "id": case.case_id,
        "category": case.category,
        "description": case.description,
        "profile": case.profile,
        "expected_verdict": case.expected_verdict,
        "actual_verdict": actual,
        "verdict_match": verdict_match,
        "expected_oracles": list(case.expected_oracles),
        "fired_oracles": fired,
        "oracle_match": oracle_match,
        "expected_codes": list(case.expected_codes),
        "fail_codes": fail_codes,
        "codes_match": codes_match,
        "oracle_verdicts": oracle_verdicts,
        "error": error,
        "match": verdict_match and oracle_match and codes_match,
    }


def run_battery(manifest: Path | str) -> dict[str, Any]:
    """Run every case in ``manifest`` and return the full machine-readable results."""
    cases = load_manifest(manifest)
    info = resolve_openssl()
    openssl_ready = info.binary is not None and info.meets_minimum
    records = [run_case(case, openssl_ready=openssl_ready) for case in cases]
    matched = sum(1 for r in records if r["match"])
    return {
        "schema": RESULTS_SCHEMA,
        "notice": NOTICE,
        "manifest": Path(manifest).name,
        "openssl_ready": openssl_ready,
        "passed": matched == len(records),
        "summary": {
            "total": len(records),
            "matched": matched,
            "mismatched": len(records) - matched,
        },
        "cases": records,
    }


def format_markdown(results: dict[str, Any]) -> str:
    """Render a short markdown table from a results document."""
    summary = results["summary"]
    status = "PASS" if results["passed"] else "FAIL"
    lines = [
        "# LatticeShift failure-mode battery",
        "",
        f"**Battery: {status}** ({summary['matched']}/{summary['total']} cases matched)",
        "",
        "| Case | Category | Expected | Actual | Oracles fired | Match |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for rec in results["cases"]:
        fired = ", ".join(rec["fired_oracles"]) or "none"
        lines.append(
            f"| `{rec['id']}` | {rec['category']} | {rec['expected_verdict']} | "
            f"{rec['actual_verdict']} | {fired} | {'yes' if rec['match'] else 'NO'} |"
        )
    for rec in results["cases"]:
        if rec["match"]:
            continue
        problems: list[str] = []
        if not rec["verdict_match"]:
            problems.append(f"verdict {rec['actual_verdict']} != {rec['expected_verdict']}")
        if not rec["oracle_match"]:
            problems.append(f"oracles {rec['fired_oracles']} != {rec['expected_oracles']}")
        if not rec["codes_match"]:
            missing = sorted(set(rec["expected_codes"]) - set(rec["fail_codes"]))
            problems.append(f"missing codes {missing}")
        if rec["error"]:
            problems.append(rec["error"])
        lines.append("")
        lines.append(f"* `{rec['id']}`: " + "; ".join(problems))
    lines.extend(["", NOTICE, ""])
    return "\n".join(lines)


def write_results(results: dict[str, Any], out_dir: Path | str) -> tuple[Path, Path]:
    """Write ``battery-results.json`` and ``battery-results.md`` into ``out_dir``."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / DEFAULT_RESULTS_JSON
    md_path = out / DEFAULT_RESULTS_MD
    json_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(format_markdown(results), encoding="utf-8")
    return json_path, md_path


def default_manifest_path() -> Path | None:
    """Locate the bundled manifest when running from a source checkout."""
    candidate = Path(__file__).resolve().parents[2] / "examples" / "battery" / "manifest.json"
    return candidate if candidate.is_file() else None
