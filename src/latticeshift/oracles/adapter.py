"""NDJSON subprocess adapter protocol with environment scrubbing and timeouts.

Security model:
* Dynamic adapters require explicit `exec_adapter=True` opt-in.
* Child processes run with a strict allowlisted environment so sensitive host
  variables (AWS_*, GITHUB_TOKEN, OPENAI_API_KEY, ANTHROPIC_API_KEY,
  SSH_AUTH_SOCK, etc.) are never exposed to target repository code.
* Every call enforces a strict wall-clock timeout (10.0 seconds default).
* Also runnable as `python -m latticeshift.oracles.adapter --module <spec>`
  to serve NDJSON requests for a Python adapter module in an isolated process.
"""

from __future__ import annotations

import argparse
import base64
import importlib
import importlib.util
import json
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT_SECONDS = 10.0

SAFE_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "PYTHONPATH",
        "VIRTUAL_ENV",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "SYSTEMROOT",
    }
)

SENSITIVE_ENV_SUBSTRINGS: tuple[str, ...] = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH_SOCK",
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GOOGLE_",
    "GITHUB_",
    "NPM_",
    "PYPI_",
)


class AdapterError(RuntimeError):
    """Base error raised when an NDJSON adapter fails."""

    def __init__(self, message: str, code: str = "ADAPTER_ERROR") -> None:
        super().__init__(message)
        self.code = code


class AdapterExecutionBlockedError(AdapterError):
    """Raised when attempting to execute an adapter without exec_adapter=True."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="EXEC_ADAPTER_REQUIRED")


class AdapterTimeoutError(AdapterError):
    """Raised when an adapter subprocess exceeds the wall-clock timeout."""

    def __init__(self, timeout_seconds: float) -> None:
        super().__init__(
            f"Adapter subprocess timed out after {timeout_seconds:.1f}s.",
            code="ADAPTER_TIMEOUT",
        )


def scrub_environment(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a scrubbed environment containing only safe runtime variables."""
    source = os.environ if base_env is None else base_env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        upper = key.upper()
        if any(marker in upper for marker in SENSITIVE_ENV_SUBSTRINGS):
            continue
        if upper in SAFE_ENV_ALLOWLIST:
            cleaned[key] = value
    return cleaned


def b64encode_bytes(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode_bytes(text: str, *, field_name: str) -> bytes:
    if not isinstance(text, str):
        raise AdapterError(f"Expected base64 string for {field_name}.", code="ADAPTER_BAD_RESPONSE")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise AdapterError(
            f"Invalid base64 payload in {field_name}: {exc}",
            code="ADAPTER_BAD_RESPONSE",
        ) from exc


class NDJSONAdapter:
    """Subprocess client speaking the LatticeShift NDJSON adapter protocol."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        exec_adapter: bool = False,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        cwd: Path | str | None = None,
        extra_pythonpath: Path | str | None = None,
    ) -> None:
        if not command:
            raise ValueError("Adapter command must be non-empty.")
        self.command = tuple(command)
        self.exec_adapter = exec_adapter
        self.timeout_seconds = timeout_seconds
        self.cwd = str(cwd) if cwd is not None else None
        self.extra_pythonpath = str(extra_pythonpath) if extra_pythonpath is not None else None

    def _build_env(self) -> dict[str, str]:
        env = scrub_environment()
        if self.extra_pythonpath:
            existing = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = (
                f"{self.extra_pythonpath}{os.pathsep}{existing}"
                if existing
                else self.extra_pythonpath
            )
        return env

    def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Send one NDJSON request line and parse one NDJSON response line."""
        if not self.exec_adapter:
            raise AdapterExecutionBlockedError(
                "Dynamic adapter execution is disabled by default; pass exec_adapter=True "
                "or --exec-adapter to opt in."
            )

        line = json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n"
        try:
            proc = subprocess.run(
                list(self.command),
                input=line,
                capture_output=True,
                text=True,
                check=False,
                timeout=self.timeout_seconds,
                cwd=self.cwd,
                env=self._build_env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise AdapterTimeoutError(self.timeout_seconds) from exc
        except OSError as exc:
            raise AdapterError(
                f"Failed to launch adapter command {self.command[0]!r}: {exc}",
                code="ADAPTER_LAUNCH_FAILED",
            ) from exc

        if proc.returncode != 0:
            err = proc.stderr.strip() or f"exit code {proc.returncode}"
            raise AdapterError(f"Adapter exited non-zero: {err}", code="ADAPTER_NONZERO_EXIT")

        stdout_lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if not stdout_lines:
            raise AdapterError("Adapter returned empty stdout.", code="ADAPTER_EMPTY_RESPONSE")

        try:
            response = json.loads(stdout_lines[0])
        except json.JSONDecodeError as exc:
            raise AdapterError(
                f"Adapter returned invalid JSON: {exc}",
                code="ADAPTER_BAD_RESPONSE",
            ) from exc

        if not isinstance(response, dict):
            raise AdapterError(
                "Adapter JSON response must be an object.",
                code="ADAPTER_BAD_RESPONSE",
            )
        if not response.get("ok", False):
            err_msg = str(response.get("error", "adapter reported ok=false"))
            err_code = str(response.get("code", "ADAPTER_OP_FAILED"))
            raise AdapterError(err_msg, code=err_code)
        return response

    def kem_keygen(self, algorithm: str) -> tuple[bytes, bytes]:
        resp = self.request({"op": "kem_keygen", "algorithm": algorithm})
        pk = b64decode_bytes(resp.get("public_key_b64"), field_name="public_key_b64")
        sk = b64decode_bytes(resp.get("secret_key_b64"), field_name="secret_key_b64")
        return pk, sk

    def kem_encap(self, algorithm: str, public_key: bytes) -> tuple[bytes, bytes]:
        resp = self.request(
            {
                "op": "kem_encap",
                "algorithm": algorithm,
                "public_key_b64": b64encode_bytes(public_key),
            }
        )
        ct = b64decode_bytes(resp.get("ciphertext_b64"), field_name="ciphertext_b64")
        ss = b64decode_bytes(resp.get("shared_secret_b64"), field_name="shared_secret_b64")
        return ct, ss

    def kem_decap(self, algorithm: str, secret_key: bytes, ciphertext: bytes) -> bytes:
        resp = self.request(
            {
                "op": "kem_decap",
                "algorithm": algorithm,
                "secret_key_b64": b64encode_bytes(secret_key),
                "ciphertext_b64": b64encode_bytes(ciphertext),
            }
        )
        return b64decode_bytes(resp.get("shared_secret_b64"), field_name="shared_secret_b64")

    def dsa_keygen(self, algorithm: str) -> tuple[bytes, bytes]:
        resp = self.request({"op": "dsa_keygen", "algorithm": algorithm})
        pk = b64decode_bytes(resp.get("public_key_b64"), field_name="public_key_b64")
        sk = b64decode_bytes(resp.get("secret_key_b64"), field_name="secret_key_b64")
        return pk, sk

    def dsa_sign(
        self,
        algorithm: str,
        secret_key: bytes,
        message: bytes,
        context: bytes = b"",
    ) -> bytes:
        resp = self.request(
            {
                "op": "dsa_sign",
                "algorithm": algorithm,
                "secret_key_b64": b64encode_bytes(secret_key),
                "message_b64": b64encode_bytes(message),
                "context_b64": b64encode_bytes(context),
            }
        )
        return b64decode_bytes(resp.get("signature_b64"), field_name="signature_b64")

    def dsa_verify(
        self,
        algorithm: str,
        public_key: bytes,
        message: bytes,
        signature: bytes,
        context: bytes = b"",
    ) -> bool:
        resp = self.request(
            {
                "op": "dsa_verify",
                "algorithm": algorithm,
                "public_key_b64": b64encode_bytes(public_key),
                "message_b64": b64encode_bytes(message),
                "signature_b64": b64encode_bytes(signature),
                "context_b64": b64encode_bytes(context),
            }
        )
        valid = resp.get("valid")
        if not isinstance(valid, bool):
            raise AdapterError(
                "Adapter dsa_verify response must include boolean 'valid'.",
                code="ADAPTER_BAD_RESPONSE",
            )
        return valid


def python_module_adapter(
    module_or_file: str | Path,
    *,
    exec_adapter: bool = False,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    cwd: Path | str | None = None,
) -> NDJSONAdapter:
    """Create an isolated subprocess NDJSONAdapter wrapping a Python module or file."""
    return NDJSONAdapter(
        [
            sys.executable,
            "-m",
            "latticeshift.oracles.adapter",
            "--module",
            str(module_or_file),
        ],
        exec_adapter=exec_adapter,
        timeout_seconds=timeout_seconds,
        cwd=cwd,
    )


def _load_python_target(module_or_file: str) -> Any:
    candidate = Path(module_or_file)
    if candidate.is_file():
        spec = importlib.util.spec_from_file_location("latticeshift_sut_adapter", candidate)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Could not load Python file: {candidate}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    return importlib.import_module(module_or_file)


def _dispatch_python_module(mod: Any, req: dict[str, Any]) -> dict[str, Any]:
    if hasattr(mod, "handle_request") and callable(mod.handle_request):
        resp = mod.handle_request(req)
        if not isinstance(resp, dict):
            return {"ok": False, "error": "handle_request must return a dict"}
        return resp

    op = str(req.get("op", ""))
    alg = str(req.get("algorithm", ""))

    if op == "kem_keygen":
        pk, sk = mod.kem_keygen(alg)
        return {
            "ok": True,
            "public_key_b64": b64encode_bytes(pk),
            "secret_key_b64": b64encode_bytes(sk),
        }
    if op == "kem_encap":
        pk = b64decode_bytes(req["public_key_b64"], field_name="public_key_b64")
        ct, ss = mod.kem_encap(alg, pk)
        return {
            "ok": True,
            "ciphertext_b64": b64encode_bytes(ct),
            "shared_secret_b64": b64encode_bytes(ss),
        }
    if op == "kem_decap":
        sk = b64decode_bytes(req["secret_key_b64"], field_name="secret_key_b64")
        ct = b64decode_bytes(req["ciphertext_b64"], field_name="ciphertext_b64")
        ss = mod.kem_decap(alg, sk, ct)
        return {"ok": True, "shared_secret_b64": b64encode_bytes(ss)}
    if op == "dsa_keygen":
        pk, sk = mod.dsa_keygen(alg)
        return {
            "ok": True,
            "public_key_b64": b64encode_bytes(pk),
            "secret_key_b64": b64encode_bytes(sk),
        }
    if op == "dsa_sign":
        sk = b64decode_bytes(req["secret_key_b64"], field_name="secret_key_b64")
        msg = b64decode_bytes(req["message_b64"], field_name="message_b64")
        ctx = b64decode_bytes(req.get("context_b64", ""), field_name="context_b64")
        sig = mod.dsa_sign(alg, sk, msg, ctx)
        return {"ok": True, "signature_b64": b64encode_bytes(sig)}
    if op == "dsa_verify":
        pk = b64decode_bytes(req["public_key_b64"], field_name="public_key_b64")
        msg = b64decode_bytes(req["message_b64"], field_name="message_b64")
        sig = b64decode_bytes(req["signature_b64"], field_name="signature_b64")
        ctx = b64decode_bytes(req.get("context_b64", ""), field_name="context_b64")
        valid = bool(mod.dsa_verify(alg, pk, msg, sig, ctx))
        return {"ok": True, "valid": valid}
    return {"ok": False, "error": f"Unsupported adapter op: {op!r}"}


def _serve_python_adapter_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LatticeShift Python NDJSON adapter runner.")
    parser.add_argument("--module", required=True, help="Python module import path or .py file.")
    args = parser.parse_args(argv)

    mod = _load_python_target(args.module)
    for raw_line in sys.stdin:
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            req = json.loads(stripped)
            resp = _dispatch_python_module(mod, req)
        except Exception as exc:
            resp = {"ok": False, "error": str(exc)}
        print(json.dumps(resp, separators=(",", ":"), sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(_serve_python_adapter_cli())
