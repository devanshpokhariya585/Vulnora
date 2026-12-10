import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def _find_working_solc() -> tuple[str | None, str | None]:
    """
    Locate a working Solidity compiler binary without triggering network downloads.
    Checks system/venv `solc` and ~/.solc-select/artifacts when installed.
    """
    # Check installed solc-select artifact binaries directly so we never hang on network calls
    artifacts_dir = Path.home() / ".solc-select" / "artifacts"
    if artifacts_dir.exists():
        candidates = sorted(artifacts_dir.glob("solc-*/solc-*"), reverse=True)
        for cand in candidates:
            if cand.is_file() and os.access(cand, os.X_OK):
                try:
                    proc = subprocess.run(
                        [str(cand), "--version"],
                        capture_output=True,
                        text=True,
                        timeout=4,
                    )
                    if proc.returncode == 0:
                        ver_match = re.search(r"Version:\s*([^\s+]+)", proc.stdout)
                        return str(cand), (ver_match.group(1) if ver_match else "unknown")
                except Exception:
                    continue

    # Check standard non-solc-select solc on PATH (skip Python solc-select shim if artifacts are absent)
    solc_bin = shutil.which("solc")
    if solc_bin:
        try:
            with open(solc_bin, "rb") as f:
                header = f.read(160)
            # If it's a Python solc-select wrapper and no artifacts exist, avoid running it
            if b"solc_select" in header and not artifacts_dir.exists():
                return None, None
            proc = subprocess.run(
                [solc_bin, "--version"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if proc.returncode == 0:
                ver_match = re.search(r"Version:\s*([^\s+]+)", proc.stdout)
                return solc_bin, (ver_match.group(1) if ver_match else "unknown")
        except Exception:
            return None, None

    return None, None


def validate_solidity_compilation(source_code: str) -> dict:
    """
    Validate Solidity source code via `solc` when available.
    Never fabricates compilation success when `solc` is unavailable or fails.
    """
    if not source_code or not source_code.strip():
        return {
            "compiled": False,
            "status": "compile_failed",
            "compiler_version": None,
            "errors": ["Source code is empty."],
            "warnings": [],
            "message": "Cannot compile empty Solidity source.",
        }

    # Basic structural sanity check before invoking compiler
    if source_code.count("{") != source_code.count("}"):
        return {
            "compiled": False,
            "status": "compile_failed",
            "compiler_version": None,
            "errors": ["Unbalanced curly braces '{' and '}' detected in patched Solidity source."],
            "warnings": [],
            "message": "Structural syntax check failed: unbalanced braces.",
        }

    solc_bin, version = _find_working_solc()
    if not solc_bin:
        return {
            "compiled": False,
            "status": "compiler_unavailable",
            "compiler_version": None,
            "errors": [],
            "warnings": [
                "No working `solc` compiler binary/artifact is installed in this environment "
                "(install via `solc-select install 0.8.20 && solc-select use 0.8.20`)."
            ],
            "message": (
                "Solidity compilation was not verified because `solc` compiler artifacts are not "
                "installed on this host. Only static re-analysis was performed."
            ),
        }

    temp_dir = tempfile.mkdtemp(prefix="vulnora_solc_")
    temp_file = os.path.join(temp_dir, "Contract.sol")
    try:
        with open(temp_file, "w", encoding="utf-8") as f:
            f.write(source_code)

        proc = subprocess.run(
            [solc_bin, "--abi", temp_file],
            capture_output=True,
            text=True,
            timeout=15,
        )
        stderr_lines = [ln.strip() for ln in proc.stderr.splitlines() if ln.strip()]
        warnings = [ln for ln in stderr_lines if "warning:" in ln.lower()]
        errors = [ln for ln in stderr_lines if "error:" in ln.lower()]

        if proc.returncode == 0:
            return {
                "compiled": True,
                "status": "compiled",
                "compiler_version": version,
                "errors": [],
                "warnings": warnings[:10],
                "message": f"Compiled cleanly with solc {version}.",
            }

        return {
            "compiled": False,
            "status": "compile_failed",
            "compiler_version": version,
            "errors": errors[:15] or stderr_lines[:15] or ["solc returned non-zero exit status."],
            "warnings": warnings[:10],
            "message": f"Solidity compilation failed under solc {version}.",
        }
    except subprocess.TimeoutExpired:
        return {
            "compiled": False,
            "status": "compile_failed",
            "compiler_version": version,
            "errors": ["Solidity compilation timed out after 15 seconds."],
            "warnings": [],
            "message": "Compilation timed out.",
        }
    except Exception as exc:
        return {
            "compiled": False,
            "status": "compiler_unavailable",
            "compiler_version": version,
            "errors": [str(exc)],
            "warnings": [],
            "message": "Compiler invocation failed unexpectedly.",
        }
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
