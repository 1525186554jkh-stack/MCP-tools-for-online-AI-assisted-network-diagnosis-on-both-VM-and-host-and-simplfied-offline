import json
import subprocess

POWERSHELL_QUERY_ERRORS = (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired)


def run_powershell(command: str, *, errors: str | None = None) -> str:
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        encoding="utf-8",
        errors=errors,
        timeout=15,
    )
    if result.returncode != 0:
        raise RuntimeError("PowerShell command failed")

    return result.stdout


def run_powershell_json(command: str):
    return json.loads(run_powershell(command))
