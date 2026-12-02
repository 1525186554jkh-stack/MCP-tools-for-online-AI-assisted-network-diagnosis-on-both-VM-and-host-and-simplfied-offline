import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

LOG_DIR = Path(__file__).parent / "logs"
LOG_FILE = LOG_DIR / "log o.jsonl"
_LOG_LOCK = Lock()


def record_operation(tool: str, success: bool, *, status: str | None = None) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "success": success,
    }
    if status is not None:
        record["status"] = status

    with _LOG_LOCK:
        LOG_FILE.parent.mkdir(exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record) + "\n")
