"""Verifica captura NetScope na Ethernet com ICMP para o gateway explícito."""

import json
import subprocess
import tempfile
import time
from pathlib import Path
from threading import Thread

from netscope.capture.manager import CaptureManager
from netscope.capture.scope import CaptureScope
from netscope.config import Settings
from netscope.storage.repository import Repository


def main():
    interface, host = "7", "192.168.1.1"
    settings = Settings()
    settings.app.data_dir = Path(tempfile.mkdtemp(prefix="netscope-ethernet-icmp-"))
    settings.capture.max_session_seconds = 5
    repo = Repository(settings)
    manager = CaptureManager(repo.settings, repo)
    scope = CaptureScope(host=host, protocol="icmp")
    errors = []

    def capture():
        try:
            manager.live(interface, scope)
        except Exception as exc:
            errors.append(type(exc).__name__)

    thread = Thread(target=capture, name="NetScope Ethernet ICMP")
    thread.start()
    try:
        time.sleep(0.8)
        subprocess.run(
            ["ping.exe", "-n", "3", "-w", "1000", host],
            capture_output=True,
            check=False,
            timeout=8,
        )
        manager.cancel()
        thread.join(10)
        sid = manager.session_id
        rows = repo.events(sid, limit=1000) if sid else []
        result = {
            "interface": "7 (Ethernet)",
            "scope": scope.bpf(),
            "session_status": next(
                (row["status"] for row in repo.sessions() if row["id"] == sid), None
            ),
            "errors": errors,
            "events": len(rows),
            "protocols": sorted({row["protocol"] for row in rows}),
            "all_events_in_scope": all(
                f"[{host}]:" in (row["source"] + row["destination"]) for row in rows
            ),
            "artifacts": sum(bool(row["artifact_id"]) for row in rows),
            "process_stopped": manager.adapter is not None and manager.adapter._process is None,
        }
        print(json.dumps(result, indent=2, ensure_ascii=False))
        assert result["events"] > 0
        assert result["all_events_in_scope"]
        assert result["artifacts"] == 0
    finally:
        manager.cancel()
        thread.join(10)
        repo.close()


if __name__ == "__main__":
    main()
