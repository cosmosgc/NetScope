"""Verificação reproduzível de 100 MB e consulta de 10 mil eventos."""

import json
import os
import platform
import struct
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QTimer
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication
from scapy.all import IP, UDP, Ether, Raw

from netscope.capture.manager import CaptureManager
from netscope.config import Settings
from netscope.protocols.base import TrafficEvent
from netscope.ui.main_window import MainWindow


def main():
    root = Path(__file__).resolve().parents[1]
    reports = root / "docs"
    reports.mkdir(exist_ok=True)
    application = QApplication.instance() or QApplication([])
    if os.name == "nt":
        font = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts/segoeui.ttf"
        QFontDatabase.addApplicationFont(str(font))
        application.setFont(QFont("Segoe UI", 10))
    temp_root = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "Temp/opencode"
    temp_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="netscope-benchmark-", dir=temp_root) as temp:
        settings = Settings()
        settings.app.data_dir = Path(temp) / "data"
        window = MainWindow(settings)
        window.show()
        repo = window.repository
        demo = CaptureManager(settings, repo).import_file(
            root / "tests/fixtures/synthetic/http.pcap", store_content=True
        )
        window.refresh_sessions(demo)
        application.processEvents()
        window.grab().save(str(reports / "netscope-desktop.png"))
        packet = bytes(
            Ether()
            / IP(src="192.0.2.1", dst="192.0.2.2")
            / UDP(sport=40000, dport=40001)
            / Raw(b"S" * 60_000)
        )
        count = (100_000_000 - 24) // (len(packet) + 16) + 1
        capture = Path(temp) / "100mb.pcap"
        with capture.open("wb") as stream:
            stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for index in range(count):
                stream.write(struct.pack("<IIII", 1735689600 + index, 0, len(packet), len(packet)))
                stream.write(packet)
        ticks = []
        timer = QTimer()
        timer.setInterval(10)
        timer.timeout.connect(lambda: ticks.append(time.perf_counter()))
        timer.start()
        start = time.perf_counter()
        window.start_worker(path=capture)
        window.worker.finished.connect(application.quit)
        watchdog = QTimer()
        watchdog.setSingleShot(True)
        watchdog.timeout.connect(window.stop)
        watchdog.start(180_000)
        application.exec()
        timer.stop()
        watchdog.stop()
        elapsed = time.perf_counter() - start
        imported_sid = window.worker.manager.session_id
        imported = repo.statistics(imported_sid)
        imported_session = next(row for row in repo.sessions() if row["id"] == imported_sid)
        assert imported["events"] == count
        assert imported_session["status"] == "complete"
        assert len(ticks) > 10
        sid = repo.create_session("10k indexed events", "synthetic")
        for batch in range(100):
            records = [
                TrafficEvent(
                    flow_id=f"tcp:{index % 100}",
                    timestamp=1735689600 + index,
                    source="[192.0.2.1]:5000",
                    destination="[192.0.2.2]:80",
                    protocol="HTTP",
                    content_type="application/json",
                    size_bytes=120,
                    status="complete",
                    summary=f"HTTP 200 /messages/{index}",
                )
                for index in range(batch * 100, (batch + 1) * 100)
            ]
            repo.append(sid, records)
        repo.finish(sid, "complete")
        timings = []
        for query in ["application/json", "192.0.2.1", "/messages/9999", "TLS", "HTTP"]:
            start_query = time.perf_counter()
            rows = repo.events(sid, query=query)
            timings.append(
                {
                    "query": query,
                    "milliseconds": round((time.perf_counter() - start_query) * 1000, 2),
                    "rows": len(rows),
                }
            )
        report = {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "capture_bytes": capture.stat().st_size,
            "events": imported["events"],
            "import_seconds": round(elapsed, 3),
            "qt_heartbeat_ticks": len(ticks),
            "max_heartbeat_gap_ms": round(
                max(b - a for a, b in zip(ticks, ticks[1:], strict=False)) * 1000, 2
            ),
            "indexed_events": 10000,
            "filter_measurements": timings,
            "scope": "Sintético: UDP de 60 KB por pacote. Não representa todas as cargas HTTP.",
        }
        (reports / "performance.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        assert max(item["milliseconds"] for item in timings) < 500
        window.close()
        repo.close()


if __name__ == "__main__":
    main()
