"""Real TShark + repository + JSON UI verification; all inputs are synthetic."""

import hashlib
import json
import os
import tempfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication

from netscope.capture.manager import CaptureManager
from netscope.config import Settings
from netscope.ui.main_window import MainWindow


def main():
    root = Path(__file__).resolve().parents[1]
    fixture = root / "tests/fixtures/synthetic"
    reports = root / "docs"
    reports.mkdir(exist_ok=True)
    temp_root = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "Temp/opencode"
    temp_root.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication([])
    if os.name == "nt":
        QFontDatabase.addApplicationFont(str(Path(os.environ["WINDIR"]) / "Fonts/segoeui.ttf"))
        app.setFont(QFont("Segoe UI", 10))
    result = {}
    with tempfile.TemporaryDirectory(dir=temp_root, prefix="netscope-protocols-") as temp:
        settings = Settings()
        settings.app.data_dir = Path(temp)
        window = MainWindow(settings)
        repo = window.repository
        try:
            for filename in (
                "http2.pcap",
                "http2-gzip.pcap",
                "http2-trailers.pcap",
                "http2-partial.pcap",
                "http2-length.pcap",
                "websocket.pcap",
                "websocket-partial.pcap",
            ):
                sid = CaptureManager(settings, repo).import_file(
                    fixture / filename, store_content=True
                )
                rows = repo.events(sid)
                artifacts = [
                    repo.artifact(row["artifact_id"]) for row in rows if row["artifact_id"]
                ]
                result[filename] = {
                    **repo.statistics(sid),
                    "artifacts": len(artifacts),
                    "application_flows": sorted(
                        {
                            row["flow_id"].split(":", 1)[1]
                            for row in rows
                            if row["protocol"] in {"HTTP/2", "WebSocket"}
                            and row["status"] == "complete"
                        }
                    ),
                    "png_hash_matches": all(
                        metadata["sha256"]
                        == hashlib.sha256((fixture / "sample.png").read_bytes()).hexdigest()
                        for metadata, _ in artifacts
                        if metadata["mime_type"] == "image/png"
                    ),
                    "secrets_redacted": all(
                        b"H2-SECRET" not in data and b"WS-SECRET" not in data
                        for _, data in artifacts
                    ),
                }
                if filename == "http2.pcap":
                    screenshot_sid = sid
            assert result["http2.pcap"]["artifacts"] == 4
            assert result["websocket.pcap"]["artifacts"] == 4
            assert result["http2-partial.pcap"]["statuses"]["partial"] >= 1
            assert result["websocket-partial.pcap"]["statuses"]["partial"] >= 1
            assert all(
                item["secrets_redacted"] and item["png_hash_matches"] for item in result.values()
            )
            window.refresh_sessions(screenshot_sid)
            window.filter.setText("application/json")
            window.filter_timer.stop()
            window.reload()
            window.table.selectRow(0)
            window.detail_tabs.setCurrentIndex(1)
            window.statusBar().showMessage("HTTP/2 • streams 1, 3 e 5 • JSON redigido e navegável")
            window.show()
            app.processEvents()
            assert window.detail_tabs.isTabEnabled(1)
            assert window.json_view.tree.topLevelItem(0).childCount() > 0
            window.grab().save(str(reports / "netscope-json.png"))
            (reports / "protocols.json").write_text(
                json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
        finally:
            window.close()
            repo.close()


if __name__ == "__main__":
    main()
