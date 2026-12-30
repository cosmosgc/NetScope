from PySide6.QtCore import QTimer

from netscope.ui.main_window import MainWindow


def test_ui_worker_remains_responsive_and_gallery(qtbot, settings, fixtures, tshark):
    window = MainWindow(settings)
    qtbot.addWidget(window)
    window.show()
    window.persist.setChecked(True)
    ticks = []
    timer = QTimer()
    timer.setInterval(1)
    timer.timeout.connect(lambda: ticks.append(1))
    timer.start()
    window.start_worker(path=fixtures / "http.pcap")
    qtbot.waitUntil(lambda: not window.worker.isRunning(), timeout=30_000)
    qtbot.waitUntil(lambda: bool(window.sid), timeout=5000)
    timer.stop()
    assert ticks, "O loop de eventos Qt deve continuar ativo durante importação"
    assert window.table.model().rowCount() == 31
    window.filter.setText("application/json")
    qtbot.waitUntil(lambda: window.table.model().rowCount() == 1, timeout=5000)
    window.filter.clear()
    window.navigation.setCurrentRow(3)
    assert window.gallery.count() == 1
    qtbot.waitUntil(lambda: not window.gallery.item(0).icon().isNull(), timeout=5000)
    window.gallery.setCurrentRow(0)
    assert "sha256" in window.detail.toPlainText()
    window.close()


def test_close_cancels_worker(qtbot, settings, fixtures, tshark):
    window = MainWindow(settings)
    qtbot.addWidget(window)
    window.show()
    window.start_worker(path=fixtures / "http.pcap")
    window.close()
    qtbot.waitUntil(lambda: not window.worker.isRunning(), timeout=10_000)
    qtbot.waitUntil(lambda: not window.isVisible(), timeout=5000)
    assert window.worker.manager.cancelled.is_set()
