import threading
from pathlib import Path
from threading import Event

import pytest
from PySide6.QtCore import QDateTime

from netscope.capture.scope import CaptureScope
from netscope.capture.tshark_adapter import TSharkAdapter
from netscope.protocols.base import TrafficEvent
from netscope.ui.main_window import MainWindow

EPOCH = 1735689600


def record(index, body=b'{"message":"synthetic"}', mime="application/json"):
    return TrafficEvent(
        flow_id="tcp:0",
        timestamp=EPOCH + index + 0.250,
        source="[127.0.0.1]:5000",
        destination="[127.0.0.1]:40000",
        protocol="HTTP",
        direction="response",
        content_type=mime,
        size_bytes=len(body),
        status="complete",
        body=body,
        summary=f"HTTP 200 /synthetic/{index}",
    )


def set_bound(editor, second):
    editor.setDateTime(QDateTime.fromMSecsSinceEpoch(round((EPOCH + second + 0.250) * 1000)))


@pytest.mark.parametrize("category,expected", [(0, 5), (2, 3), (3, 2)])
def test_inclusive_temporal_filter_applies_to_events_messages_images(
    qtbot,
    settings,
    fixtures,
    category,
    expected,
):
    window = MainWindow(settings)
    qtbot.addWidget(window)
    repo = window.repository
    sid = repo.create_session("Temporal synthetic", "test", store_content=True)
    png = (fixtures / "sample.png").read_bytes()
    repo.append(
        sid,
        [record(index) for index in range(6)]
        + [
            record(1, png, "image/png"),
            record(3, png, "image/png"),
            record(5, png, "image/png"),
        ],
    )
    repo.finish(sid, "complete")
    window.refresh_sessions(sid)
    window.navigation.setCurrentRow(category)
    control = window.time_filter
    set_bound(control.after, 1)
    set_bound(control.before, 3)
    control.after_enabled.setChecked(True)
    control.before_enabled.setChecked(True)
    qtbot.waitUntil(lambda: len(window.rows) == expected, timeout=5000)
    assert {row["timestamp"] for row in window.rows} <= {
        EPOCH + 1.250,
        EPOCH + 2.250,
        EPOCH + 3.250,
    }
    assert any(row["timestamp"] == EPOCH + 1.250 for row in window.rows)
    assert any(row["timestamp"] == EPOCH + 3.250 for row in window.rows)
    # One-sided bounds remain useful for ongoing capture.
    control.before_enabled.setChecked(False)
    qtbot.waitUntil(lambda: any(row["timestamp"] == EPOCH + 5.250 for row in window.rows))
    control.after_enabled.setChecked(False)
    qtbot.waitUntil(lambda: len(window.rows) == {0: 9, 2: 6, 3: 3}[category])
    window.close()
    qtbot.waitUntil(lambda: not any(worker.isRunning() for worker in window.thumbnail_workers))


def test_invalid_time_range_and_time_change_resets_pagination(qtbot, settings):
    settings.ui.page_size = 10
    window = MainWindow(settings)
    qtbot.addWidget(window)
    sid = window.repository.create_session("page", "test")
    window.repository.append(sid, [record(index) for index in range(30)])
    window.repository.finish(sid, "complete")
    window.refresh_sessions(sid)
    window.change_page(2)
    assert window.offset == 20 and window.rows[0]["timestamp"] == EPOCH + 9.250
    control = window.time_filter
    set_bound(control.after, 5)
    set_bound(control.before, 3)
    control.after_enabled.setChecked(True)
    control.before_enabled.setChecked(True)
    qtbot.waitUntil(lambda: not window.rows)
    assert window.offset == 0
    assert not control.error.isHidden()
    set_bound(control.before, 7)
    qtbot.waitUntil(lambda: len(window.rows) == 3)
    assert control.error.isHidden()
    assert [row["timestamp"] for row in window.rows] == [EPOCH + i + 0.250 for i in (7, 6, 5)]
    window.close()


@pytest.mark.parametrize("mode", ["import", "live"])
def test_active_batches_update_visible_page_before_finish_and_keep_selection(
    qtbot,
    settings,
    fixtures,
    tshark,
    monkeypatch,
    mode,
):
    """Real manager/storage/Qt worker, with a gated adapter instead of timing-dependent packets."""
    settings.ui.page_size = 10
    settings.ui.refresh_interval_ms = 50
    second_batch = Event()
    finish = Event()

    def controlled_events(_adapter, *_args, **_kwargs):
        yield from (record(index) for index in range(101))
        assert second_batch.wait(10), "Qt test did not release second batch"
        yield from (record(index) for index in range(101, 201))
        assert finish.wait(10), "Qt test did not finish worker"

    monkeypatch.setattr(TSharkAdapter, "events", controlled_events)
    window = MainWindow(settings)
    qtbot.addWidget(window)
    window.show()
    try:
        if mode == "import":
            window.start_worker(path=Path(fixtures) / "http.pcap")
        else:
            window.start_worker(
                interface="synthetic", scope=CaptureScope(host="127.0.0.1", port=5000)
            )
        qtbot.waitUntil(lambda: len(window.rows) == 10 and window.worker.latest_count >= 101)
        assert window.worker.isRunning()
        assert window.repository.sessions()[0]["status"] == "running"
        assert window.active_sid == window.sid
        # Navigate to a partially filled page and combine temporal + textual filters.
        set_bound(window.time_filter.after, 0)
        window.time_filter.after_enabled.setChecked(True)
        window.filter.setText("application/json")
        qtbot.waitUntil(lambda: not window.filter_timer.isActive())
        window.change_page(10)
        assert window.offset == 100 and len(window.rows) == 1
        window.table.selectRow(0)
        selected_id = window.rows[0]["id"]
        second_batch.set()
        qtbot.waitUntil(
            lambda: window.worker.latest_count >= 201,
            timeout=5000,
        )
        after, before = window.time_filter.bounds()
        selected_position = window.repository.event_position(
            window.sid, selected_id, query=window.filter.text(), after=after, before=before
        )
        window.refresh_active_page()
        assert window.worker.isRunning(), "Rows must arrive before completion"
        qtbot.waitUntil(
            lambda: selected_id in {row["id"] for row in window.rows},
            timeout=3000,
        )
        assert window.offset in {190, 200}
        selected_index = next(
            (i for i, row in enumerate(window.rows) if row["id"] == selected_id), -1
        )
        assert selected_index >= 0, (
            selected_position,
            window.preserved_event_id,
            window.offset,
            [(row["summary"], row["timestamp"]) for row in window.rows],
        )
        assert window.table.selectionModel().selectedRows()[0].row() == selected_index
        assert len(window.rows) <= settings.ui.page_size
        assert [row["timestamp"] for row in window.rows] == sorted(
            (row["timestamp"] for row in window.rows), reverse=True
        )
        assert window.time_filter.after_enabled.isChecked()
        finish.set()
        qtbot.waitUntil(lambda: not window.worker.isRunning())
        qtbot.waitUntil(lambda: not window.active_timer.isActive())
        assert selected_id in {row["id"] for row in window.rows}
        assert window.repository.sessions()[0]["status"] == "complete"
    finally:
        second_batch.set()
        finish.set()
        window.stop()
        if window.worker:
            qtbot.waitUntil(lambda: not window.worker.isRunning(), timeout=10000)
        window.close()


def test_background_session_does_not_steal_history_selection(
    qtbot, settings, fixtures, tshark, monkeypatch
):
    release = Event()

    def controlled_events(_adapter, *_args, **_kwargs):
        yield from (record(index) for index in range(101))
        assert release.wait(10)
        yield record(102)

    monkeypatch.setattr(TSharkAdapter, "events", controlled_events)
    window = MainWindow(settings)
    qtbot.addWidget(window)
    history = window.repository.create_session("History", "test")
    window.repository.append(history, [record(999)])
    window.repository.finish(history, "complete")
    try:
        window.start_worker(interface="synthetic", scope=CaptureScope(host="127.0.0.1", port=5000))
        qtbot.waitUntil(lambda: bool(window.active_sid) and window.worker.latest_count >= 101)
        window.refresh_sessions(history)
        assert window.sid == history and len(window.rows) == 1
        assert window.return_live_button.isEnabled()
        window.return_live_button.click()
        assert window.sid == window.active_sid
        assert not window.return_live_button.isEnabled()
        window.refresh_sessions(history)
        assert window.sid == history
        assert window.return_live_button.isEnabled()
        window.on_progress(101)
        window.refresh_active_page()
        assert window.sid == history
        release.set()
        qtbot.waitUntil(lambda: not window.worker.isRunning())
        qtbot.waitUntil(lambda: not window.active_timer.isActive())
        assert window.sid == history
        assert window.rows[0]["timestamp"] == EPOCH + 999.250
    finally:
        release.set()
        window.stop()
        if window.worker:
            qtbot.waitUntil(lambda: not window.worker.isRunning(), timeout=10000)
        window.close()


def test_sparse_active_source_flushes_idle_batch_and_close_joins_source(
    qtbot,
    settings,
    fixtures,
    tshark,
    monkeypatch,
):
    settings.ui.refresh_interval_ms = 50

    def idle_events(adapter, *_args, **_kwargs):
        yield from (record(index) for index in range(3))
        adapter.cancelled.wait(10)

    monkeypatch.setattr(TSharkAdapter, "events", idle_events)
    window = MainWindow(settings)
    qtbot.addWidget(window)
    window.show()
    window.start_worker(path=fixtures / "http.pcap")
    try:
        qtbot.waitUntil(lambda: len(window.rows) == 3, timeout=5000)
        assert window.worker.isRunning()
        assert window.worker.latest_count == 3
        assert window.repository.sessions()[0]["status"] == "running"
        window.close()
        qtbot.waitUntil(lambda: not window.worker.isRunning(), timeout=10000)
        qtbot.waitUntil(lambda: not window.isVisible())
        assert not window.active_timer.isActive()
        assert not any(thread.name == "NetScope source" for thread in threading.enumerate())
    finally:
        window.stop()
        qtbot.waitUntil(lambda: not window.worker.isRunning(), timeout=10000)
        window.close()
