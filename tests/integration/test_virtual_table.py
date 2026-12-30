from PySide6.QtCore import Qt
from test_ui_time_live import record

from netscope.ui.main_window import MainWindow


def test_virtual_scroll_has_bounded_cache_and_details_beyond_first_page(qtbot, settings):
    settings.ui.page_size = 10
    window = MainWindow(settings)
    qtbot.addWidget(window)
    sid = window.repository.create_session("virtual", "test")
    window.repository.append(sid, [record(index) for index in range(3000)])
    window.repository.finish(sid, "complete")
    window.refresh_sessions(sid)
    window.show()
    model = window.event_model
    assert model.rowCount() == 3000
    assert len(window.rows) == 10
    for row in range(0, 3000, 70):
        event_index = 2999 - row
        assert model.data(model.index(row, 5), Qt.ItemDataRole.DisplayRole).endswith(
            f"/{event_index}"
        )
    assert len(model.pages) <= 8
    assert sum(map(len, model.pages.values())) <= 80
    window.table.scrollTo(model.index(2999, 0))
    window.table.selectRow(2999)
    assert "/0" in window.detail.toPlainText()
    window.filter.setText("/synthetic/2999")
    qtbot.waitUntil(lambda: model.rowCount() == 1)
    assert model.record(0)["summary"].endswith("/2999")
    window.clear_filters()
    qtbot.waitUntil(lambda: model.rowCount() == 3000)
    assert not window.time_filter.after_enabled.isChecked()
    assert not window.time_filter.before_enabled.isChecked()
    window.close()


def test_byte_rate_buckets_include_idle_seconds_and_update_chart(qtbot, settings):
    window = MainWindow(settings)
    qtbot.addWidget(window)
    sid = window.repository.create_session("rates", "test")
    events = [record(0, b"abc"), record(0, b"12345"), record(2, b"x")]
    window.repository.append(sid, events)
    rates = window.repository.byte_rates(sid, seconds=3)
    assert [value for _, value in rates] == [8, 0, 1]
    window.refresh_sessions(sid)
    assert window.rate_chart.points[-3:] == rates
    window.repository.append(sid, [record(3, b"abcd")])
    window.refresh_chart()
    assert window.rate_chart.points[-1][1] == 4
    assert len(window.rate_chart.points) == 120
    window.close()
