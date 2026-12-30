import json

from netscope.capture.manager import CaptureManager
from netscope.ui.json_view import JsonView
from netscope.ui.main_window import MainWindow


def test_json_nested_field_pointer_types_and_plain_text(qtbot):
    view = JsonView()
    qtbot.addWidget(view)
    assert view.load(
        json.dumps(
            {
                "items": [{"text": "<script>alert(1)</script>", "active": False, "empty": None}],
                "a/b": {"~key": "escaped"},
            }
        ).encode()
    )
    root = view.tree.topLevelItem(0)
    assert root.childCount() == 2
    items = root.child(0)
    items.setExpanded(True)
    assert items.child(0).text(0) == "0"
    element = items.child(0)
    element.setExpanded(True)
    assert element.child(1).text(1) == "boolean"
    assert element.child(2).text(1) == "null"
    view.tree.setCurrentItem(element.child(0))
    assert view.pointer.text() == "/items/0/text"
    assert "<script>alert(1)</script>" in view.value.toPlainText()
    view.pointer.setText("/a~1b/~0key")
    view.navigate()
    assert view.value.toPlainText() == '"escaped"'
    view.pointer.setText("/missing")
    view.navigate()
    assert "não encontrado" in view.notice.text()
    view.pointer.setText("")
    view.navigate()
    assert view.tree.topLevelItem(0).childCount() == 2


def test_json_lazy_paging_and_invalid_input(qtbot):
    view = JsonView()
    qtbot.addWidget(view)
    assert view.load(json.dumps(list(range(1000))).encode())
    root = view.tree.topLevelItem(0)
    assert root.childCount() == 201  # 200 values + load-more marker
    assert len(view.nodes) == 202
    root.child(200).setExpanded(True)
    assert root.childCount() == 401
    view.pointer.setText("/999")
    view.navigate()
    assert view.value.toPlainText() == "999"
    assert not view.load(b'{"truncated":')
    assert view.tree.topLevelItemCount() == 0


def test_ui_json_tab_uses_redacted_artifact_and_clears_on_selection(
    qtbot, settings, fixtures, tshark
):
    window = MainWindow(settings)
    qtbot.addWidget(window)
    sid = CaptureManager(settings, window.repository).import_file(
        fixtures / "http2.pcap", store_content=True
    )
    window.refresh_sessions(sid)
    row = next(
        row
        for row in window.rows
        if row["content_type"] == "application/json"
        and row["artifact_id"]
        and json.loads(window.repository.artifact(row["artifact_id"])[1]).get("token")
        == "[REDACTED]"
    )
    window.show_details(row)
    assert window.detail_tabs.isTabEnabled(1)
    window.detail_tabs.setCurrentIndex(1)
    window.json_view.pointer.setText("/token")
    window.json_view.navigate()
    assert window.json_view.value.toPlainText() == '"[REDACTED]"'
    assert "H2-SECRET" not in window.detail.toPlainText()
    window.show_details(next(row for row in window.rows if row["artifact_id"] is None))
    assert not window.detail_tabs.isTabEnabled(1)
    assert window.json_view.tree.topLevelItemCount() == 0
    window.close()
