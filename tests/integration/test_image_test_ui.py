from netscope.ui.main_window import MainWindow


def test_gallery_live_refresh_keeps_tiles_and_scroll(qtbot, settings):
    window = MainWindow(settings)
    qtbot.addWidget(window)
    window.show()
    window.test_images()
    window.gallery.setFixedSize(210, 200)
    qtbot.waitUntil(
        lambda: all(
            not window.gallery.item(index).icon().isNull()
            for index in range(window.gallery.count())
        )
    )
    window.gallery.doItemsLayout()
    window.gallery.setCurrentRow(3)
    window.gallery.scrollToBottom()
    scroll = window.gallery.verticalScrollBar().value()
    assert scroll > 0
    generation = window.gallery_generation
    item = window.gallery.item(3)
    rect = window.gallery.visualItemRect(item)
    for _ in range(5):
        window.reload(preserve_selection=True)
    assert window.gallery_generation == generation
    assert window.gallery.item(3) is item
    assert window.gallery.visualItemRect(item) == rect
    assert window.gallery.verticalScrollBar().value() == scroll
    assert item.isSelected()
    window.close()
    qtbot.waitUntil(lambda: not any(worker.isRunning() for worker in window.thumbnail_workers))


def test_image_test_button_creates_visible_local_samples(qtbot, settings):
    window = MainWindow(settings)
    qtbot.addWidget(window)
    window.show()
    window.image_test_button.click()
    assert window.navigation.currentRow() == 3
    assert window.session_list.currentItem().text().startswith("Teste local de imagens")
    qtbot.waitUntil(lambda: window.gallery.count() == 4)
    assert {row["content_type"] for row in window.rows} == {
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
    }
    assert len(list(window.repository.images.root.iterdir())) == 4
    window.close()
    qtbot.waitUntil(lambda: not any(worker.isRunning() for worker in window.thumbnail_workers))


def test_event_order_is_newest_first_across_pages(qtbot, settings):
    from test_ui_time_live import record

    settings.ui.page_size = 10
    window = MainWindow(settings)
    qtbot.addWidget(window)
    sid = window.repository.create_session("order", "test")
    window.repository.append(sid, [record(index) for index in range(30)])
    window.repository.finish(sid, "complete")
    window.refresh_sessions(sid)
    assert [row["timestamp"] for row in window.rows] == [
        1735689600 + index + 0.250 for index in range(29, 19, -1)
    ]
    window.change_page(1)
    assert [row["timestamp"] for row in window.rows] == [
        1735689600 + index + 0.250 for index in range(19, 9, -1)
    ]
    window.close()
