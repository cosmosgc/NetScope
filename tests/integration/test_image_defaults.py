import hashlib
from dataclasses import replace

from test_ui_time_live import record

from netscope.capture.manager import CaptureManager
from netscope.ui.main_window import MainWindow


def test_ui_default_and_configured_opt_out(qtbot, settings):
    window = MainWindow(settings)
    qtbot.addWidget(window)
    assert window.persist.isChecked()
    window.close()
    settings.privacy.store_content = False
    other = MainWindow(settings)
    qtbot.addWidget(other)
    assert not other.persist.isChecked()
    other.close()


def test_image_directory_validation_dedup_and_retention(repo, settings, fixtures):
    png = (fixtures / "sample.png").read_bytes()
    image = record(0, png, "image/png")
    manager = CaptureManager(settings, repo)
    sid = manager.consume(
        [image, image, replace(image, body=png[:-10]), replace(image, status="partial")],
        name="images",
        source="test",
    )
    name = hashlib.sha256(png).hexdigest() + ".png"
    assert [path.name for path in repo.images.root.iterdir()] == [name]
    assert (repo.images.root / name).read_bytes() == png
    assert len(repo.events(sid, category="images")) == 2
    other = manager.consume([image], name="shared", source="test")
    repo.delete_session(sid)
    assert (repo.images.root / name).exists()
    repo.delete_session(other)
    assert list(repo.images.root.iterdir()) == []


def test_configured_storage_opt_out_applies_to_manager(repo, settings, fixtures):
    settings.privacy.store_content = False
    png = (fixtures / "sample.png").read_bytes()
    sid = CaptureManager(settings, repo).consume(
        [record(0, png, "image/png")], name="metadata", source="test"
    )
    assert repo.events(sid)[0]["artifact_id"] is None
    assert list(repo.images.root.iterdir()) == []
