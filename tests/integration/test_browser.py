import os
from io import BytesIO
from threading import Thread

import pytest
from flask import Flask, Response, jsonify, redirect
from PIL import Image
from werkzeug.serving import make_server

from netscope.capture.browser_adapter import BrowserAdapter, origin


def test_exact_browser_origin():
    assert origin("http://localhost:5000/path") == ("http", "localhost", 5000)
    assert origin("https://localhost/") == ("https", "localhost", 443)
    with pytest.raises(ValueError):
        origin("file:///etc/passwd")
    with pytest.raises(ValueError):
        origin("http://user:secret@localhost/")


@pytest.mark.skipif(
    os.environ.get("NETSCOPE_TEST_BROWSER") != "1",
    reason="Chromium opt-in: NETSCOPE_TEST_BROWSER=1",
)
def test_real_isolated_browser_redaction_and_origin(repo, settings):
    pytest.importorskip("playwright.sync_api")
    app = Flask("browser-test")
    other = Flask("out-of-scope")
    visited = []

    @other.get("/forbidden")
    def forbidden():
        visited.append(True)
        return "outside"

    external = make_server("127.0.0.1", 0, other)
    outside_url = f"http://127.0.0.1:{external.server_port}/forbidden"

    @app.get("/")
    def page():
        return (
            "<html><body>Laboratório sintético<script>"
            "fetch('/messages?token=URL-SECRET',{headers:{Authorization:'Bearer AUTH-SECRET'}});"
            "fetch('/redirect');"
            f"fetch('{outside_url}');"
            "</script></body></html>"
        )

    @app.get("/messages")
    def messages():
        return jsonify(message="browser synthetic", token="BROWSER-SECRET")

    @app.get("/redirect")
    def redirect_out():
        return redirect(outside_url)

    server = make_server("127.0.0.1", 0, app)
    servers = [server, external]
    threads = [Thread(target=item.serve_forever, daemon=True) for item in servers]
    for thread in threads:
        thread.start()
    settings.capture.max_session_seconds = 4
    try:
        sid = BrowserAdapter(settings, repo).run(
            f"http://127.0.0.1:{server.server_port}/", store_content=True, headless=True
        )
        rows = repo.events(sid)
        artifacts = [row for row in rows if row["artifact_id"]]
        assert len(artifacts) == 1
        _, data = repo.artifact(artifacts[0]["artifact_id"])
        assert b"browser synthetic" in data
        assert b"BROWSER-SECRET" not in data
        assert all("URL-SECRET" not in row["summary"] for row in rows)
        assert all("AUTH-SECRET" not in str(row) for row in rows)
        assert visited == [], "Redirects e requisições fora da origem devem ser bloqueados"
    finally:
        for item in servers:
            item.shutdown()
            item.server_close()
        for thread in threads:
            thread.join(5)


@pytest.mark.skipif(
    os.environ.get("NETSCOPE_TEST_BROWSER") != "1",
    reason="Chromium opt-in: NETSCOPE_TEST_BROWSER=1",
)
@pytest.mark.parametrize("store_content", [False, True, None])
def test_real_browser_image_artifacts(repo, settings, store_content):
    pytest.importorskip("playwright.sync_api")
    app = Flask("browser-images")
    images = {}
    for extension, format_name, mime in [
        ("png", "PNG", "image/png"),
        ("jpg", "JPEG", "image/jpeg"),
        ("webp", "WEBP", "image/webp"),
        ("gif", "GIF", "image/gif"),
    ]:
        buffer = BytesIO()
        Image.new("RGB", (32, 24), "#62d6cb").save(buffer, format=format_name)
        images[extension] = (buffer.getvalue(), mime)

    @app.get("/")
    def page():
        return "".join(f'<img src="/image.{extension}">' for extension in images)

    @app.get("/image.<extension>")
    def image(extension):
        body, mime = images[extension]
        return Response(body, mimetype=mime)

    server = make_server("127.0.0.1", 0, app)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    settings.capture.max_session_seconds = 3
    try:
        sid = BrowserAdapter(settings, repo).run(
            f"http://127.0.0.1:{server.server_port}/",
            store_content=store_content,
            headless=True,
        )
        responses = [row for row in repo.events(sid) if row["content_type"].startswith("image/")]
        assert len(responses) == 4
        gallery = repo.events(sid, category="images")
        enabled = store_content is not False
        assert len(gallery) == (4 if enabled else 0)
        files = list(repo.images.root.iterdir())
        assert len(files) == (4 if enabled else 0)
        for row in gallery:
            metadata, data = repo.artifact(row["artifact_id"])
            assert (metadata["width"], metadata["height"]) == (32, 24)
            assert (data, metadata["mime_type"]) in images.values()
            from netscope.storage.image_directory import EXTENSIONS

            saved = repo.images.root / (metadata["sha256"] + EXTENSIONS[metadata["mime_type"]])
            assert saved.read_bytes() == data
        if not enabled:
            assert all(row["artifact_id"] is None for row in responses)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
