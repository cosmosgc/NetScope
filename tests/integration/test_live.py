import os
from pathlib import Path
from threading import Thread
from urllib.request import urlopen

import pytest
from flask import Flask, Response, jsonify
from werkzeug.serving import make_server

from netscope.capture.interfaces import list_interfaces
from netscope.capture.manager import CaptureManager
from netscope.capture.scope import CaptureScope


@pytest.mark.skipif(
    os.environ.get("NETSCOPE_TEST_LIVE") != "1",
    reason="Captura loopback opt-in: NETSCOPE_TEST_LIVE=1",
)
def test_real_loopback_capture(repo, settings, tshark, fixtures):
    interfaces = list_interfaces(tshark)
    loopback = next(
        (line.split(".", 1)[0] for line in interfaces if "loopback" in line.lower()), None
    )
    if not loopback:
        pytest.skip("Interface loopback não disponível")
    app = Flask("synthetic-live")
    image = (Path(fixtures) / "sample.png").read_bytes()

    @app.get("/messages")
    def messages():
        return jsonify(message="synthetic live", token="LIVE-SECRET")

    @app.get("/sample.png")
    def sample_image():
        return Response(image, mimetype="image/png")

    server = make_server("127.0.0.1", 0, app)
    server_thread = Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    settings.capture.max_session_seconds = 5
    manager = CaptureManager(settings, repo)
    errors = []

    def capture():
        try:
            manager.live(
                loopback,
                CaptureScope(host="127.0.0.1", port=server.server_port),
            )
        except Exception as exc:
            errors.append(exc)

    thread = Thread(target=capture)
    thread.start()
    try:
        while thread.is_alive():
            with urlopen(
                f"http://127.0.0.1:{server.server_port}/messages", timeout=2
            ) as response:
                assert response.status == 200
            with urlopen(
                f"http://127.0.0.1:{server.server_port}/sample.png", timeout=2
            ) as response:
                assert response.status == 200 and response.read() == image
            thread.join(0.2)
        assert not errors
        assert manager.session_id
        rows = repo.events(manager.session_id, limit=1000)
        assert rows
        assert all(str(server.server_port) in row["source"] + row["destination"] for row in rows)
        artifacts = [row for row in rows if row["artifact_id"]]
        assert artifacts, "TShark deve reconstruir HTTP no serviço loopback"
        assert all(b"LIVE-SECRET" not in repo.artifact(row["artifact_id"])[1] for row in artifacts)
        images = repo.events(manager.session_id, category="images")
        assert images, "Imagem HTTP deve ser reconstruída durante captura live"
        metadata, stored_image = repo.artifact(images[0]["artifact_id"])
        assert stored_image == image and metadata["mime_type"] == "image/png"
        assert (repo.images.root / f"{metadata['sha256']}.png").read_bytes() == image
        assert repo.sessions()[0]["store_content"] is True
        assert manager.adapter._process is None
    finally:
        manager.cancel()
        thread.join(10)
        server.shutdown()
        server.server_close()
        server_thread.join(5)
