"""Captura física Ethernet opt-in de um serviço sintético no IP local informado.

Uso explícito:
    uv run python scripts/verify_ethernet_live.py --interface 7 --host 192.168.1.95

O filtro TShark é exatamente ``host HOST and tcp port PORT``. Nenhum tráfego
de outros destinos/portas é persistido. O servidor atende somente no IP local.
"""

import argparse
import json
import tempfile
import time
from io import BytesIO
from pathlib import Path
from threading import Thread
from urllib.request import Request, urlopen

from flask import Flask, Response, jsonify
from PIL import Image
from werkzeug.serving import make_server

from netscope.capture.manager import CaptureManager
from netscope.capture.scope import CaptureScope
from netscope.config import Settings
from netscope.storage.repository import Repository


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--interface", required=True, help="Índice/nome Npcap da interface Ethernet."
    )
    parser.add_argument("--host", required=True, help="IPv4 do próprio host na Ethernet.")
    parser.add_argument("--port", type=int, default=50123)
    args = parser.parse_args()

    image_buffer = BytesIO()
    Image.new("RGB", (32, 24), "#62d6cb").save(image_buffer, "PNG")
    image = image_buffer.getvalue()
    app = Flask("netscope-ethernet-synthetic")

    @app.get("/health")
    def health():
        return jsonify(status="ok", source="synthetic-ethernet")

    @app.get("/messages")
    def messages():
        return jsonify(
            message="Mensagem sintética pela Ethernet",
            token="ETHERNET-BODY-SECRET",
            nested={"password": "ETHERNET-PASSWORD-SECRET"},
        )

    @app.get("/image.png")
    def sample_image():
        return Response(image, mimetype="image/png")

    server = make_server(args.host, args.port, app)
    server_thread = Thread(
        target=server.serve_forever, name="synthetic Ethernet server", daemon=True
    )
    server_thread.start()
    settings = Settings()
    with tempfile.TemporaryDirectory(prefix="netscope-ethernet-") as data_dir:
        settings.app.data_dir = Path(data_dir)
        settings.capture.max_session_seconds = 8
        settings.capture.max_capture_mb = 10
        repository = Repository(settings)
        manager = CaptureManager(settings, repository)
        scope = CaptureScope(host=args.host, port=args.port)
        errors: list[str] = []

        def capture():
            try:
                manager.live(args.interface, scope, store_content=True)
            except Exception as exc:
                errors.append(type(exc).__name__)

        thread = Thread(target=capture, name="NetScope Ethernet capture")
        thread.start()
        try:
            time.sleep(0.8)  # allow Npcap/TShark to initialize before synthetic requests
            base = f"http://{args.host}:{args.port}"
            for path in ("/health", "/messages", "/image.png"):
                request = Request(base + path, headers={"Connection": "close"})
                with urlopen(request, timeout=3) as response:
                    assert response.status == 200
                    response.read()
            # A second JSON request makes the result robust against first-packet timing.
            with urlopen(base + "/messages", timeout=3) as response:
                assert response.status == 200
                response.read()
            manager.cancel()
            thread.join(timeout=12)
            if thread.is_alive():
                raise RuntimeError("captura Ethernet não encerrou no prazo")
            if errors:
                raise RuntimeError(f"falha controlada: {errors[0]}")
            sid = manager.session_id
            if not sid:
                raise RuntimeError("sessão Ethernet não criada")
            rows = repository.events(sid, limit=1000)
            artifacts = [row for row in rows if row["artifact_id"]]
            metadata = [repository.artifact(row["artifact_id"]) for row in artifacts]
            result = {
                "interface": args.interface,
                "scope": scope.bpf(),
                "session_id": sid,
                "status": next(row["status"] for row in repository.sessions() if row["id"] == sid),
                "events": len(rows),
                "protocols": sorted({row["protocol"] for row in rows}),
                "artifacts": len(artifacts),
                "json_artifacts": sum(
                    item[0]["mime_type"] == "application/json" for item in metadata
                ),
                "png_artifacts": sum(item[0]["mime_type"] == "image/png" for item in metadata),
                "secrets_redacted": all(
                    b"ETHERNET-BODY-SECRET" not in data and b"ETHERNET-PASSWORD-SECRET" not in data
                    for _, data in metadata
                ),
                "all_events_in_scope": all(
                    f"[{args.host}]:{args.port}" in (row["source"], row["destination"])
                    for row in rows
                ),
                "process_stopped": manager.adapter is not None and manager.adapter._process is None,
            }
            repository.close()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            if not result["secrets_redacted"] or not result["all_events_in_scope"]:
                return 2
            return 0
        finally:
            manager.cancel()
            thread.join(timeout=12)
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
