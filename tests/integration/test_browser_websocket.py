import asyncio
import json
import os
from threading import Event, Thread

import pytest

from netscope.capture.browser_adapter import BrowserAdapter
from netscope.services.export import export_artifacts


class AiohttpWebSocketLab:
    def __init__(self, message: str):
        self.message = message
        self.loop = asyncio.new_event_loop()
        self.ready = Event()
        self.stop_requested = Event()
        self.port = 0
        self.outside_port = 0
        self.outside_connections = 0
        self.outgoing: list[str] = []
        self.acknowledgments: list[str] = []
        self.errors: list[str] = []
        self.thread = Thread(target=self.run, name="synthetic browser WebSocket lab", daemon=True)

    def run(self):
        from aiohttp import web

        asyncio.set_event_loop(self.loop)
        app = web.Application()
        outside = web.Application()

        async def page(_request):
            return web.Response(
                text=f"""<!doctype html><html><body>WebSocket lab<script>
                const ws = new WebSocket('ws://' + location.host + '/ws?token=WS-BROWSER-URL-SECRET');
                ws.onopen = () => ws.send('WS-OUTGOING-LOGIN-SECRET');
                let received = 0;
                ws.onmessage = () => {{ if (++received === 2) ws.send('received-both'); }};
                const forbidden = new WebSocket('ws://127.0.0.1:{self.outside_port}/outside');
            </script></body></html>""",
                content_type="text/html",
            )

        async def websocket(request):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            try:
                message = await ws.receive(timeout=5)
                self.outgoing.append(message.data)
                await ws.send_str(self.message[:30])
                await ws.send_str(self.message[30:])
                await ws.send_bytes(b"WS-BINARY-SENSITIVE-METADATA-ONLY")
                acknowledgment = await ws.receive(timeout=5)
                self.acknowledgments.append(acknowledgment.data)
            except Exception as exc:
                self.errors.append(type(exc).__name__)
            finally:
                await ws.close()
            return ws

        async def outside_handler(_request):
            self.outside_connections += 1
            return web.Response(text="OUTSIDE-WS-SCOPE")

        app.router.add_get("/", page)
        app.router.add_get("/ws", websocket)
        outside.router.add_get("/outside", outside_handler)

        async def start():
            from aiohttp import web

            self.runner = web.AppRunner(app)
            self.outside_runner = web.AppRunner(outside)
            await self.runner.setup()
            await self.outside_runner.setup()
            self.site = web.TCPSite(self.runner, "127.0.0.1", 0)
            outside_site = web.TCPSite(self.outside_runner, "127.0.0.1", 0)
            await self.site.start()
            await outside_site.start()
            self.port = self.site._server.sockets[0].getsockname()[1]
            self.outside_port = outside_site._server.sockets[0].getsockname()[1]
            self.ready.set()

        self.loop.run_until_complete(start())
        self.loop.run_until_complete(self.wait_for_stop())
        self.loop.run_until_complete(self.runner.cleanup())
        self.loop.run_until_complete(self.outside_runner.cleanup())
        self.loop.close()

    async def wait_for_stop(self):
        while not self.stop_requested.is_set():
            await asyncio.sleep(0.05)

    def start(self):
        self.thread.start()
        assert self.ready.wait(5)

    def stop(self):
        self.stop_requested.set()
        self.thread.join(5)


@pytest.mark.skipif(
    os.environ.get("NETSCOPE_TEST_BROWSER") != "1",
    reason="Chromium opt-in: NETSCOPE_TEST_BROWSER=1",
)
@pytest.mark.parametrize("store_content", [False, True])
def test_real_browser_websocket_fragmentation_scope_redaction_export(
    repo,
    settings,
    tmp_path,
    store_content,
):
    pytest.importorskip("playwright.sync_api")
    message = json.dumps(
        {
            "message": "Browser WebSocket fragmented synthetic response",
            "token": "WS-BROWSER-BODY-SECRET",
            "nested": {
                "password": "WS-BROWSER-PASSWORD-SECRET",
                "Cookie": "WS-BROWSER-COOKIE-SECRET",
            },
        }
    )
    lab = AiohttpWebSocketLab(message)
    lab.start()
    settings.capture.max_session_seconds = 6
    try:
        sid = BrowserAdapter(settings, repo).run(
            f"http://127.0.0.1:{lab.port}/",
            store_content=store_content,
            headless=True,
            # Chromium's local-network check rejects Playwright's routed
            # WebSocket proxy on loopback; this is an explicit test-only
            # controlled-browser setting, not the production default.
            browser_args=[
                "--disable-features=BlockInsecurePrivateNetworkRequests,PrivateNetworkAccessChecks"
            ],
        )
    finally:
        lab.stop()
    assert lab.errors == [], (lab.errors, lab.outgoing)
    assert lab.outgoing == ["WS-OUTGOING-LOGIN-SECRET"], (
        lab.outgoing,
        lab.acknowledgments,
        repo.events(sid, limit=1000),
    )
    assert lab.acknowledgments == ["received-both"]
    assert lab.outside_connections == 0, "Nenhuma conexão WebSocket fora da origem deve ser aberta"
    rows = [row for row in repo.events(sid) if row["protocol"] == "WebSocket"]
    assert len(rows) == 3, "Duas mensagens de texto e um frame binário recebido"
    assert all(row["direction"] == "response" for row in rows)
    assert all(str(lab.port) in row["flow_id"] for row in rows)
    binary = next(row for row in rows if row["content_type"] == "application/octet-stream")
    assert binary["status"] == "unsupported" and binary["artifact_id"] is None
    text = next(row for row in rows if row["content_type"] == "text/plain")
    assert text["status"] == "complete"
    exported = tmp_path / "explicit-export"
    if store_content:
        # The two browser messages are separate artifacts; each is redacted before SQLite.
        text_rows = [row for row in rows if row["content_type"] == "text/plain"]
        assert len(text_rows) == 2
        data = b"".join(repo.artifact(row["artifact_id"])[1] for row in text_rows)
        assert b"WS-BROWSER-BODY-SECRET" not in data
        assert b"WS-BROWSER-PASSWORD-SECRET" not in data
        assert len(export_artifacts(repo, [row["artifact_id"] for row in text_rows], exported)) == 2
    else:
        assert all(row["artifact_id"] is None for row in rows)
        assert list(repo.objects.root.glob("*/*")) == []
    for folder in (settings.app.data_dir, exported):
        for path in folder.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                assert all(
                    secret not in content
                    for secret in (
                        b"WS-BROWSER-BODY-SECRET",
                        b"WS-BROWSER-PASSWORD-SECRET",
                        b"WS-BROWSER-COOKIE-SECRET",
                        b"WS-BROWSER-URL-SECRET",
                        b"WS-OUTGOING-LOGIN-SECRET",
                        b"WS-BINARY-SENSITIVE-METADATA-ONLY",
                        b"OUTSIDE-WS-SCOPE",
                    )
                ), ("Conteúdo sensível persistido", path.name)
