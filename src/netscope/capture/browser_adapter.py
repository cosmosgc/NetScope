import time
from urllib.parse import urlsplit

from netscope.config import Settings
from netscope.privacy.redaction import redact_url
from netscope.protocols.base import Status, TrafficEvent
from netscope.storage.repository import Repository


def origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
        raise ValueError("Informe URL HTTP(S) sem credenciais.")
    return (
        parsed.scheme,
        parsed.hostname.lower(),
        parsed.port or (443 if parsed.scheme == "https" else 80),
    )


class BrowserAdapter:
    def __init__(self, settings: Settings, repository: Repository):
        self.settings, self.repository = settings, repository

    def run(
        self,
        url: str,
        *,
        store_content: bool | None = None,
        headless: bool = False,
        browser_args: list[str] | None = None,
    ) -> str:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise RuntimeError(
                "Instale o extra browser e execute playwright install chromium."
            ) from None
        if store_content is None:
            store_content = self.settings.privacy.store_content
        allowed = origin(url)
        sid = self.repository.create_session(
            "Navegador de teste",
            "browser",
            store_content=store_content,
            scope=f"{allowed[0]}://{allowed[1]}:{allowed[2]}",
        )
        count_bytes = 0
        limit = self.settings.capture.max_capture_mb * 1024**2
        start = time.monotonic()
        status = "complete"

        def in_scope(candidate: str) -> bool:
            try:
                return origin(candidate) == allowed
            except ValueError:
                return False

        def response_received(response):
            nonlocal count_bytes
            if not in_scope(response.url) or count_bytes >= limit:
                return
            mime = response.headers.get("content-type", "").split(";")[0].lower()
            length = response.headers.get("content-length", "")
            body = None
            state: Status = "unsupported"
            # Only read bodies with a declared bounded size. Unknown-length streams stay metadata.
            if (
                store_content
                and mime in self.settings.artifacts.allowed_mime
                and length.isdigit()
                and int(length) <= self.settings.artifacts.max_object_mb * 1024**2
            ):
                try:
                    candidate = response.body()
                    if len(candidate) <= self.settings.artifacts.max_object_mb * 1024**2:
                        body, state = candidate, "complete"
                except Exception:
                    state = "partial"
            size = len(body) if body is not None else int(length) if length.isdigit() else 0
            count_bytes += size
            if count_bytes > limit:
                return
            self.repository.append(
                sid,
                [
                    TrafficEvent(
                        flow_id=redact_url(response.url),
                        timestamp=time.time(),
                        source=allowed[1],
                        destination="browser",
                        protocol="HTTP",
                        direction="response",
                        content_type=mime,
                        size_bytes=size,
                        status=state,
                        body=body,
                        summary=f"HTTP {response.status} {redact_url(response.url)}",
                    )
                ],
            )

        def websocket_opened(socket):
            ws_url = socket.url.replace("wss:", "https:", 1).replace("ws:", "http:", 1)
            if not in_scope(ws_url):
                return

            def received(payload):
                nonlocal count_bytes
                data = payload.encode() if isinstance(payload, str) else payload
                count_bytes += len(data)
                if count_bytes > limit:
                    return
                text = isinstance(payload, str)
                self.repository.append(
                    sid,
                    [
                        TrafficEvent(
                            flow_id=redact_url(ws_url),
                            timestamp=time.time(),
                            source=allowed[1],
                            destination="browser",
                            protocol="WebSocket",
                            direction="response",
                            content_type="text/plain" if text else "application/octet-stream",
                            size_bytes=len(data),
                            status="complete" if text else "unsupported",
                            body=data if text and store_content else None,
                            summary="WebSocket recebido",
                        )
                    ],
                )

            # Outgoing frames may contain login information; only collect responses.
            socket.on("framereceived", received)

        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=headless, args=browser_args or [])
                context = browser.new_context(service_workers="block", accept_downloads=False)

                def route_request(route):
                    if not in_scope(route.request.url):
                        route.abort()
                        return
                    # Playwright routing can skip redirected requests. Inspect each
                    # redirect before following it, never forwarding to another origin.
                    from urllib.parse import urljoin

                    target = route.request.url
                    method = route.request.method
                    for _ in range(10):
                        fetched = route.fetch(url=target, method=method, max_redirects=0)
                        location = fetched.headers.get("location")
                        if not (300 <= fetched.status < 400 and location):
                            route.fulfill(response=fetched)
                            fetched.dispose()
                            return
                        target = urljoin(target, location)
                        status_code = fetched.status
                        fetched.dispose()
                        if not in_scope(target):
                            route.abort()
                            return
                        if status_code == 303 or (status_code in {301, 302} and method == "POST"):
                            method = "GET"
                    route.abort()

                context.route("**/*", route_request)

                # Block WebSocket connections outside the selected origin as well.
                def route_socket(route):
                    candidate = route.url.replace("wss:", "https:", 1).replace("ws:", "http:", 1)
                    if in_scope(candidate):
                        route.connect_to_server()
                    else:
                        route.close()

                context.route_web_socket("**/*", route_socket)
                page = context.new_page()
                page.on("response", response_received)
                page.on("websocket", websocket_opened)
                try:
                    # Bootstrap the selected document without route.fetch. Chromium
                    # rejects a routed WebSocket proxy when its opening document is
                    # also fulfilled by route.fetch (ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS).
                    # The exact document passes without fetch; same-origin XHRs
                    # that start during its load still use the redirect-aware
                    # policy, while foreign resources are aborted.
                    bootstrap_done = False

                    def bootstrap_request(route):
                        if not bootstrap_done and (
                            route.request.resource_type == "document" and route.request.url == url
                        ):
                            route.continue_()
                        elif not in_scope(route.request.url):
                            route.abort()
                        else:
                            route_request(route)

                    context.route("**/*", bootstrap_request)
                    page.goto(url, timeout=30000)
                    bootstrap_done = True
                    while not page.is_closed():
                        if count_bytes >= limit or (
                            time.monotonic() - start >= self.settings.capture.max_session_seconds
                        ):
                            status = "limited"
                            break
                        page.wait_for_timeout(100)
                finally:
                    context.close()
                    browser.close()
        except KeyboardInterrupt:
            status = "cancelled"
        except Exception:
            status = "failed"
            raise
        finally:
            self.repository.finish(sid, status)
        return sid
