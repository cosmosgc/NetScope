import time
from collections.abc import Callable, Iterable
from pathlib import Path
from queue import Empty
from threading import Event

from netscope.capture.pcap_reader import validate_capture
from netscope.capture.scope import CaptureScope
from netscope.capture.stream import BufferedSource
from netscope.capture.tshark_adapter import TSharkAdapter
from netscope.config import Settings
from netscope.protocols.base import TrafficEvent
from netscope.storage.repository import Repository


class CaptureManager:
    def __init__(
        self,
        settings: Settings,
        repository: Repository,
        on_session: Callable[[str], None] | None = None,
    ):
        self.settings = settings
        self.repository = repository
        self.cancelled = Event()
        self.adapter: TSharkAdapter | None = None
        self.session_id: str | None = None
        self.on_session = on_session

    def cancel(self) -> None:
        self.cancelled.set()
        if self.adapter:
            self.adapter.cancel()

    def consume(
        self,
        events: Iterable[TrafficEvent],
        *,
        name: str,
        source: str,
        store_content: bool | None = None,
        scope: CaptureScope | None = None,
        progress: Callable[[int], None] | None = None,
    ) -> str:
        self.session_id = sid = self.repository.create_session(
            name,
            source,
            store_content=store_content,
            scope=scope.session_scope() if scope else "offline",
        )
        batch: list[TrafficEvent] = []
        count, volume = 0, 0
        start = time.monotonic()
        last_flush = start
        status, warning = "complete", ""
        interval = self.settings.ui.refresh_interval_ms / 1000

        def flush():
            nonlocal count, last_flush
            if batch:
                count += self.repository.append(sid, batch)
                batch.clear()
                last_flush = time.monotonic()
                if progress:
                    progress(count)

        def cancel_source():
            if self.adapter:
                self.adapter.cancel()

        try:
            if self.on_session:
                self.on_session(sid)
            with BufferedSource(events, cancel_source) as buffered:
                while True:
                    if self.cancelled.is_set():
                        status = "cancelled"
                        break
                    if time.monotonic() - start >= self.settings.capture.max_session_seconds:
                        status, warning = "limited", "Limite de duração atingido."
                        break
                    if batch and time.monotonic() - last_flush >= interval:
                        flush()
                    try:
                        record = buffered.queue.get(timeout=min(interval, 0.1))
                    except Empty:
                        continue
                    if record is None:
                        break
                    if isinstance(record, BaseException):
                        raise record
                    if scope and not scope.contains(record.source, record.destination):
                        continue
                    volume += record.size_bytes
                    if volume > self.settings.capture.max_capture_mb * 1024**2:
                        status, warning = "limited", "Limite de volume atingido."
                        break
                    batch.append(record)
                    if count == 0 or len(batch) >= 100:
                        flush()
            flush()
            if self.cancelled.is_set():
                status = "cancelled"
            if progress:
                progress(count)
            self.repository.finish(sid, status, warning)
            return sid
        except KeyboardInterrupt:
            self.repository.finish(sid, "cancelled")
            raise
        except Exception:
            self.repository.finish(
                sid, "failed", "Falha de processamento; dados podem estar parciais."
            )
            raise

    def import_file(
        self,
        path: Path,
        *,
        store_content: bool | None = None,
        keylog: Path | None = None,
        progress: Callable[[int], None] | None = None,
    ) -> str:
        path = validate_capture(path, self.settings.capture.max_capture_mb)
        self.adapter = TSharkAdapter(self.settings)
        if self.cancelled.is_set():
            self.adapter.cancel()
        return self.consume(
            self.adapter.events(path, keylog=keylog),
            name=path.name,
            source="pcap",
            store_content=store_content,
            progress=progress,
        )

    def live(
        self,
        interface: str,
        scope: CaptureScope,
        *,
        store_content: bool | None = None,
        keylog: Path | None = None,
        progress: Callable[[int], None] | None = None,
    ) -> str:
        self.adapter = TSharkAdapter(self.settings)
        if self.cancelled.is_set():
            self.adapter.cancel()
        return self.consume(
            self.adapter.events(interface=interface, capture_filter=scope.bpf(), keylog=keylog),
            name=f"Captura ao vivo — {scope.display_name()}",
            source="live",
            scope=scope,
            store_content=store_content,
            progress=progress,
        )
