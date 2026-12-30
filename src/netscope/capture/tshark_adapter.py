import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from threading import Event, Lock

from netscope.capture.interfaces import find_tshark
from netscope.config import Settings
from netscope.protocols.base import TrafficEvent
from netscope.protocols.engine import ProtocolEngine
from netscope.protocols.http import decode_packet, field


class TSharkAdapter:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.executable = find_tshark(settings.capture.tshark_path)
        self.cancelled = Event()
        self._lock = Lock()
        self._process: subprocess.Popen | None = None

    def cancel(self) -> None:
        self.cancelled.set()
        with self._lock:
            if self._process and self._process.poll() is None:
                self._process.terminate()

    def events(
        self,
        path: Path | None = None,
        *,
        interface: str | None = None,
        capture_filter: str | None = None,
        keylog: Path | None = None,
    ) -> Iterator[TrafficEvent]:
        args = [
            self.executable,
            "-n",
            "-l",
            "-T",
            "pdml",
            "-o",
            "tcp.desegment_tcp_streams:TRUE",
            "-o",
            "http.desegment_body:TRUE",
            "-o",
            "http.decompress_body:TRUE",
        ]
        if path:
            args += ["-r", str(path)]
        else:
            if not interface:
                raise ValueError("Interface explícita é obrigatória.")
            args += ["-i", interface]
            if capture_filter:
                args += ["-f", capture_filter]
            args += ["-a", f"duration:{self.settings.capture.max_session_seconds}"]
        if keylog:
            keylog = keylog.resolve(strict=True)
            if not keylog.is_file() or keylog.stat().st_size > 10 * 1024**2:
                raise ValueError("Arquivo de segredos de sessão inválido.")
            args += ["-o", f"tls.keylog_file:{keylog}"]
        # stderr is never logged: dissector diagnostics can contain captured content.
        with self._lock:
            if self.cancelled.is_set():
                return
            process = subprocess.Popen(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self._process = process
        try:
            assert process.stdout is not None
            pending: dict[str, TrafficEvent] = {}
            engine = ProtocolEngine(self.settings.artifacts.max_object_mb * 1024**2)
            context = ET.iterparse(process.stdout, events=("start", "end"))
            _, root = next(context)
            for action, node in context:
                if self.cancelled.is_set():
                    break
                if action == "end" and node.tag == "packet":
                    # Transport tracking is independent of emitted application messages:
                    # an HTTP/2 frame may update state without completing a message.
                    records = list(decode_packet(node, engine.max_body))
                    for record in records:
                        if record.protocol == "TCP" and field(node, "tcp.segment_data"):
                            pending[record.flow_id] = record
                        if record.protocol != "TCP" or field(node, "tcp.reassembled.length"):
                            pending.pop(record.flow_id, None)
                    yield from engine.feed(node, records)
                    root.clear()
            if not self.cancelled.is_set() and process.wait(timeout=10):
                raise RuntimeError("TShark rejeitou a captura ou a configuração.")
            if not self.cancelled.is_set():
                yield from engine.finish()
                for record in pending.values():
                    yield replace(
                        record,
                        status="partial",
                        size_bytes=0,
                        summary="Remontagem TCP incompleta",
                        warning="A captura terminou com segmentos sem mensagem reconstruída.",
                    )
        except ET.ParseError:
            if not self.cancelled.is_set():
                raise RuntimeError(
                    "Captura inválida, truncada ou saída TShark interrompida."
                ) from None
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            if process.stdout:
                process.stdout.close()
            with self._lock:
                self._process = None
