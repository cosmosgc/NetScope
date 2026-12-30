"""HTTP/2 streams decoded/HPACK-expanded by TShark, independently per direction."""

import xml.etree.ElementTree as ET
from dataclasses import replace

from netscope.privacy.redaction import redact_url
from netscope.protocols.base import TrafficEvent
from netscope.protocols.http import field
from netscope.protocols.reassembly import Message, MessagePool


class HTTP2Decoder(MessagePool):
    def feed(self, packet: ET.Element, base: TrafficEvent) -> list[TrafficEvent]:
        events: list[TrafficEvent] = []
        for frame in packet.findall(".//field[@name='http2.stream']"):
            stream = field(frame, "http2.streamid")
            kind = field(frame, "http2.type")
            if not stream:
                continue  # Connection preface.
            flow = f"{base.flow_id}/h2:{stream}"
            event = replace(
                base,
                flow_id=flow,
                protocol="HTTP/2",
                body=None,
                warning="",
                direction="unknown",
                content_type=None,
                status="unsupported",
                summary=f"HTTP/2 stream {stream}",
                size_bytes=0,
            )
            if stream == "0" or kind not in {"0", "1", "3", "9"}:
                events.append(
                    replace(event, status="unsupported", summary=f"HTTP/2 controle {kind}")
                )
                continue
            if kind == "3":  # RST_STREAM terminates both directions.
                for key in list(self.states):
                    if key[0] == flow:
                        events.append(
                            self.partial(self.states.pop(key), "Stream interrompido (RST_STREAM).")
                        )
                continue
            key = (flow, base.source)
            state = self.states.setdefault(key, Message(event))
            state.event = replace(
                state.event, timestamp=base.timestamp, frame_number=base.frame_number
            )
            if kind == "1":
                state.headers_seen = True
                state.headers_complete = False
            if kind in {"1", "9"}:
                method = field(frame, "http2.headers.method")
                code = field(frame, "http2.headers.status")
                mime = field(frame, "http2.headers.content_type")
                length = field(frame, "http2.headers.content_length")
                encoding = field(frame, "http2.headers.content_encoding")
                if method:
                    uri = field(frame, "http2.request.full_uri") or field(
                        frame, "http2.headers.path"
                    )
                    state.event = replace(
                        state.event, direction="request", summary=f"{method} {redact_url(uri)}"
                    )
                if code:
                    state.event = replace(
                        state.event, direction="response", summary=f"HTTP/2 {code}"
                    )
                if mime:
                    state.event = replace(
                        state.event, content_type=mime.split(";")[0].strip().lower()
                    )
                if length:
                    state.expected = int(length) if length.isdigit() else -1
                if encoding:
                    state.encoding = encoding.lower()
                if field(frame, "http2.flags.eh") in {"True", "1"}:
                    state.headers_complete = True
            if field(frame, "http2.flags.end_stream") in {"True", "1"}:
                state.end_seen = True
            if kind == "0":
                state.fragments += 1
                padded = field(frame, "http2.flags.padded") in {"True", "1"}
                frame_length = int(field(frame, "http2.length") or 0)
                padding = int(field(frame, "http2.pad_length") or 0) + (1 if padded else 0)
                state.wire_size += max(0, frame_length - padding)
                # At the final DATA frame TShark exposes the complete, possibly
                # decompressed body in data.data, not just the current DATA bytes.
                raw = field(frame, "http2.data.data", "value")
                reassembled = (
                    frame.find(".//field[@name='http2.body.reassembled.data']") is not None
                )
                if len(raw) > self.max_body * 2:
                    state.invalid = "Objeto excede o limite de tamanho."
                    state.body.clear()
                else:
                    try:
                        self.append(state, bytes.fromhex(raw), replace_body=reassembled)
                    except ValueError:
                        state.invalid = "Corpo HTTP/2 inválido no dissecador."
            if (
                field(packet, "frame.cap_len") != field(packet, "frame.len")
                or packet.find(".//proto[@name='_ws.malformed']") is not None
                or any(
                    frame.find(f".//field[@name='{name}']") is not None
                    for name in (
                        "http2.body_decompression_failed",
                        "http2.header_size_exceeded",
                        "http2.header_lines_exceeded",
                        "http2.body.fragment.error",
                        "http2.body.fragment.overlap.conflicts",
                    )
                )
            ):
                state.invalid = "Truncamento ou erro de reconstrução HTTP/2."
            if state.end_seen and state.headers_complete:
                self.states.pop(key)
                if not state.headers_seen or state.event.direction == "unknown":
                    state.invalid = "Cabeçalhos iniciais ausentes."
                if state.expected is not None and state.expected != state.wire_size:
                    state.invalid = "Content-Length divergente; corpo incompleto."
                if not state.encoding and state.wire_size != len(state.body):
                    state.invalid = state.invalid or "Dados HTTP/2 ausentes ou incompletos."
                if state.invalid:
                    events.append(self.partial(state, state.invalid))
                else:
                    events.append(
                        replace(
                            state.event,
                            body=bytes(state.body) if state.body else None,
                            size_bytes=len(state.body),
                            status="complete",
                            warning="",
                        )
                    )
            events.extend(self.trim())
        return events
