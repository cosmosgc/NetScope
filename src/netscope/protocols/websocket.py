"""WebSocket messages from TShark-unmasked payloads, including interleaved control frames."""

import json
import xml.etree.ElementTree as ET
from dataclasses import replace

import filetype

from netscope.protocols.base import TrafficEvent
from netscope.protocols.http import field
from netscope.protocols.reassembly import Message, MessagePool


class WebSocketDecoder(MessagePool):
    def feed(self, packet: ET.Element, base: TrafficEvent) -> list[TrafficEvent]:
        events: list[TrafficEvent] = []
        for frame in packet.findall(".//proto[@name='websocket']"):
            opcode = int(field(frame, "websocket.opcode") or -1)
            final = field(frame, "websocket.fin") in {"True", "1"}
            masked = field(frame, "websocket.mask") in {"True", "1"}
            event = replace(
                base,
                protocol="WebSocket",
                direction="request" if masked else "response",
                body=None,
                status="partial",
                summary="WebSocket",
                warning="",
                size_bytes=0,
            )
            raw = field(frame, "websocket.payload", "value")
            invalid = ""
            try:
                data = bytes.fromhex(raw) if len(raw) <= self.max_body * 2 else b""
            except ValueError:
                data, invalid = b"", "Payload WebSocket inválido."
            if len(raw) > self.max_body * 2:
                invalid = "Objeto excede o limite de tamanho."
            expected = (
                field(frame, "websocket.payload_length_ext_64")
                or field(frame, "websocket.payload_length_ext_16")
                or field(frame, "websocket.payload_length")
            )
            if expected and int(expected) != len(data):
                invalid = invalid or "Frame WebSocket truncado."
            if field(packet, "frame.cap_len") != field(packet, "frame.len"):
                invalid = "Pacote truncado."
            if field(frame, "websocket.rsv") not in {"", "0x00", "0"}:
                invalid = "Extensão WebSocket não suportada nesta reconstrução."
            if any(
                frame.find(f".//field[@name='{name}']") is not None
                for name in (
                    "websocket.fragment.error",
                    "websocket.fragment.overlap.conflict",
                    "websocket.payload.not.fully.unmasked",
                    "websocket.decompression.failed.expert",
                    "websocket.decompression.truncated.expert",
                )
            ):
                invalid = "Erro de reconstrução WebSocket."
            key = (base.flow_id, base.source)
            if opcode in {8, 9, 10}:
                valid = not invalid and final and len(data) <= 125
                events.append(
                    replace(
                        event,
                        status="complete" if valid else "partial",
                        summary=f"WebSocket controle: { {8: 'close', 9: 'ping', 10: 'pong'}[opcode] }",
                        size_bytes=len(data),
                        warning=invalid or ("" if valid else "Controle inválido."),
                    )
                )
                if opcode == 8:
                    for pending in list(self.states):
                        if pending[0] == base.flow_id:
                            events.append(
                                self.partial(
                                    self.states.pop(pending), "Conexão fechada durante mensagem."
                                )
                            )
                continue
            if opcode in {1, 2}:
                previous = self.states.pop(key, None)
                if previous:
                    events.append(self.partial(previous, "Nova mensagem antes do fragmento final."))
                self.states[key] = Message(event, opcode=opcode)
            elif opcode != 0:
                events.append(
                    replace(event, status="unsupported", summary=f"WebSocket opcode {opcode}")
                )
                continue
            state = self.states.get(key)
            if state is None:
                events.append(replace(event, warning="Continuação sem fragmento inicial."))
                continue
            state.event = replace(
                state.event, timestamp=base.timestamp, frame_number=base.frame_number
            )
            state.fragments += 1
            state.invalid = state.invalid or invalid
            self.append(state, data)
            if final:
                self.states.pop(key)
                if state.invalid:
                    events.append(self.partial(state, state.invalid))
                    continue
                body = bytes(state.body)
                mime = "application/octet-stream"
                if state.opcode == 1:
                    try:
                        text = body.decode("utf-8")
                    except UnicodeError:
                        events.append(self.partial(state, "Texto WebSocket não é UTF-8 válido."))
                        continue
                    mime = "text/plain"
                    try:
                        json.loads(text)
                        mime = "application/json"
                    except (ValueError, RecursionError):
                        pass
                else:
                    signature = filetype.guess(body)
                    if signature:
                        mime = signature.mime
                events.append(
                    replace(
                        state.event,
                        status="complete",
                        body=body,
                        content_type=mime,
                        size_bytes=len(body),
                        summary=f"WebSocket {'texto' if state.opcode == 1 else 'binário'}",
                        warning=f"Mensagem reconstruída de {state.fragments} fragmentos."
                        if state.fragments > 1
                        else "",
                    )
                )
            events.extend(self.trim())
        return events
