import xml.etree.ElementTree as ET
from collections.abc import Iterator

from netscope.protocols.base import TrafficEvent
from netscope.protocols.http import decode_packet
from netscope.protocols.http2 import HTTP2Decoder
from netscope.protocols.websocket import WebSocketDecoder


class ProtocolEngine:
    def __init__(self, max_body: int):
        self.max_body = max_body
        self.http2 = HTTP2Decoder(max_body)
        self.websocket = WebSocketDecoder(max_body)

    def feed(
        self, packet: ET.Element, metadata: list[TrafficEvent] | None = None
    ) -> Iterator[TrafficEvent]:
        metadata = metadata if metadata is not None else list(decode_packet(packet, self.max_body))
        if packet.find(".//proto[@name='http2']") is not None:
            yield from self.http2.feed(packet, metadata[0])
        elif packet.find(".//proto[@name='websocket']") is not None:
            yield from self.websocket.feed(packet, metadata[0])
        else:
            yield from metadata

    def finish(self) -> Iterator[TrafficEvent]:
        yield from self.http2.finish()
        yield from self.websocket.finish()
