"""Gera PCAPs sintéticos sem acessar rede."""

import gzip
import hashlib
import json
import struct
from io import BytesIO
from pathlib import Path

from PIL import Image
from scapy.all import IP, TCP, Ether, PcapNgWriter, Raw, wrpcap


class SyntheticConnection:
    """TCP somente em arquivo; payloads construídos a partir dos protocolos públicos."""

    def __init__(self, port=41000):
        self.port = port
        self.seq = [1001, 9001]
        self.packets = []
        self._packet(0, b"", "S", 1000, 0)
        self._packet(1, b"", "SA", 9000, 1001)
        self._packet(0, b"", "A", 1001, 9001)

    def _packet(self, side, payload, flags, seq, ack):
        endpoints = ["127.0.0.1", "127.0.0.2"]
        packet = (
            Ether()
            / IP(src=endpoints[side], dst=endpoints[1 - side])
            / TCP(
                sport=self.port if side == 0 else 80,
                dport=80 if side == 0 else self.port,
                seq=seq,
                ack=ack,
                flags=flags,
            )
        )
        if payload:
            packet /= Raw(payload)
        packet.time = 1735689600 + len(self.packets) * 0.001
        self.packets.append(packet)

    def send(self, side, payload, *, segment=65535, retransmit=False):
        for offset in range(0, len(payload), segment):
            chunk = payload[offset : offset + segment]
            self._packet(side, chunk, "PA", self.seq[side], self.seq[1 - side])
            if retransmit and offset == 0:
                self._packet(side, chunk, "PA", self.seq[side], self.seq[1 - side])
            self.seq[side] += len(chunk)
            self._packet(1 - side, b"", "A", self.seq[1 - side], self.seq[side])


def h2_frame(kind, flags, stream, payload=b""):
    return (
        len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload
    )


def hpack_literal(headers):
    # Literal without indexing, no Huffman: dissection/HPACK decoding belongs to TShark.
    result = b""
    for name, value in headers:
        name, value = name.encode(), value.encode()
        assert len(name) < 127 and len(value) < 127
        result += b"\0" + bytes([len(name)]) + name + bytes([len(value)]) + value
    return result


def h2_capture(png, *, partial=False, broken_length=False, compressed=False, trailers=False):
    connection = SyntheticConnection()
    connection.send(0, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + h2_frame(4, 0, 0))
    connection.send(1, h2_frame(4, 0, 0))
    for stream in (1, 3):
        headers = hpack_literal(
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":authority", "lab.local"),
                (":path", f"/stream/{stream}?token=H2-URL-SECRET"),
            ]
        )
        connection.send(0, h2_frame(1, 5, stream, headers))
    body = b'{"message":"HTTP/2 stream one","token":"H2-SECRET"}'
    if compressed:
        body = gzip.compress(body, mtime=0)
    headers = hpack_literal(
        [
            (":status", "200"),
            ("content-type", "application/json"),
            ("content-length", str(len(body) + (2 if broken_length else 0))),
        ]
        + ([("content-encoding", "gzip")] if compressed else [])
    )
    # A header block split between HEADERS and CONTINUATION.
    connection.send(1, h2_frame(1, 0, 1, headers[:15]))
    connection.send(1, h2_frame(9, 4, 1, headers[15:]), segment=17, retransmit=True)
    connection.send(
        1,
        h2_frame(
            1,
            4,
            3,
            hpack_literal(
                [
                    (":status", "200"),
                    ("content-type", "image/png"),
                    ("content-length", str(len(png))),
                ]
            ),
        ),
    )
    connection.send(1, h2_frame(0, 0, 1, body[:20]))
    connection.send(1, h2_frame(0, 0, 3, png[:25]))
    # Two HTTP/2 frames in one TCP packet.
    final = h2_frame(0, 1, 3, png[25:])
    if not partial:
        final += h2_frame(0, 0 if trailers else 1, 1, body[20:])
    connection.send(1, final)
    if trailers and not partial:
        connection.send(1, h2_frame(1, 5, 1, hpack_literal([("x-lab-trailer", "done")])))
    # A full-duplex stream: request and response bodies overlap.
    upload, accepted = b'{"request":"upload"}', b'{"response":"accepted"}'
    connection.send(
        0,
        h2_frame(
            1,
            4,
            5,
            hpack_literal(
                [
                    (":method", "POST"),
                    (":scheme", "http"),
                    (":authority", "lab.local"),
                    (":path", "/upload"),
                    ("content-type", "application/json"),
                    ("content-length", str(len(upload))),
                ]
            ),
        ),
    )
    connection.send(
        1,
        h2_frame(
            1,
            4,
            5,
            hpack_literal(
                [
                    (":status", "200"),
                    ("content-type", "application/json"),
                    ("content-length", str(len(accepted))),
                ]
            ),
        ),
    )
    connection.send(0, h2_frame(0, 1, 5, upload))
    connection.send(1, h2_frame(0, 1, 5, accepted))
    return connection.packets


def ws_frame(opcode, payload, *, final=True, masked=False):
    header = bytes([(0x80 if final else 0) | opcode])
    length = len(payload)
    flag = 0x80 if masked else 0
    header += (
        bytes([flag | length]) if length < 126 else bytes([flag | 126]) + struct.pack("!H", length)
    )
    if masked:
        mask = b"\x12\x34\x56\x78"
        header += mask
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return header + payload


def ws_capture(png, *, partial=False):
    connection = SyntheticConnection(42000)
    connection.send(
        0,
        (
            b"GET /ws HTTP/1.1\r\nHost: lab.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ),
    )
    connection.send(
        1,
        (
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        ),
    )
    connection.send(1, ws_frame(1, b'{"message":"server ', final=False), segment=7, retransmit=True)
    connection.send(0, ws_frame(1, b"client ", final=False, masked=True))
    connection.send(1, ws_frame(9, b"ping"))
    connection.send(0, ws_frame(0, b"message", masked=True))
    if not partial:
        connection.send(1, ws_frame(0, b'fragmented","token":"WS-SECRET"}'))
    if not partial:
        connection.send(1, ws_frame(2, png[:30], final=False))
        connection.send(1, ws_frame(10, b"pong"))
        # Final binary fragment and another text message share a TCP segment.
        connection.send(1, ws_frame(0, png[30:]) + ws_frame(1, b"next text"))
    if partial:
        # Incomplete TCP-carried WebSocket frame at EOF.
        connection.send(0, ws_frame(1, b"incomplete frame", masked=True)[:-5])
    return connection.packets


def build_packets(
    body: bytes,
    mime: str,
    *,
    port: int = 40000,
    partial: bool = False,
    chunked: bool = False,
    compressed: bool = False,
    retransmit: bool = False,
):
    packets = []
    client_seq, server_seq = 1000, 9000

    def packet(outbound, flags, seq, ack, payload=b""):
        src, dst = ("127.0.0.1", "127.0.0.2") if outbound else ("127.0.0.2", "127.0.0.1")
        item = (
            Ether()
            / IP(src=src, dst=dst)
            / TCP(
                sport=port if outbound else 80,
                dport=80 if outbound else port,
                flags=flags,
                seq=seq,
                ack=ack,
            )
        )
        if payload:
            item = item / Raw(payload)
        item.time = 1735689600 + len(packets) * 0.001 + (port - 40000)
        packets.append(item)

    packet(True, "S", client_seq, 0)
    packet(False, "SA", server_seq, client_seq + 1)
    client_seq += 1
    server_seq += 1
    packet(True, "A", client_seq, server_seq)
    request = (
        b"GET /sample?token=SYNTHETIC-URL-TOKEN HTTP/1.1\r\nHost: lab.local\r\n"
        b"Cookie: session=SYNTHETIC-COOKIE\r\nAuthorization: Bearer SYNTHETIC-AUTH\r\n\r\n"
    )
    packet(True, "PA", client_seq, server_seq, request)
    client_seq += len(request)
    encoded = gzip.compress(body) if compressed else body
    extra = b"Content-Encoding: gzip\r\n" if compressed else b""
    if chunked:
        extra += b"Transfer-Encoding: chunked\r\n"
        encoded = f"{len(encoded):x}\r\n".encode() + encoded + b"\r\n0\r\n\r\n"
    else:
        extra += f"Content-Length: {len(encoded)}\r\n".encode()
    response = f"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\n".encode() + extra + b"\r\n" + encoded
    if partial:
        response = response[:-15]
    for i in range(0, len(response), 43):
        segment = response[i : i + 43]
        packet(False, "PA", server_seq, client_seq, segment)
        if retransmit and i == 43:
            packet(False, "PA", server_seq, client_seq, segment)
        server_seq += len(segment)
        packet(True, "A", client_seq, server_seq)
    packet(False, "FA", server_seq, client_seq)
    return packets


def generate(destination: Path):
    destination.mkdir(parents=True, exist_ok=True)
    buffer = BytesIO()
    Image.new("RGB", (32, 24), "#62d6cb").save(buffer, "PNG")
    png = buffer.getvalue()
    message = json.dumps(
        {
            "message": "Mensagem sintética segmentada",
            "token": "SYNTHETIC-SECRET",
            "nested": {"password": "SYNTHETIC-PASSWORD"},
        },
        ensure_ascii=False,
    ).encode()
    packets = build_packets(message, "application/json", retransmit=True)
    packets += build_packets(png, "image/png", port=40001)
    wrpcap(str(destination / "http.pcap"), packets)
    with PcapNgWriter(str(destination / "http.pcapng")) as writer:
        for packet in packets:
            writer.write(packet)
    wrpcap(str(destination / "partial.pcap"), build_packets(png, "image/png", partial=True))
    wrpcap(
        str(destination / "chunked.pcap"), build_packets(message, "application/json", chunked=True)
    )
    wrpcap(
        str(destination / "gzip.pcap"), build_packets(message, "application/json", compressed=True)
    )
    # Synthetic TLS Application Data record: encrypted bytes, not a real conversation.
    tls = (
        Ether()
        / IP(src="127.0.0.1", dst="127.0.0.2")
        / TCP(sport=45000, dport=443, seq=1, flags="PA")
        / Raw(b"\x17\x03\x03\x00\x20" + b"\x42" * 32)
    )
    tls.time = 1735689600
    wrpcap(str(destination / "tls.pcap"), [tls])
    wrpcap(str(destination / "http2.pcap"), h2_capture(png))
    wrpcap(str(destination / "http2-partial.pcap"), h2_capture(png, partial=True))
    wrpcap(str(destination / "http2-length.pcap"), h2_capture(png, broken_length=True))
    wrpcap(str(destination / "http2-gzip.pcap"), h2_capture(png, compressed=True))
    wrpcap(str(destination / "http2-trailers.pcap"), h2_capture(png, trailers=True))
    wrpcap(str(destination / "websocket.pcap"), ws_capture(png))
    wrpcap(str(destination / "websocket-partial.pcap"), ws_capture(png, partial=True))
    (destination / "sample.png").write_bytes(png)
    (destination / "manifest.json").write_text(
        json.dumps(
            {
                "png_sha256": hashlib.sha256(png).hexdigest(),
                "png_bytes": len(png),
                "description": "Dados totalmente sintéticos; nenhuma captura de rede real.",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Fixtures geradas: {destination}")


if __name__ == "__main__":
    generate(Path(__file__).resolve().parents[1] / "tests/fixtures/synthetic")
