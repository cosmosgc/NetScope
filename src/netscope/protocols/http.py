import xml.etree.ElementTree as ET
from collections.abc import Iterator

from netscope.privacy.redaction import redact_url
from netscope.protocols.base import Status, TrafficEvent


def field(node: ET.Element, name: str, attribute: str = "show") -> str:
    found = node.find(f".//field[@name='{name}']")
    return found.get(attribute, "") if found is not None else ""


def decode_packet(packet: ET.Element, max_body: int) -> Iterator[TrafficEvent]:
    timestamp = float(field(packet, "frame.time_epoch") or 0)
    number = int(field(packet, "frame.number") or 0)
    size = int(field(packet, "frame.len") or 0)
    src = field(packet, "ip.src") or field(packet, "ipv6.src")
    dst = field(packet, "ip.dst") or field(packet, "ipv6.dst")
    sport = field(packet, "tcp.srcport") or field(packet, "udp.srcport")
    dport = field(packet, "tcp.dstport") or field(packet, "udp.dstport")
    source, destination = f"[{src}]:{sport}", f"[{dst}]:{dport}"
    stream = field(packet, "tcp.stream")
    udp = field(packet, "udp.stream")
    flow = (
        f"tcp:{stream}"
        if stream
        else (f"udp:{udp}" if udp else "|".join(sorted((source, destination))))
    )
    http_nodes = packet.findall(".//proto[@name='http']")
    if http_nodes:
        for http in http_nodes:
            request = bool(field(http, "http.request.method"))
            mime = field(http, "http.content_type").split(";")[0].lower() or None
            raw = field(http, "http.file_data", "value")
            body = None
            warning = ""
            if len(raw) <= max_body * 2:
                try:
                    body = bytes.fromhex(raw) if raw else None
                except ValueError:
                    warning = "Corpo indisponível no dissecador."
            else:
                warning = "Objeto excede o limite configurado."
            content_length = field(http, "http.content_length")
            compressed = bool(field(http, "http.content_encoding"))
            chunked = "chunked" in field(http, "http.transfer_encoding").lower()
            status: Status = "partial"
            if request and not content_length and not chunked:
                status = "complete"
            elif content_length and not compressed and body is not None:
                status = "complete" if len(body) == int(content_length) else "partial"
            elif content_length == "0":
                status = "complete"
            elif body is not None and (compressed or chunked):
                # file_data is emitted by TShark after body reassembly/decompression.
                status = "complete"
            code = field(http, "http.response.code")
            if code in {"204", "304"} or (code.isdigit() and 100 <= int(code) < 200):
                status = "complete"
            if field(packet, "frame.cap_len") != field(packet, "frame.len"):
                status = "partial"
            if packet.find(".//proto[@name='_ws.malformed']") is not None:
                status = "partial"
            uri = field(http, "http.request.full_uri") or field(http, "http.request.uri")
            summary = (
                f"{field(http, 'http.request.method')} {redact_url(uri)}"
                if request
                else f"HTTP {code}"
            )
            yield TrafficEvent(
                flow_id=flow,
                timestamp=timestamp,
                source=source,
                destination=destination,
                frame_number=number,
                protocol="HTTP",
                direction="request" if request else "response",
                content_type=mime,
                size_bytes=len(body) if body is not None else size,
                status=status,
                body=body,
                summary=summary,
                warning=warning,
            )
        return
    protocols = field(packet, "frame.protocols")
    encrypted = any(name in protocols.split(":") for name in ("tls", "quic"))
    protocol = (
        "TLS"
        if encrypted
        else (
            "HTTP/2"
            if "http2" in protocols
            else "WebSocket"
            if "websocket" in protocols
            else "TCP"
            if sport and stream
            else "UDP"
            if udp
            else protocols.split(":")[-1].upper()
        )
    )
    yield TrafficEvent(
        flow_id=flow,
        timestamp=timestamp,
        source=source,
        destination=destination,
        frame_number=number,
        protocol=protocol or "UNKNOWN",
        size_bytes=size,
        status="encrypted" if encrypted else "unsupported",
        summary="Conteúdo criptografado" if encrypted else "Metadados de pacote",
        warning="",
    )
