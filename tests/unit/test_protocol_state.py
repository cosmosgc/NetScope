import xml.etree.ElementTree as ET

from netscope.protocols.base import TrafficEvent
from netscope.protocols.http2 import HTTP2Decoder
from netscope.protocols.reassembly import Message, MessagePool
from netscope.protocols.websocket import WebSocketDecoder


def base(source="client"):
    return TrafficEvent(
        flow_id="tcp:0", timestamp=1, source=source, destination="peer", protocol="TCP"
    )


def packet(protocol, fields, *, wrapper=None):
    root = ET.Element("packet")
    ET.SubElement(root, "field", name="frame.len", show="100")
    ET.SubElement(root, "field", name="frame.cap_len", show="100")
    node = ET.SubElement(root, "proto", name=protocol)
    if wrapper:
        node = ET.SubElement(node, "field", name=wrapper)
    for name, value in fields.items():
        ET.SubElement(node, "field", name=name, show=str(value), value=str(value))
    return root


def h2(fields):
    return packet("http2", fields, wrapper="http2.stream")


def ws(opcode, payload, *, final=True, **fields):
    return packet(
        "websocket",
        {
            "websocket.opcode": opcode,
            "websocket.fin": str(final),
            "websocket.mask": "False",
            "websocket.rsv": "0x00",
            "websocket.payload_length": len(payload),
            "websocket.payload": payload.hex(),
            **fields,
        },
    )


def test_http2_end_stream_waits_for_continuation_headers():
    decoder = HTTP2Decoder(1000)
    assert (
        decoder.feed(
            h2(
                {
                    "http2.streamid": 1,
                    "http2.type": 1,
                    "http2.flags.end_stream": "True",
                    "http2.flags.eh": "False",
                    "http2.headers.method": "GET",
                }
            ),
            base(),
        )
        == []
    )
    events = decoder.feed(
        h2(
            {
                "http2.streamid": 1,
                "http2.type": 9,
                "http2.flags.eh": "True",
            }
        ),
        base(),
    )
    assert len(events) == 1 and events[0].status == "complete"
    assert decoder.finish() == []


def test_http2_reset_flushes_both_directions_and_preserves_other_stream():
    decoder = HTTP2Decoder(1000)
    for stream, source in [(1, "client"), (1, "server"), (3, "server")]:
        decoder.feed(
            h2(
                {
                    "http2.streamid": stream,
                    "http2.type": 1,
                    "http2.flags.eh": "True",
                    "http2.headers.status": 200,
                }
            ),
            base(source),
        )
    events = decoder.feed(h2({"http2.streamid": 1, "http2.type": 3}), base())
    assert len(events) == 2
    assert all(event.status == "partial" and event.body is None for event in events)
    assert {event.source for event in events} == {"client", "server"}
    remaining = decoder.finish()
    assert len(remaining) == 1 and remaining[0].flow_id.endswith("h2:3")


def test_http2_data_without_headers_never_complete():
    decoder = HTTP2Decoder(1000)
    decoder.feed(
        h2(
            {
                "http2.streamid": 1,
                "http2.type": 0,
                "http2.flags.end_stream": "True",
                "http2.data.data": b"valid-looking text".hex(),
            }
        ),
        base(),
    )
    events = decoder.finish()
    assert len(events) == 1 and events[0].status == "partial"
    assert events[0].body is None


def test_websocket_orphan_interrupted_invalid_utf8_and_compression():
    decoder = WebSocketDecoder(1000)
    orphan = decoder.feed(ws(0, b"continuation"), base())
    assert orphan[0].status == "partial" and orphan[0].body is None
    assert decoder.feed(ws(1, b"start", final=False), base()) == []
    interrupted = decoder.feed(ws(1, b"new"), base())
    assert [event.status for event in interrupted] == ["partial", "complete"]
    invalid = decoder.feed(ws(1, b"\xff"), base())
    assert invalid[0].status == "partial"
    compressed = decoder.feed(ws(1, b"encoded", **{"websocket.rsv": "0x40"}), base())
    assert compressed[0].status == "partial" and compressed[0].body is None
    assert decoder.finish() == []


def test_websocket_control_does_not_finish_pending_data_but_close_does():
    decoder = WebSocketDecoder(1000)
    decoder.feed(ws(1, b"pending", final=False), base())
    ping = decoder.feed(ws(9, b"ping"), base())
    assert len(ping) == 1 and ping[0].body is None
    assert len(decoder.states) == 1
    closed = decoder.feed(ws(8, b""), base())
    assert len(closed) == 2 and closed[1].status == "partial"
    assert decoder.finish() == []


def test_pool_memory_budget_and_state_count_evict_with_partial_event():
    pool = MessagePool(max_body=10, max_states=2)
    for index in range(3):
        pool.states[(str(index), "client")] = Message(base(), bytearray(b"a" * 10))
    events = pool.trim()
    assert len(events) == 1 and events[0].status == "partial"
    assert len(pool.states) == 2
    pool.max_states = 100
    for index in range(3, 7):
        pool.states[(str(index), "client")] = Message(base(), bytearray(b"a" * 10))
    events = pool.trim()
    assert len(events) == 2
    assert sum(len(state.body) for state in pool.states.values()) <= 40
    assert all(event.body is None for event in events)
