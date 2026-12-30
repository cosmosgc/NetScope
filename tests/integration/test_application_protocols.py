import hashlib
import json

import pytest

from netscope.capture.manager import CaptureManager
from netscope.capture.tshark_adapter import TSharkAdapter


@pytest.mark.parametrize("filename", ["http2.pcap", "http2-gzip.pcap", "http2-trailers.pcap"])
def test_http2_concurrent_streams_continuation_and_bidirectional(
    repo, settings, fixtures, tshark, filename
):
    sid = CaptureManager(settings, repo).import_file(fixtures / filename, store_content=True)
    rows = [row for row in repo.events(sid) if row["protocol"] == "HTTP/2"]
    bodies = [row for row in rows if row["artifact_id"]]
    assert len(bodies) == 4
    assert {row["flow_id"].rsplit("/", 1)[1] for row in bodies} == {"h2:1", "h2:3", "h2:5"}
    stream_one = next(row for row in bodies if row["flow_id"].endswith("h2:1"))
    data = json.loads(repo.artifact(stream_one["artifact_id"])[1])
    assert data == {"message": "HTTP/2 stream one", "token": "[REDACTED]"}
    png = next(row for row in bodies if row["content_type"] == "image/png")
    metadata, content = repo.artifact(png["artifact_id"])
    assert metadata["sha256"] == hashlib.sha256((fixtures / "sample.png").read_bytes()).hexdigest()
    assert content == (fixtures / "sample.png").read_bytes()
    duplex = [row for row in bodies if row["flow_id"].endswith("h2:5")]
    assert {row["direction"] for row in duplex} == {"request", "response"}
    assert {
        row["direction"]: json.loads(repo.artifact(row["artifact_id"])[1]) for row in duplex
    } == {
        "request": {"request": "upload"},
        "response": {"response": "accepted"},
    }
    assert not any(row["status"] == "partial" for row in rows)
    assert all("H2-URL-SECRET" not in row["summary"] for row in rows)
    assert len([row for row in rows if row["flow_id"].endswith("h2:1")]) == 2


@pytest.mark.parametrize("filename", ["http2-partial.pcap", "http2-length.pcap"])
def test_http2_incomplete_stream_does_not_contaminate_other_streams(
    repo, settings, fixtures, tshark, filename
):
    sid = CaptureManager(settings, repo).import_file(fixtures / filename, store_content=True)
    responses = [row for row in repo.events(sid) if row["direction"] == "response"]
    partial = next(row for row in responses if row["flow_id"].endswith("h2:1"))
    assert partial["status"] == "partial" and partial["artifact_id"] is None
    assert partial["warning"]
    image = next(row for row in responses if row["flow_id"].endswith("h2:3"))
    assert image["status"] == "complete" and image["artifact_id"]


def test_websocket_fragmented_duplex_masking_control_and_binary(repo, settings, fixtures, tshark):
    sid = CaptureManager(settings, repo).import_file(
        fixtures / "websocket.pcap", store_content=True
    )
    rows = [row for row in repo.events(sid) if row["protocol"] == "WebSocket"]
    assert len(rows) == 6  # ping, client text, server JSON, pong, binary PNG, next text
    controls = [row for row in rows if "controle" in row["summary"]]
    assert {row["summary"] for row in controls} == {
        "WebSocket controle: ping",
        "WebSocket controle: pong",
    }
    assert all(row["artifact_id"] is None for row in controls)
    assert all(row["status"] == "complete" for row in rows)
    bodies = [row for row in rows if row["artifact_id"]]
    assert len(bodies) == 4
    request = next(row for row in bodies if row["direction"] == "request")
    assert repo.artifact(request["artifact_id"])[1] == b"client message"
    assert "2 fragmentos" in request["warning"]
    message = next(row for row in bodies if row["content_type"] == "application/json")
    assert json.loads(repo.artifact(message["artifact_id"])[1]) == {
        "message": "server fragmented",
        "token": "[REDACTED]",
    }
    png = next(row for row in bodies if row["content_type"] == "image/png")
    assert repo.artifact(png["artifact_id"])[1] == (fixtures / "sample.png").read_bytes()
    assert "2 fragmentos" in png["warning"]
    assert len({row["flow_id"] for row in rows}) == 1


def test_websocket_eof_fragment_and_tcp_truncation(repo, settings, fixtures, tshark):
    sid = CaptureManager(settings, repo).import_file(
        fixtures / "websocket-partial.pcap", store_content=True
    )
    rows = repo.events(sid)
    partial = [row for row in rows if row["status"] == "partial"]
    assert any(row["protocol"] == "WebSocket" for row in partial)
    assert any("TCP" in row["summary"] for row in partial)
    assert all(row["artifact_id"] is None for row in partial)
    assert not any(row["artifact_id"] for row in rows if row["direction"] == "response")
    assert len([row for row in rows if row["artifact_id"]]) == 1  # complete client direction


@pytest.mark.parametrize("filename", ["http2.pcap", "websocket.pcap"])
def test_reassembly_object_limit(settings, fixtures, tshark, filename):
    # Low bound exercised on the protocol engine while retaining real TShark output.
    import subprocess
    import xml.etree.ElementTree as ET

    from netscope.protocols.engine import ProtocolEngine

    raw = subprocess.run(
        [tshark, "-n", "-r", str(fixtures / filename), "-T", "pdml"],
        capture_output=True,
        check=True,
        timeout=20,
    ).stdout
    engine = ProtocolEngine(max_body=10)
    events = [event for packet in ET.fromstring(raw) for event in engine.feed(packet)]
    events += list(engine.finish())
    assert all(len(event.body) <= 10 for event in events if event.body is not None)
    assert any(event.status == "partial" for event in events)


def test_storage_opt_out_for_new_protocols(repo, settings, fixtures, tshark):
    for filename in ("http2.pcap", "websocket.pcap"):
        sid = CaptureManager(settings, repo).import_file(fixtures / filename, store_content=False)
        assert not any(row["artifact_id"] for row in repo.events(sid))


def test_adapter_state_is_not_shared_between_imports(settings, fixtures, tshark):
    adapter = TSharkAdapter(settings)
    first = list(adapter.events(fixtures / "http2-partial.pcap"))
    second = list(adapter.events(fixtures / "http2.pcap"))
    assert any(event.status == "partial" for event in first)
    assert not any(event.status == "partial" for event in second)
