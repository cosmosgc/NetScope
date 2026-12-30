import hashlib
import json
import time
from dataclasses import replace

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from netscope.artifacts.classifier import classify
from netscope.capture.manager import CaptureManager
from netscope.capture.pcap_reader import validate_capture
from netscope.capture.scope import CaptureScope
from netscope.privacy.redaction import redact_body, redact_text, redact_url
from netscope.protocols.base import TrafficEvent
from netscope.services.export import export_artifacts
from netscope.storage.models import Artifact, CaptureSession, Event, Flow


def record(body=b'{"message":"hello","token":"SECRET"}', mime="application/json"):
    return TrafficEvent(
        flow_id="tcp:0",
        timestamp=time.time(),
        source="[127.0.0.1]:5000",
        destination="[127.0.0.1]:12345",
        protocol="HTTP",
        direction="response",
        content_type=mime,
        size_bytes=len(body),
        status="complete",
        body=body,
    )


def test_redaction_nested_headers_urls():
    payload = b'{"message":"ok","password":"PRIVATE","nested":[{"api_key":"KEY"}]}'
    redacted = redact_body(payload, "application/json")
    assert b"PRIVATE" not in redacted and b"KEY" not in redacted
    assert json.loads(redacted)["message"] == "ok"
    assert "PRIVATE" not in redact_text("Authorization: Bearer PRIVATE\nCookie: id=PRIVATE")
    url = redact_url("https://user:PRIVATE@lab.test/path?token=PRIVATE&message=ok#PRIVATE")
    assert "PRIVATE" not in url and "user:" not in url and "message=ok" in url


def test_metadata_opt_out_and_redaction_before_disk(repo):
    sid = repo.create_session("metadata", "test", store_content=False)
    repo.append(sid, [record()])
    assert repo.events(sid)[0]["artifact_id"] is None
    assert list(repo.objects.root.glob("*/*")) == []
    repo.finish(sid, "complete")
    sid = repo.create_session("content", "test", store_content=True)
    repo.append(sid, [record()])
    aid = repo.events(sid)[0]["artifact_id"]
    metadata, data = repo.artifact(aid)
    assert b"SECRET" not in data and b"[REDACTED]" in data
    assert metadata["sha256"] == hashlib.sha256(data).hexdigest()
    for path in repo.settings.app.data_dir.glob("netscope.sqlite3*"):
        assert b"SECRET" not in path.read_bytes()


def test_dedup_export_selection_and_cascade(repo, tmp_path):
    first = repo.create_session("first", "test", store_content=True)
    second = repo.create_session("second", "test", store_content=True)
    repo.append(first, [record()])
    repo.append(second, [record(), record(b'{"other":true}')])
    repo.finish(first, "complete")
    repo.finish(second, "complete")
    assert len(list(repo.objects.root.glob("*/*"))) == 2
    aid = repo.events(first)[0]["artifact_id"]
    exported = export_artifacts(repo, [aid], tmp_path / "export")
    assert len(exported) == 1
    assert len(list((tmp_path / "export").glob("*.json"))) == 2  # artifact + manifest
    with pytest.raises(ValueError):
        export_artifacts(repo, [aid, "missing"], tmp_path / "invalid-export")
    assert not (tmp_path / "invalid-export").exists()
    repo.delete_session(first)
    assert len(list(repo.objects.root.glob("*/*"))) == 2
    repo.delete_session(second)
    assert list(repo.objects.root.glob("*/*")) == []
    with Session(repo.engine) as db:
        for model in (CaptureSession, Flow, Event, Artifact):
            assert db.scalar(select(model)) is None


def test_partial_and_active_content_never_persist(repo, settings, fixtures):
    sid = repo.create_session("partial", "test", store_content=True)
    png = (fixtures / "sample.png").read_bytes()
    repo.append(
        sid,
        [
            replace(record(png, "image/png"), status="partial"),
            record(png[:-10], "image/png"),
            record(b'<svg onload="alert(1)"/>', "image/svg+xml"),
            record(b"<script>alert(1)</script>", "text/html"),
        ],
    )
    assert all(row["artifact_id"] is None for row in repo.events(sid))
    assert classify(png[:-10], "image/png", settings.artifacts) is None
    settings.artifacts.max_image_pixels = 5
    assert classify(png, "image/png", settings.artifacts) is None


def test_scope_limits_cancel_and_retention(repo, settings):
    scope = CaptureScope(host="127.0.0.1", port=5000)
    manager = CaptureManager(settings, repo)
    sid = manager.consume(
        [
            replace(record(), source="[192.0.2.1]:80"),
            record(),
        ],
        name="scope",
        source="test",
        scope=scope,
    )
    assert repo.statistics(sid)["events"] == 1
    settings.capture.max_capture_mb = 1
    sid = CaptureManager(settings, repo).consume(
        [replace(record(), size_bytes=2 * 1024**2)], name="limit", source="test"
    )
    assert next(row for row in repo.sessions() if row["id"] == sid)["status"] == "limited"
    manager = CaptureManager(settings, repo)
    manager.cancel()
    sid = manager.consume([record()], name="cancel", source="test")
    assert repo.statistics(sid)["events"] == 0
    assert repo.sessions()[0]["status"] == "cancelled"
    with Session(repo.engine) as db, db.begin():
        db.get(CaptureSession, sid).started_at = time.time() - 10 * 86400
    assert repo.expire() == 1
    assert sid not in [row["id"] for row in repo.sessions()]
    with pytest.raises(ValueError):
        CaptureScope(host="127.0.0.1 or host 1.1.1.1", port=80)


def test_icmp_scope_is_explicit_and_contains_metadata():
    scope = CaptureScope(host="192.168.1.1", protocol="icmp")
    assert scope.bpf() == "host 192.168.1.1 and icmp"
    assert scope.contains("[192.168.1.1]:", "[192.168.1.95]:")
    assert not scope.contains("[192.168.1.2]:", "[192.168.1.95]:")
    with pytest.raises(ValueError):
        CaptureScope(host="192.168.1.1", protocol="tcp")


def test_all_traffic_scope():
    scope = CaptureScope.all()
    assert scope.bpf() == ""
    assert scope.session_scope() == "all"
    assert scope.contains("[192.0.2.1]:80", "[198.51.100.2]:443")
    assert scope.display_name() == "Todos os pacotes visíveis"
    with pytest.raises(ValueError):
        CaptureScope(all_traffic=True, host="127.0.0.1")


def test_invalid_oversized_capture_and_object_paths(tmp_path, fixtures, repo):
    invalid = tmp_path / "bad.pcap"
    invalid.write_bytes(b"not a capture" * 10)
    with pytest.raises(ValueError):
        validate_capture(invalid, 100)
    invalid.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * (1024**2))
    with pytest.raises(ValueError):
        validate_capture(invalid, 1)
    assert validate_capture(fixtures / "http.pcapng", 1).is_file()
    for relative in ("../../secret", "/etc/passwd", "00/../../outside"):
        with pytest.raises(ValueError):
            repo.objects.path(relative)


def test_error_marks_session_failed(repo, settings):
    def broken():
        yield record()
        raise ValueError("PRIVATE")

    with pytest.raises(ValueError):
        CaptureManager(settings, repo).consume(broken(), name="failed", source="test")
    assert repo.sessions()[0]["status"] == "failed"
    assert "PRIVATE" not in repo.sessions()[0]["warning"]
