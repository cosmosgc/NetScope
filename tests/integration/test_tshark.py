import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from netscope.capture.manager import CaptureManager
from netscope.capture.tshark_adapter import TSharkAdapter


@pytest.mark.parametrize("filename", ["http.pcap", "http.pcapng"])
def test_real_segmented_retransmitted_http(repo, settings, fixtures, tshark, filename):
    sid = CaptureManager(settings, repo).import_file(fixtures / filename, store_content=True)
    rows = repo.events(sid)
    assert len(rows) == 31
    bodies = [repo.artifact(row["artifact_id"]) for row in rows if row["artifact_id"]]
    assert len(bodies) == 2
    png = next(
        (metadata, data) for metadata, data in bodies if metadata["mime_type"] == "image/png"
    )
    expected = json.loads((fixtures / "manifest.json").read_text())["png_sha256"]
    assert hashlib.sha256(png[1]).hexdigest() == expected
    assert png[0]["width"] == 32 and png[0]["height"] == 24
    message = next(data for metadata, data in bodies if metadata["mime_type"] == "application/json")
    assert "Mensagem sintética segmentada" in message.decode()
    assert b"SYNTHETIC-SECRET" not in message
    assert b"SYNTHETIC-PASSWORD" not in message
    assert all("SYNTHETIC-URL-TOKEN" not in row["summary"] for row in rows)
    assert repo.statistics(sid)["images"] == 1


@pytest.mark.parametrize("filename", ["chunked.pcap", "gzip.pcap"])
def test_transfer_encodings(repo, settings, fixtures, tshark, filename):
    sid = CaptureManager(settings, repo).import_file(fixtures / filename, store_content=True)
    artifacts = [row for row in repo.events(sid) if row["artifact_id"]]
    assert len(artifacts) == 1
    _, data = repo.artifact(artifacts[0]["artifact_id"])
    assert json.loads(data)["token"] == "[REDACTED]"


def test_truncated_image_and_tls_metadata(repo, settings, fixtures, tshark):
    sid = CaptureManager(settings, repo).import_file(fixtures / "partial.pcap", store_content=True)
    assert repo.statistics(sid)["images"] == 0
    assert repo.statistics(sid)["statuses"]["partial"] >= 1
    assert all(not row["artifact_id"] for row in repo.events(sid))
    tls = CaptureManager(settings, repo).import_file(fixtures / "tls.pcap", store_content=True)
    rows = repo.events(tls)
    assert rows[0]["status"] == "encrypted"
    assert rows[0]["summary"] == "Conteúdo criptografado"
    assert rows[0]["artifact_id"] is None


def test_real_process_cancellation(settings, fixtures, tshark):
    adapter = TSharkAdapter(settings)
    stream = adapter.events(fixtures / "http.pcap")
    next(stream)
    process = adapter._process
    assert process is not None
    adapter.cancel()
    stream.close()
    assert process.poll() is not None
    assert adapter._process is None


def test_truncated_capture_fails_without_raw_diagnostics(
    repo, settings, fixtures, tshark, tmp_path
):
    path = tmp_path / "broken.pcap"
    data = (fixtures / "http.pcap").read_bytes()
    path.write_bytes(data[:-10])
    with pytest.raises(RuntimeError):
        CaptureManager(settings, repo).import_file(path)
    assert repo.sessions()[0]["status"] == "failed"


@pytest.mark.parametrize("store_content", [True, False])
def test_cli_offline(tmp_path, fixtures, tshark, store_content):
    import sys

    config = tmp_path / "config.toml"
    config.write_text(f'[app]\ndata_dir = "{(tmp_path / "cli-data").as_posix()}"\n')
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "netscope",
            "--config",
            str(config),
            "import-capture",
            str(fixtures / "http.pcap"),
            *([] if store_content else ["--no-store-content"]),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert json.loads(result.stdout)["events"] == 31
    assert json.loads(result.stdout)["images"] == (1 if store_content else 0)
    assert bool(list((Path(tmp_path) / "cli-data/objects").glob("*/*"))) == store_content
    assert len(list((Path(tmp_path) / "cli-data/images").glob("*.png"))) == (
        1 if store_content else 0
    )
