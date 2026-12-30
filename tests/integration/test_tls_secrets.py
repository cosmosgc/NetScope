"""A real, trusted loopback TLS client supplies its own ephemeral session secrets."""

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import ssl
import subprocess
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from netscope.capture.interfaces import list_interfaces
from netscope.capture.manager import CaptureManager
from netscope.services.export import export_artifacts


def make_test_certificate(folder: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "NetScope synthetic loopback")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.DNSName("localhost"),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "synthetic-cert.pem", folder / "ephemeral-private-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.mark.skipif(
    os.environ.get("NETSCOPE_TEST_TLS") != "1",
    reason="Captura TLS loopback opt-in: NETSCOPE_TEST_TLS=1",
)
@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_real_tls_keylog_reconstruction_scope_privacy_and_export(
    repo,
    settings,
    fixtures,
    tshark,
    tmp_path,
    version,
):
    playwright_api = pytest.importorskip("playwright.sync_api")
    interface = next(
        (line.split(".", 1)[0] for line in list_interfaces(tshark) if "loopback" in line.lower()),
        None,
    )
    if not interface:
        pytest.skip("Interface de captura loopback ausente")
    cert_path, private_key = make_test_certificate(tmp_path)
    keylog = tmp_path / "voluntary-ephemeral-session-secrets.keys"
    png = (fixtures / "sample.png").read_bytes()
    body = json.dumps(
        {
            "message": "TLS synthetic segmented response",
            "token": "TLS-BODY-SECRET",
            "nested": {"password": "TLS-PASSWORD-SECRET"},
        }
    ).encode()
    outside_hits = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def do_GET(self):
            image = self.path == "/sample.png"
            payload = png if image else body
            self.send_response(200)
            self.send_header("Content-Type", "image/png" if image else "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Set-Cookie", "session=TLS-SETCOOKIE-SECRET")
            self.end_headers()
            for offset in range(0, len(payload), 23):
                self.wfile.write(payload[offset : offset + 23])
                self.wfile.flush()

    class OutsideHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            outside_hits.append(True)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OUTSIDE-TLS-SCOPE")

    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.minimum_version = server_context.maximum_version = version
    server_context.set_alpn_protocols(["http/1.1"])
    server_context.load_cert_chain(cert_path, private_key)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    outside = ThreadingHTTPServer(("127.0.0.1", 0), OutsideHandler)
    servers = [server, outside]
    threads = [Thread(target=item.serve_forever, daemon=True) for item in servers]
    for thread in threads:
        thread.start()
    certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    capture = tmp_path / f"authorized-{version.name}.pcapng"
    process = subprocess.Popen(
        [
            tshark,
            "-n",
            "-q",
            "-i",
            interface,
            "-f",
            f"host 127.0.0.1 and tcp port {server.server_port}",
            "-a",
            "duration:4",
            "-w",
            str(capture),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        with playwright_api.sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True,
                args=[
                    f"--ssl-key-log-file={keylog}",
                    # Trust exception applies only to this ephemeral certificate's public key.
                    f"--ignore-certificate-errors-spki-list={pin}",
                ],
            )
            try:
                origin = f"https://127.0.0.1:{server.server_port}"
                # Fresh contexts ensure full handshakes also after Npcap initializes.
                while process.poll() is None:
                    context = browser.new_context(
                        service_workers="block",
                        extra_http_headers={
                            "Authorization": "Bearer TLS-AUTH-SECRET",
                            "Cookie": "session=TLS-COOKIE-SECRET",
                        },
                    )
                    context.route(
                        "**/*",
                        lambda route: (
                            route.continue_()
                            if route.request.url.startswith(origin + "/")
                            else route.abort()
                        ),
                    )
                    try:
                        page = context.new_page()
                        response = page.goto(
                            origin + "/messages?token=TLS-URL-SECRET", timeout=5000
                        )
                        assert (
                            response is not None
                            and response.status == 200
                            and response.body() == body
                        )
                        received_png = page.evaluate(
                            "async () => Array.from(new Uint8Array(await (await fetch('/sample.png')).arrayBuffer()))"
                        )
                        assert bytes(received_png) == png
                    finally:
                        context.close()
                    other = http.client.HTTPConnection("127.0.0.1", outside.server_port, timeout=3)
                    try:
                        other.request("GET", "/outside")
                        assert other.getresponse().read() == b"OUTSIDE-TLS-SCOPE"
                    finally:
                        other.close()
                    try:
                        process.wait(timeout=0.15)
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                browser.close()
        assert process.returncode == 0
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
        for item in servers:
            item.shutdown()
            item.server_close()
        for thread in threads:
            thread.join(timeout=5)
    assert outside_hits and b"OUTSIDE-TLS-SCOPE" not in capture.read_bytes()
    assert keylog.is_file() and keylog.stat().st_size > 100

    without_keys = CaptureManager(settings, repo).import_file(capture, store_content=True)
    encrypted = repo.events(without_keys, limit=1000)
    assert any(row["status"] == "encrypted" for row in encrypted)
    assert not any(row["artifact_id"] for row in encrypted)

    sid = CaptureManager(settings, repo).import_file(capture, store_content=True, keylog=keylog)
    rows = repo.events(sid, limit=1000)
    assert rows
    endpoint = f"[127.0.0.1]:{server.server_port}"
    assert all(endpoint in {row["source"], row["destination"]} for row in rows)
    messages = [
        row for row in rows if row["content_type"] == "application/json" and row["artifact_id"]
    ]
    images = [row for row in rows if row["content_type"] == "image/png" and row["artifact_id"]]
    assert messages and images, "Segredos compatíveis devem reconstruir JSON e PNG no TShark real"
    for row in messages:
        _, data = repo.artifact(row["artifact_id"])
        assert json.loads(data) == {
            "message": "TLS synthetic segmented response",
            "token": "[REDACTED]",
            "nested": {"password": "[REDACTED]"},
        }
    metadata, data = repo.artifact(images[0]["artifact_id"])
    assert data == png and metadata["sha256"] == hashlib.sha256(png).hexdigest()
    destination = tmp_path / "explicit-export"
    selected = [messages[0]["artifact_id"], images[0]["artifact_id"]]
    assert len(export_artifacts(repo, selected, destination)) == 2

    # Include the session secrets themselves, filenames, private key and application secrets.
    forbidden = [
        b"TLS-BODY-SECRET",
        b"TLS-PASSWORD-SECRET",
        b"TLS-URL-SECRET",
        b"TLS-AUTH-SECRET",
        b"TLS-COOKIE-SECRET",
        b"TLS-SETCOOKIE-SECRET",
        keylog.name.encode(),
        private_key.name.encode(),
        b"-----BEGIN PRIVATE KEY-----",
    ]
    forbidden += [
        line.split()[-1].encode()
        for line in keylog.read_text().splitlines()
        if line and not line.startswith("#")
    ]
    for folder in (settings.app.data_dir, destination):
        for path in folder.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                assert all(secret not in content for secret in forbidden), (
                    "Material sensível persistido indevidamente",
                    path.name,
                )
    assert json.loads(next(destination.glob("manifest-*.json")).read_text())[0]["id"] in selected
