import time
from io import BytesIO

from PIL import Image

from netscope.protocols.base import TrafficEvent
from netscope.storage.repository import Repository


def create_image_test_session(repository: Repository) -> str:
    """Create clearly labeled local sample artifacts without making network requests."""
    sid = repository.create_session("Teste local de imagens", "synthetic", store_content=True)
    records = []
    formats = [
        ("PNG", "image/png"),
        ("JPEG", "image/jpeg"),
        ("WEBP", "image/webp"),
        ("GIF", "image/gif"),
    ]
    for index, (format_name, mime) in enumerate(formats):
        buffer = BytesIO()
        Image.new("RGB", (96, 64), ["#62d6cb", "#e8b65a", "#9262d6", "#d6627b"][index]).save(
            buffer, format=format_name
        )
        body = buffer.getvalue()
        records.append(
            TrafficEvent(
                flow_id=f"image-test:{format_name.lower()}",
                timestamp=time.time() + index / 1000,
                source="local synthetic fixture",
                destination="NetScope image gallery",
                protocol="TEST",
                direction="response",
                content_type=mime,
                size_bytes=len(body),
                status="complete",
                body=body,
                summary=f"Imagem sintética {format_name} — teste local",
            )
        )
    try:
        repository.append(sid, records)
        repository.finish(sid, "complete")
    except Exception:
        repository.finish(sid, "failed", "Falha ao criar amostras locais.")
        raise
    return sid
