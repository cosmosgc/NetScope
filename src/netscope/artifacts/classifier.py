import json
import warnings
from dataclasses import dataclass
from io import BytesIO

import filetype
from PIL import Image

from netscope.config import ArtifactConfig
from netscope.privacy.redaction import redact_body


@dataclass
class Artifact:
    data: bytes
    mime: str
    width: int | None = None
    height: int | None = None


def classify(body: bytes, mime: str | None, config: ArtifactConfig) -> Artifact | None:
    if len(body) > config.max_object_mb * 1024**2:
        return None
    mime = (mime or "").split(";")[0].strip().lower()
    signature = filetype.guess(body)
    if signature and signature.mime.startswith("image/"):
        mime = signature.mime
    if mime not in config.allowed_mime:
        return None
    if mime in {"image/png", "image/jpeg", "image/webp", "image/gif"}:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(BytesIO(body)) as image:
                    width, height = image.size
                    if width * height > config.max_image_pixels:
                        return None
                    image.verify()
                with Image.open(BytesIO(body)) as image:
                    image.load()
            return Artifact(body, mime, width, height)
        except (
            OSError,
            ValueError,
            SyntaxError,
            Image.DecompressionBombError,
            Image.DecompressionBombWarning,
        ):
            return None
    if mime == "application/json" or mime.endswith("+json"):
        try:
            json.loads(body)
        except (ValueError, UnicodeError, RecursionError):
            return None
    if mime.startswith("text/") or mime == "application/json" or mime.endswith("+json"):
        return Artifact(redact_body(body, mime), mime)
    return None
