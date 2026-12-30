import os
import re
import tempfile
from pathlib import Path

EXTENSIONS = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/webp": ".webp",
    "image/gif": ".gif",
}


class ImageDirectory:
    """Readable copies of validated artifacts, named by their content hash."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def put(self, digest: str, mime: str, data: bytes) -> None:
        destination = self.root / (digest + EXTENSIONS[mime])
        if destination.is_file() and destination.read_bytes() == data:
            return
        fd, name = tempfile.mkstemp(dir=self.root, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, destination)
        finally:
            Path(name).unlink(missing_ok=True)

    def collect(self, referenced: set[str]) -> None:
        for path in self.root.iterdir():
            if (
                re.fullmatch(r"[0-9a-f]{64}\.(png|jpg|webp|gif)", path.name)
                and path.name not in referenced
                and path.is_file()
            ):
                path.unlink()
