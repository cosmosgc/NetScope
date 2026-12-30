import hashlib
import os
import re
import tempfile
from pathlib import Path


class ObjectStore:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def path(self, relative: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{2}/[0-9a-f]{64}", relative):
            raise ValueError("Caminho interno inválido.")
        path = (self.root / relative).resolve()
        if not path.is_relative_to(self.root):
            raise ValueError("Objeto fora do armazenamento.")
        return path

    def put(self, data: bytes) -> tuple[str, str]:
        digest = hashlib.sha256(data).hexdigest()
        relative = f"{digest[:2]}/{digest}"
        path = self.path(relative)
        path.parent.mkdir(exist_ok=True, mode=0o700)
        if not path.exists():
            fd, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(name, path)
            finally:
                Path(name).unlink(missing_ok=True)
        return digest, relative

    def read(self, relative: str, digest: str) -> bytes:
        data = self.path(relative).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Objeto corrompido: SHA-256 divergente.")
        return data
