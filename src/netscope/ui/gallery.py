from collections import OrderedDict
from io import BytesIO
from threading import Event, Lock

from PIL import Image
from PySide6.QtCore import QThread, Signal

from netscope.storage.repository import Repository


class ThumbnailCache:
    """Cache de PNGs, limitado a 16 MiB; compartilhado pelos workers da galeria."""

    def __init__(self):
        self.data: OrderedDict[str, bytes] = OrderedDict()
        self.size = 0
        self.lock = Lock()

    def get(self, key: str) -> bytes | None:
        with self.lock:
            value = self.data.get(key)
            if value is not None:
                self.data.move_to_end(key)
            return value

    def put(self, key: str, value: bytes):
        with self.lock:
            old = self.data.pop(key, b"")
            self.size += len(value) - len(old)
            self.data[key] = value
            while self.size > 16 * 1024**2:
                _, removed = self.data.popitem(last=False)
                self.size -= len(removed)


class ThumbnailWorker(QThread):
    ready = Signal(int, str, bytes, object)

    def __init__(self, repo: Repository, rows: list[dict], cache: ThumbnailCache, generation: int):
        super().__init__()
        self.repo, self.rows, self.cache, self.generation = repo, rows, cache, generation
        self.cancelled = Event()

    def run(self):
        for row in self.rows:
            if self.cancelled.is_set():
                return
            try:
                metadata, data = self.repo.artifact(row["artifact_id"])
                thumbnail = self.cache.get(metadata["sha256"])
                if thumbnail is None:
                    with Image.open(BytesIO(data)) as image:
                        image.thumbnail((150, 120))
                        buffer = BytesIO()
                        image.convert("RGBA").save(buffer, "PNG")
                    thumbnail = buffer.getvalue()
                    self.cache.put(metadata["sha256"], thumbnail)
                self.ready.emit(self.generation, row["id"], thumbnail, metadata)
            except (OSError, ValueError):
                # A session may have been deleted while a page was loading.
                continue
