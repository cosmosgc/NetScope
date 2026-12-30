import json
import os
import tempfile
import uuid
from pathlib import Path

from netscope.storage.repository import Repository

EXTENSIONS = {
    "application/json": ".json",
    "text/plain": ".txt",
    "text/html": ".txt",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/webp": ".webp",
    "image/gif": ".gif",
}


def export_artifacts(repository: Repository, ids: list[str], destination: Path) -> list[Path]:
    if not ids:
        raise ValueError("Selecione ao menos um objeto para exportar.")
    destination = destination.resolve()
    if destination.is_relative_to(repository.settings.app.data_dir.resolve()):
        raise ValueError("Exporte para uma pasta fora do armazenamento interno.")
    # Validate the whole selection before writing anything.
    objects = []
    for identifier in dict.fromkeys(ids):
        metadata, _data = repository.artifact(identifier)
        objects.append(metadata)
    destination.mkdir(parents=True, exist_ok=True)
    exported: list[Path] = []
    manifest = []
    for metadata in objects:
        _, data = repository.artifact(metadata["id"])
        name = metadata["id"] + EXTENSIONS.get(metadata["mime_type"], ".bin")
        target = destination / name
        fd, tmp = tempfile.mkstemp(dir=destination)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
            os.replace(tmp, target)
        finally:
            Path(tmp).unlink(missing_ok=True)
        exported.append(target)
        manifest.append({key: value for key, value in metadata.items() if key != "relative_path"})
    manifest_path = destination / ("manifest-" + uuid.uuid4().hex + ".json")
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return exported
