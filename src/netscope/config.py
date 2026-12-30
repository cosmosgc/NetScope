import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AppConfig(StrictModel):
    data_dir: Path = Path("data")
    mode: str = "offline"


class CaptureConfig(StrictModel):
    require_explicit_scope: bool = True
    max_session_seconds: int = Field(default=600, ge=1, le=86400)
    max_capture_mb: int = Field(default=100, ge=1, le=4096)
    tshark_path: Path | None = None


class PrivacyConfig(StrictModel):
    store_raw_packets: bool = False
    store_content: bool = True
    mask_sensitive_fields: bool = True
    retention_days: int = Field(default=7, ge=1, le=3650)
    allow_remote_upload: bool = False


class ArtifactConfig(StrictModel):
    max_object_mb: int = Field(default=10, ge=1, le=100)
    max_image_pixels: int = Field(default=20_000_000, ge=1, le=100_000_000)
    allowed_mime: list[str] = [
        "text/plain",
        "application/json",
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
    ]


class UIConfig(StrictModel):
    refresh_interval_ms: int = Field(default=250, ge=50, le=5000)
    page_size: int = Field(default=200, ge=10, le=1000)


class Settings(StrictModel):
    app: AppConfig = Field(default_factory=AppConfig)
    capture: CaptureConfig = Field(default_factory=CaptureConfig)
    privacy: PrivacyConfig = Field(default_factory=PrivacyConfig)
    artifacts: ArtifactConfig = Field(default_factory=ArtifactConfig)
    ui: UIConfig = Field(default_factory=UIConfig)

    @classmethod
    def load(cls, path: Path | None = None) -> "Settings":
        if path is None:
            return cls()
        with path.open("rb") as stream:
            return cls.model_validate(tomllib.load(stream))
