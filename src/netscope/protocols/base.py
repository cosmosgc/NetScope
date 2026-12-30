from dataclasses import dataclass
from typing import Literal

Status = Literal["complete", "partial", "encrypted", "unsupported"]
Direction = Literal["request", "response", "unknown"]


@dataclass(frozen=True)
class TrafficEvent:
    flow_id: str
    timestamp: float
    source: str
    destination: str
    protocol: str
    direction: Direction = "unknown"
    content_type: str | None = None
    size_bytes: int = 0
    status: Status = "unsupported"
    body: bytes | None = None
    summary: str = ""
    frame_number: int = 0
    warning: str = ""
