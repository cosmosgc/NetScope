from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class CaptureScope(BaseModel):
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: Literal["tcp", "udp", "icmp"] = "tcp"
    all_traffic: bool = False

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ip_address(value))

    @model_validator(mode="after")
    def validate_scope(self) -> "CaptureScope":
        if self.all_traffic:
            if self.host is not None or self.port is not None or self.protocol != "tcp":
                raise ValueError("Captura total não aceita host ou porta.")
        elif self.host is None or (self.port is None and self.protocol != "icmp"):
            raise ValueError("Host e porta são obrigatórios para TCP/UDP.")
        return self

    @classmethod
    def all(cls) -> "CaptureScope":
        return cls(all_traffic=True)

    def bpf(self) -> str:
        if self.all_traffic:
            return ""
        return f"host {self.host} and {self.protocol}" + (
            f" port {self.port}" if self.protocol in {"tcp", "udp"} else ""
        )

    def contains(self, source: str, destination: str) -> bool:
        if self.all_traffic:
            return True
        if self.protocol == "icmp":
            return source.startswith(f"[{self.host}]:") or destination.startswith(f"[{self.host}]:")
        endpoint = f"[{self.host}]:{self.port}"
        return source == endpoint or destination == endpoint

    def session_scope(self) -> str:
        return self.bpf() or "all"

    def display_name(self) -> str:
        if self.all_traffic:
            return "Todos os pacotes visíveis"
        return f"{self.host}:{self.port}" if self.port else f"{self.host} ({self.protocol})"
