from sqlalchemy import ForeignKey, Index, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class CaptureSession(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str]
    source_type: Mapped[str]
    started_at: Mapped[float]
    ended_at: Mapped[float | None]
    scope: Mapped[str]
    status: Mapped[str]
    store_content: Mapped[bool]
    warning: Mapped[str] = mapped_column(default="")


class Flow(Base):
    __tablename__ = "flows"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    session_id: Mapped[str] = mapped_column(
        ForeignKey("sessions.id", ondelete="CASCADE"), index=True
    )
    protocol: Mapped[str]
    source: Mapped[str]
    destination: Mapped[str]
    first_seen: Mapped[float]
    last_seen: Mapped[float]


class Event(Base):
    __tablename__ = "events"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    flow_id: Mapped[str] = mapped_column(ForeignKey("flows.id", ondelete="CASCADE"), index=True)
    timestamp: Mapped[float] = mapped_column(index=True)
    protocol: Mapped[str]
    direction: Mapped[str]
    content_type: Mapped[str | None] = mapped_column(index=True)
    size_bytes: Mapped[int]
    status: Mapped[str]
    summary: Mapped[str] = mapped_column(Text)
    warning: Mapped[str] = mapped_column(Text)
    frame_number: Mapped[int]


class Artifact(Base):
    __tablename__ = "artifacts"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), index=True)
    mime_type: Mapped[str] = mapped_column(index=True)
    sha256: Mapped[str] = mapped_column(index=True)
    relative_path: Mapped[str]
    width: Mapped[int | None]
    height: Mapped[int | None]
    size_bytes: Mapped[int]
    status: Mapped[str]


class Annotation(Base):
    __tablename__ = "annotations"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), index=True)
    note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[float]


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String, primary_key=True)
    value: Mapped[str]


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    session_id: Mapped[str | None] = mapped_column(
        ForeignKey("sessions.id", ondelete="CASCADE"), index=True
    )
    action: Mapped[str]
    timestamp: Mapped[float]
    details: Mapped[str]


Index("ix_events_flow_time", Event.flow_id, Event.timestamp)
