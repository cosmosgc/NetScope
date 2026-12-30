import time
import uuid
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from threading import RLock

from sqlalchemy import Integer, create_engine, delete, event, func, select
from sqlalchemy.orm import Session

from netscope.artifacts.classifier import classify
from netscope.config import Settings
from netscope.privacy.redaction import redact_text
from netscope.protocols.base import TrafficEvent
from netscope.storage.image_directory import EXTENSIONS, ImageDirectory
from netscope.storage.models import (
    Artifact,
    AuditEvent,
    Base,
    CaptureSession,
    Event,
    Flow,
)
from netscope.storage.object_store import ObjectStore


def uid() -> str:
    return uuid.uuid4().hex


def row_dict(row) -> dict:
    return {column.name: getattr(row, column.name) for column in row.__table__.columns}


class Repository:
    def __init__(self, settings: Settings):
        self.settings = settings
        root = settings.app.data_dir.resolve()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.objects = ObjectStore(root / "objects")
        self.images = ImageDirectory(root / "images")
        self._lock = RLock()
        self.engine = create_engine(
            "sqlite:///" + (root / "netscope.sqlite3").as_posix(),
            connect_args={"check_same_thread": False, "timeout": 30},
        )

        @event.listens_for(self.engine, "connect")
        def configure(connection, _):
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA journal_mode=WAL")

        Base.metadata.create_all(self.engine)
        # The bundled Alembic baseline has the same schema, including a revision marker.
        from alembic.config import Config
        from alembic.migration import MigrationContext
        from alembic.script import ScriptDirectory

        config = Config()
        config.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
        with self.engine.begin() as connection:
            context = MigrationContext.configure(connection)
            if context.get_current_revision() is None:
                context.stamp(ScriptDirectory.from_config(config), "0001")

    def create_session(
        self,
        name: str,
        source: str,
        *,
        store_content: bool | None = None,
        scope: str = "offline",
    ) -> str:
        if store_content is None:
            store_content = self.settings.privacy.store_content
        sid = uid()
        with self._lock, Session(self.engine) as db, db.begin():
            db.add(
                CaptureSession(
                    id=sid,
                    name=redact_text(name)[:200],
                    source_type=source,
                    started_at=time.time(),
                    scope=scope,
                    status="running",
                    store_content=store_content,
                )
            )
            db.flush()
            db.add(
                AuditEvent(
                    id=uid(),
                    session_id=sid,
                    action="start",
                    timestamp=time.time(),
                    details=f"store_content={store_content}",
                )
            )
        return sid

    def finish(self, sid: str, status: str, warning: str = "") -> None:
        with self._lock, Session(self.engine) as db, db.begin():
            item = db.get(CaptureSession, sid)
            if item:
                item.status, item.ended_at, item.warning = status, time.time(), warning
                db.add(
                    AuditEvent(
                        id=uid(),
                        session_id=sid,
                        action=status,
                        timestamp=time.time(),
                        details=warning,
                    )
                )

    def append(self, sid: str, records: list[TrafficEvent]) -> int:
        with self._lock, Session(self.engine) as db, db.begin():
            capture = db.get(CaptureSession, sid)
            if not capture or capture.status != "running":
                raise ValueError("Sessão não está ativa.")
            for record in records:
                flow_id = f"{sid}:{record.flow_id}"
                flow = db.get(Flow, flow_id)
                if flow is None:
                    flow = Flow(
                        id=flow_id,
                        session_id=sid,
                        protocol=record.protocol,
                        source=redact_text(record.source),
                        destination=redact_text(record.destination),
                        first_seen=record.timestamp,
                        last_seen=record.timestamp,
                    )
                    db.add(flow)
                    db.flush()
                else:
                    flow.first_seen = min(flow.first_seen, record.timestamp)
                    flow.last_seen = max(flow.last_seen, record.timestamp)
                    if record.protocol not in {"TCP", "UDP"}:
                        flow.protocol = record.protocol
                data = asdict(record)
                for key in ("body", "source", "destination"):
                    data.pop(key)
                data["flow_id"] = flow_id
                data["summary"] = redact_text(record.summary)[:4096]
                data["warning"] = redact_text(record.warning)[:1024]
                item = Event(id=uid(), **data)
                db.add(item)
                if (
                    record.body is not None
                    and record.status == "complete"
                    and capture.store_content
                ):
                    artifact = classify(record.body, record.content_type, self.settings.artifacts)
                    if artifact:
                        digest, relative = self.objects.put(artifact.data)
                        if artifact.mime in EXTENSIONS:
                            self.images.put(digest, artifact.mime, artifact.data)
                        db.flush()
                        db.add(
                            Artifact(
                                id=uid(),
                                event_id=item.id,
                                mime_type=artifact.mime,
                                sha256=digest,
                                relative_path=relative,
                                width=artifact.width,
                                height=artifact.height,
                                size_bytes=len(artifact.data),
                                status="complete",
                            )
                        )
                    else:
                        item.warning = "Objeto inválido, tipo não permitido ou limite excedido."
                        if (record.content_type or "").startswith("image/"):
                            item.status = "partial"
            return len(records)

    def sessions(self) -> list[dict]:
        with Session(self.engine) as db:
            return [
                row_dict(row)
                for row in db.scalars(
                    select(CaptureSession).order_by(CaptureSession.started_at.desc())
                )
            ]

    def event_query(
        self,
        sid: str,
        *,
        query: str = "",
        category: str = "",
        offset: int = 0,
        limit: int = 200,
        after: float | None = None,
        before: float | None = None,
    ):
        statement = (
            select(Event, Flow.source, Flow.destination, Artifact.id.label("artifact_id"))
            .join(Flow)
            .outerjoin(Artifact, Artifact.event_id == Event.id)
            .where(Flow.session_id == sid)
        )
        if query:
            term = "%" + query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            statement = statement.where(
                Event.protocol.ilike(term, escape="\\")
                | Event.content_type.ilike(term, escape="\\")
                | Event.summary.ilike(term, escape="\\")
                | Flow.source.ilike(term, escape="\\")
                | Flow.destination.ilike(term, escape="\\")
            )
        if category == "images":
            statement = statement.where(Artifact.mime_type.like("image/%"))
        elif category == "messages":
            statement = statement.where(
                Event.content_type.like("text/%") | Event.content_type.like("%json%")
            )
        if after is not None:
            statement = statement.where(Event.timestamp >= after)
        if before is not None:
            statement = statement.where(Event.timestamp <= before)
        return statement

    def event_count(self, sid: str, **filters) -> int:
        statement = self.event_query(sid, **filters)
        with Session(self.engine) as db:
            return db.scalar(select(func.count()).select_from(statement.subquery())) or 0

    def event_position(self, sid: str, event_id: str, **filters) -> int | None:
        with Session(self.engine) as db:
            timestamp = db.scalar(
                select(Event.timestamp)
                .join(Flow)
                .where(Event.id == event_id, Flow.session_id == sid)
            )
            if timestamp is None:
                return None
            statement = self.event_query(sid, **filters).where(
                (Event.timestamp > timestamp)
                | ((Event.timestamp == timestamp) & (Event.id > event_id))
            )
            return db.scalar(select(func.count()).select_from(statement.subquery())) or 0

    def events(self, sid: str, *, offset: int = 0, limit: int = 200, **filters) -> list[dict]:
        statement = self.event_query(sid, **filters)
        with Session(self.engine) as db:
            return [
                {**row_dict(row[0]), "source": row[1], "destination": row[2], "artifact_id": row[3]}
                for row in db.execute(
                    statement.order_by(Event.timestamp.desc(), Event.id.desc())
                    .offset(max(0, offset))
                    .limit(min(max(limit, 1), 1000))
                )
            ]

    def byte_rates(self, sid: str, seconds: int = 120) -> list[tuple[int, int]]:
        """Latest event-time seconds, including idle buckets; not wire throughput."""
        with Session(self.engine) as db:
            end = db.scalar(
                select(func.max(Event.timestamp)).join(Flow).where(Flow.session_id == sid)
            )
            if end is None:
                return []
            last = int(end)
            first = last - seconds + 1
            bucket = Event.timestamp.cast(Integer)
            values: dict[int, int] = dict(
                db.execute(
                    select(bucket, func.sum(Event.size_bytes))
                    .join(Flow)
                    .where(Flow.session_id == sid, Event.timestamp >= first)
                    .group_by(bucket)
                ).all()
            )
            return [(second, values.get(second, 0)) for second in range(first, last + 1)]

    def flows(self, sid: str) -> list[dict]:
        with Session(self.engine) as db:
            return [
                row_dict(row)
                for row in db.scalars(select(Flow).where(Flow.session_id == sid).limit(1000))
            ]

    def artifact(self, artifact_id: str) -> tuple[dict, bytes]:
        with Session(self.engine) as db:
            artifact = db.get(Artifact, artifact_id)
            if not artifact:
                raise ValueError("Artefato não encontrado.")
            return row_dict(artifact), self.objects.read(artifact.relative_path, artifact.sha256)

    def statistics(self, sid: str) -> dict:
        with Session(self.engine) as db:
            groups = db.execute(
                select(Event.protocol, Event.status, func.count(), func.sum(Event.size_bytes))
                .join(Flow)
                .where(Flow.session_id == sid)
                .group_by(Event.protocol, Event.status)
            ).all()
            minutes = db.execute(
                select(
                    (Event.timestamp / 60).cast(Integer).label("minute"),
                    func.sum(Event.size_bytes),
                )
                .join(Flow)
                .where(Flow.session_id == sid)
                .group_by("minute")
                .order_by("minute")
            ).all()
            images = db.scalar(
                select(func.count())
                .select_from(Artifact)
                .join(Event)
                .join(Flow)
                .where(Flow.session_id == sid, Artifact.mime_type.like("image/%"))
            )
        protocols: Counter = Counter()
        statuses: Counter = Counter()
        total_bytes = 0
        for protocol, status, count, size in groups:
            protocols[protocol] += count
            statuses[status] += count
            total_bytes += size
        return dict(
            events=sum(protocols.values()),
            bytes=total_bytes,
            images=images,
            protocols=dict(protocols),
            statuses=dict(statuses),
            bytes_per_minute={str(minute * 60): size for minute, size in minutes},
        )

    def delete_session(self, sid: str) -> None:
        with self._lock:
            with Session(self.engine) as db, db.begin():
                capture = db.get(CaptureSession, sid)
                if capture and capture.status == "running":
                    raise ValueError("Pare a sessão antes de excluí-la.")
                db.execute(delete(CaptureSession).where(CaptureSession.id == sid))
                db.add(
                    AuditEvent(
                        id=uid(),
                        session_id=None,
                        action="delete",
                        timestamp=time.time(),
                        details=sid,
                    )
                )
            self.collect_garbage()

    def collect_garbage(self) -> int:
        with self._lock, Session(self.engine) as db:
            referenced = set(db.scalars(select(Artifact.relative_path)))
            image_names = {
                digest + EXTENSIONS[mime]
                for digest, mime in db.execute(select(Artifact.sha256, Artifact.mime_type))
                if mime in EXTENSIONS
            }
            self.images.collect(image_names)
            removed = 0
            for path in self.objects.root.glob("*/*"):
                if (
                    path.is_file()
                    and path.relative_to(self.objects.root).as_posix() not in referenced
                ):
                    path.unlink()
                    removed += 1
            return removed

    def expire(self) -> int:
        cutoff = time.time() - self.settings.privacy.retention_days * 86400
        expired = [
            row["id"]
            for row in self.sessions()
            if row["started_at"] < cutoff and row["status"] != "running"
        ]
        for sid in expired:
            self.delete_session(sid)
        return len(expired)

    def close(self) -> None:
        self.engine.dispose()
