from collections.abc import Callable, Iterable
from queue import Full, Queue
from threading import Event, Thread

from netscope.protocols.base import TrafficEvent


class BufferedSource:
    """Bounded handoff so batch deadlines remain active while a source is idle."""

    def __init__(self, events: Iterable[TrafficEvent], cancel: Callable[[], None]):
        self.events = events
        self.cancel = cancel
        self.stopped = Event()
        self.queue: Queue[TrafficEvent | BaseException | None] = Queue(maxsize=32)
        self.thread = Thread(target=self.produce, name="NetScope source", daemon=True)

    def put(self, item: TrafficEvent | BaseException | None):
        while not self.stopped.is_set():
            try:
                self.queue.put(item, timeout=0.05)
                return
            except Full:
                continue

    def produce(self):
        try:
            try:
                for record in self.events:
                    if self.stopped.is_set():
                        break
                    self.put(record)
            finally:
                close = getattr(self.events, "close", None)
                if close:
                    close()
        except BaseException as exc:
            self.put(exc)
        else:
            self.put(None)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, _kind, _value, _traceback):
        self.stopped.set()
        if self.thread.is_alive():
            self.cancel()
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                raise RuntimeError("A fonte não encerrou dentro do prazo.")
