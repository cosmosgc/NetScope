"""Bounded state for application messages; wire decoding remains in TShark."""

from collections import OrderedDict
from dataclasses import dataclass, field, replace

from netscope.protocols.base import TrafficEvent


@dataclass
class Message:
    event: TrafficEvent
    body: bytearray = field(default_factory=bytearray)
    headers_seen: bool = False
    headers_complete: bool = False
    end_seen: bool = False
    expected: int | None = None
    encoding: str = ""
    opcode: int = 0
    fragments: int = 0
    wire_size: int = 0
    invalid: str = ""


class MessagePool:
    def __init__(self, max_body: int, max_states: int = 1024):
        self.max_body = max_body
        self.max_states = max_states
        self.max_buffer = max_body * 4
        self.states: OrderedDict[tuple[str, str], Message] = OrderedDict()

    def trim(self) -> list[TrafficEvent]:
        events = []
        while (
            len(self.states) > self.max_states
            or sum(len(item.body) for item in self.states.values()) > self.max_buffer
        ):
            _, state = self.states.popitem(last=False)
            events.append(self.partial(state, "Limite de remontagens simultâneas atingido."))
        return events

    def append(self, state: Message, data: bytes, *, replace_body: bool = False):
        size = len(data) + (0 if replace_body else len(state.body))
        if size > self.max_body:
            state.invalid = "Objeto excede o limite de tamanho."
            state.body.clear()
        elif not state.invalid:
            if replace_body:
                state.body.clear()
            state.body.extend(data)

    @staticmethod
    def partial(state: Message, reason: str) -> TrafficEvent:
        return replace(
            state.event,
            body=None,
            size_bytes=len(state.body),
            status="partial",
            warning=state.invalid or reason,
        )

    def finish(self) -> list[TrafficEvent]:
        result = [
            self.partial(state, "Captura terminou antes do fim da mensagem.")
            for state in self.states.values()
        ]
        self.states.clear()
        return result
