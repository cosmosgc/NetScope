import subprocess

import pytest

from netscope.capture.interfaces import list_interfaces


def test_list_interfaces_converts_tshark_timeout_to_user_error(monkeypatch):
    def timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(["tshark", "-D"], 15)

    monkeypatch.setattr(subprocess, "run", timeout)

    with pytest.raises(RuntimeError, match="mais de 15 segundos"):
        list_interfaces("tshark")


def test_list_interfaces_converts_tshark_start_error_to_user_error(monkeypatch):
    def missing(*_args, **_kwargs):
        raise OSError("arquivo ausente")

    monkeypatch.setattr(subprocess, "run", missing)

    with pytest.raises(RuntimeError, match="iniciar o TShark"):
        list_interfaces("tshark")


def test_list_interfaces_rejects_nonzero_exit(monkeypatch):
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess(
            ["tshark", "-D"], 1, stdout="", stderr="Npcap ausente"
        ),
    )

    with pytest.raises(RuntimeError, match="listar interfaces"):
        list_interfaces("tshark")


def test_list_interfaces_returns_tshark_lines(monkeypatch):
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess(
            ["tshark", "-D"], 0, stdout="1. Loopback\n2. Ethernet\n", stderr=""
        ),
    )

    assert list_interfaces("tshark") == ["1. Loopback", "2. Ethernet"]
