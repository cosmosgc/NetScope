from pathlib import Path

MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}


def validate_capture(path: Path, max_mb: int) -> Path:
    path = path.resolve(strict=True)
    if not path.is_file() or path.suffix.lower() not in {".pcap", ".pcapng", ".cap"}:
        raise ValueError("Selecione um arquivo PCAP/PCAPNG local.")
    size = path.stat().st_size
    if size < 24 or size > max_mb * 1024**2:
        raise ValueError(f"Tamanho inválido: limite de {max_mb} MB.")
    with path.open("rb") as stream:
        if stream.read(4) not in MAGICS:
            raise ValueError("Assinatura PCAP/PCAPNG inválida.")
    return path
