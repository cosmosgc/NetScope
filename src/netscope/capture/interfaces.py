import os
import shutil
import subprocess
from pathlib import Path


def find_tshark(configured: Path | None = None) -> str:
    candidates = [
        str(configured) if configured else "",
        shutil.which("tshark") or "",
        str(Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Wireshark/tshark.exe"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())
    raise RuntimeError(
        "TShark ausente. Instale Wireshark com TShark em https://www.wireshark.org/. "
        "Para captura Windows instale Npcap em https://npcap.com/."
    )


def list_interfaces(executable: str) -> list[str]:
    try:
        result = subprocess.run(
            [executable, "-D"],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "O TShark demorou mais de 15 segundos para listar as interfaces. "
            "Verifique se o Npcap está instalado e se o TShark não está travado; "
            "depois tente novamente."
        ) from exc
    except OSError as exc:
        raise RuntimeError(
            "Não foi possível iniciar o TShark para listar interfaces. "
            "Verifique o caminho configurado e a instalação do Wireshark/Npcap."
        ) from exc
    if result.returncode:
        raise RuntimeError("Não foi possível listar interfaces. Verifique Npcap e permissões.")
    return result.stdout.splitlines()
