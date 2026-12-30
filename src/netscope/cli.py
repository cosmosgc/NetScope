import json
from pathlib import Path
from typing import Annotated, Literal

import typer

from netscope.capture.interfaces import find_tshark, list_interfaces
from netscope.capture.manager import CaptureManager
from netscope.capture.scope import CaptureScope
from netscope.config import Settings
from netscope.services.export import export_artifacts
from netscope.storage.repository import Repository

app = typer.Typer(help="NetScope — inspetor local de tráfego autorizado.", no_args_is_help=True)
settings = Settings()


@app.callback()
def main(config: Annotated[Path | None, typer.Option(help="Perfil TOML local.")] = None):
    global settings
    try:
        settings = Settings.load(config)
    except (ValueError, OSError):
        raise typer.BadParameter("Não foi possível ler/validar o perfil TOML.") from None


def repository() -> Repository:
    repo = Repository(settings)
    repo.expire()
    return repo


def output(value):
    typer.echo(json.dumps(value, indent=2, ensure_ascii=False))


def fail(exc: Exception):
    # Do not print raw parser/driver exception strings (possibly containing traffic).
    typer.echo(
        f"Operação interrompida ({type(exc).__name__}). Verifique entrada e dependências.", err=True
    )
    raise typer.Exit(1)


@app.command()
def doctor():
    """Verificar dependências locais."""
    import platform
    import subprocess

    import PySide6

    output({"python": platform.python_version(), "pyside6": PySide6.__version__})
    try:
        executable = find_tshark(settings.capture.tshark_path)
        result = subprocess.run(
            [executable, "--version"], capture_output=True, text=True, timeout=10
        )
        output({"tshark": executable, "version": result.stdout.splitlines()[0]})
        output({"interfaces": list_interfaces(executable)})
    except RuntimeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None


@app.command()
def import_capture(
    path: Path,
    store_content: Annotated[
        bool | None, typer.Option("--store-content/--no-store-content")
    ] = None,
    keylog: Annotated[
        Path | None, typer.Option(help="Segredos voluntários; não persistidos.")
    ] = None,
):
    """Importar PCAP/PCAPNG local, sem conectar aos destinos."""
    repo = repository()
    manager = CaptureManager(settings, repo)
    try:
        sid = manager.import_file(path, store_content=store_content, keylog=keylog)
        output({"session_id": sid, **repo.statistics(sid)})
    except KeyboardInterrupt:
        manager.cancel()
    except Exception as exc:
        fail(exc)
    finally:
        repo.close()


@app.command()
def sessions():
    repo = repository()
    try:
        output(repo.sessions())
    finally:
        repo.close()


@app.command()
def events(session_id: str, query: str = "", offset: int = 0, limit: int = 200):
    repo = repository()
    try:
        output(repo.events(session_id, query=query, offset=offset, limit=limit))
    finally:
        repo.close()


@app.command()
def stats(session_id: str):
    repo = repository()
    try:
        output(repo.statistics(session_id))
    finally:
        repo.close()


@app.command()
def export(
    artifact_ids: list[str],
    destination: Annotated[Path, typer.Option()] = Path("exportados"),
):
    """Exportar somente os objetos selecionados."""
    repo = repository()
    try:
        output([str(path) for path in export_artifacts(repo, artifact_ids, destination)])
    except Exception as exc:
        fail(exc)
    finally:
        repo.close()


@app.command()
def delete_session(session_id: str):
    repo = repository()
    try:
        repo.delete_session(session_id)
        output({"deleted": session_id})
    except Exception as exc:
        fail(exc)
    finally:
        repo.close()


@app.command()
def cleanup():
    repo = Repository(settings)
    try:
        output(
            {"sessions_removed": repo.expire(), "orphan_objects_removed": repo.collect_garbage()}
        )
    finally:
        repo.close()


@app.command()
def interfaces():
    try:
        output(list_interfaces(find_tshark(settings.capture.tshark_path)))
    except Exception as exc:
        fail(exc)


@app.command()
def capture(
    interface: Annotated[str, typer.Option()],
    host: Annotated[str, typer.Option()],
    port: Annotated[int, typer.Option()],
    protocol: Annotated[Literal["tcp", "udp", "icmp"], typer.Option()] = "tcp",
    store_content: Annotated[
        bool | None, typer.Option("--store-content/--no-store-content")
    ] = None,
):
    """Capturar serviço próprio com IP e porta explícitos."""
    repo = repository()
    manager = CaptureManager(settings, repo)
    try:
        scope = CaptureScope(host=host, port=port, protocol=protocol)
        typer.echo(f"CAPTURA ATIVA — {scope.bpf()}")
        sid = manager.live(interface, scope, store_content=store_content)
        output({"session_id": sid, **repo.statistics(sid)})
    except KeyboardInterrupt:
        manager.cancel()
        if manager.session_id:
            repo.finish(manager.session_id, "cancelled")
    except Exception as exc:
        fail(exc)
    finally:
        repo.close()


@app.command()
def browser(
    url: str,
    store_content: Annotated[
        bool | None, typer.Option("--store-content/--no-store-content")
    ] = None,
):
    """Inspecionar sessão de navegador isolada na origem selecionada."""
    from netscope.capture.browser_adapter import BrowserAdapter

    repo = repository()
    adapter = BrowserAdapter(settings, repo)
    try:
        typer.echo("INSPEÇÃO ATIVA — contexto de navegador isolado")
        output({"session_id": adapter.run(url, store_content=store_content)})
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        fail(exc)
    finally:
        repo.close()


@app.command()
def gui():
    """Abrir interface desktop."""
    from netscope.ui.main_window import launch

    launch(settings)
