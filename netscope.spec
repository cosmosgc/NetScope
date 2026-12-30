# Build: uv run pyinstaller netscope.spec
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

a = Analysis(
    ["desktop_entry.py"], pathex=["src"],
    # Alembic discovers revisions from physical .py files, not the PYZ archive.
    datas=collect_data_files(
        "netscope", includes=["storage/migrations/**"], include_py_files=True,
    ),
    hiddenimports=collect_submodules("netscope") + ["sqlalchemy.dialects.sqlite"],
    excludes=["PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "pytest", "scapy"],
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="NetScope", console=False)
coll = COLLECT(exe, a.binaries, a.datas, name="NetScope")
