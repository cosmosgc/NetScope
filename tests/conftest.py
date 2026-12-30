import importlib.util
import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from netscope.config import Settings
from netscope.storage.repository import Repository


@pytest.fixture
def settings(tmp_path):
    result = Settings()
    result.app.data_dir = tmp_path / "data"
    return result


@pytest.fixture
def repo(settings):
    repository = Repository(settings)
    yield repository
    repository.close()


@pytest.fixture(scope="session")
def fixtures(tmp_path_factory):
    path = Path(__file__).resolve().parents[1] / "examples/generate_fixtures.py"
    spec = importlib.util.spec_from_file_location("generate_fixtures", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    destination = tmp_path_factory.mktemp("synthetic")
    module.generate(destination)
    return destination


@pytest.fixture
def tshark():
    from netscope.capture.interfaces import find_tshark

    try:
        return find_tshark()
    except RuntimeError:
        pytest.skip("TShark externo não instalado")
