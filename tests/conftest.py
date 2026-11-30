"""Pytest configuration - install stubs before any test module imports shared.tools.*"""
import pathlib
import sys

import pytest

TESTS_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))

from run_tests import install_stubs  # noqa: E402  pylint: disable=C0413

install_stubs()


@pytest.fixture(scope="session")
def plugin_root() -> pathlib.Path:
    """Absolute path to the shared plugin root."""
    return TESTS_DIR.parent


def pytest_collection_modifyitems(items):
    for item in items:
        if '/unit/' in str(item.fspath):
            item.add_marker(pytest.mark.unit)


@pytest.fixture(autouse=True)
def _reset_secrets_read_cache():
    """The database engine's read cache is process-wide; isolate each test from the previous one."""
    database = sys.modules.get("shared.tools.secret_engines.database")
    if database is not None:
        database._read_cache.clear()  # pylint: disable=W0212
        database._write_epochs.clear()  # pylint: disable=W0212
    yield
