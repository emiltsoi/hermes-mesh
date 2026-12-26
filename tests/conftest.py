import os
import shutil
import sys
import tempfile

import pytest

# Make the lightweight gateway stubs available for tests so hermes-mesh tests
# can run without the full hermes-agent core checkout.
_STUBS_DIR = os.path.join(os.path.dirname(__file__), "stubs")
if _STUBS_DIR not in sys.path:
    sys.path.append(_STUBS_DIR)


@pytest.fixture(autouse=True)
def _temp_hermes_home(monkeypatch):
    """Use fresh HERMES_HOME and mesh vault roots for every test."""
    tmp = tempfile.mkdtemp()
    monkeypatch.setenv("HERMES_HOME", tmp)
    monkeypatch.setenv("MESH_VAULT_PATH", os.path.join(tmp, "fleet"))
    yield
    shutil.rmtree(tmp, ignore_errors=True)
