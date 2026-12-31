"""Configure test path to find project root modules."""
import sys
import os

# Add project root to Python path so tests can import root-level modules
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_network_answers():
    """No test may see an answer netquery kept from another test's fake."""
    import netquery
    netquery.changed()
    yield


@pytest.fixture(autouse=True)
def _mesh_autostart_file(tmp_path, monkeypatch):
    """No test may set the box's own 'connect the node at start' flag."""
    import meshtastic_node
    monkeypatch.setattr(meshtastic_node, "AUTOSTART_FILE", str(tmp_path / "meshtastic_autostart.json"))
    yield
