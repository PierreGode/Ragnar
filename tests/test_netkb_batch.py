"""Updating many hosts at once gives the same table as one at a time."""
import os
from types import SimpleNamespace

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')       # never look for a real screen
wm = pytest.importorskip('webapp_modern')

HOSTS = [('10.0.0.1', 'a', 'aa:bb:cc:00:00:01', True),
         ('10.0.0.2', 'b', 'aa:bb:cc:00:00:02', True),
         ('10.0.0.1', 'a2', '', True),
         ('10.0.0.9', '', '', False)]


def test_batch_equals_one_by_one(tmp_path, monkeypatch):
    start = ('MAC Address,IPs,Hostnames,Alive,Ports,Extra\n'
             'aa:bb:cc:00:00:01,10.0.0.1,old,0,22;80,keep\n')
    results = []
    monkeypatch.setattr(wm, 'update_vulnerability_output', lambda *a: None)
    for way in ('one', 'many'):
        path = tmp_path / way / 'netkb.csv'
        path.parent.mkdir()
        path.write_text(start)
        monkeypatch.setattr(wm, 'shared_data', SimpleNamespace(netkbfile=str(path)))
        rows = ([wm.update_netkb_entry(*h) for h in HOSTS] if way == 'one'
                else wm.update_netkb_entries(HOSTS))
        assert [r['IPs'] for r in rows] == [h[0] for h in HOSTS]
        results.append(path.read_text())
    assert results[0] == results[1]
    assert '10.0.0.1,a;a2;old,1,22;80,keep' in results[1]
