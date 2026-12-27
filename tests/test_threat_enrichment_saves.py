"""A round of enrichment writes the findings file once, and in one step."""
import json
import logging
import os
from types import SimpleNamespace

import pytest

ti = pytest.importorskip('threat_intelligence')


@pytest.fixture
def intel(tmp_path, monkeypatch):
    cls = next(v for v in vars(ti).values()
               if isinstance(v, type) and hasattr(v, 'process_pending_enrichments'))
    obj = object.__new__(cls)
    obj.logger = logging.getLogger('test')
    obj.enriched_findings = {}
    obj._hold_cache_saves = obj._cache_dirty = False
    obj.enriched_findings_file = str(tmp_path / 'enriched.json')
    obj.serialize_enriched_finding = lambda f: f
    found = {'vulnerabilities': {f'v{i}': {'id': f'v{i}'} for i in range(50)},
             'credentials': {'c1': {'id': 'c1'}}}
    obj.shared_data = SimpleNamespace(network_intelligence=SimpleNamespace(
        get_active_findings_for_dashboard=lambda: found))

    async def enrich(finding, save=True):
        obj.enriched_findings[finding['id']] = finding
        if save:
            obj.save_enriched_findings()
    obj.enrich_finding_with_threat_intelligence = enrich
    saves, real = [], cls.save_enriched_findings
    monkeypatch.setattr(cls, 'save_enriched_findings', lambda self: (saves.append(1), real(self)))
    obj.saves = saves
    return obj


def test_one_save_for_a_whole_round_and_none_when_nothing_is_new(intel):
    intel.process_pending_enrichments()
    assert len(intel.saves) == 1
    with open(intel.enriched_findings_file) as fh:
        assert len(json.load(fh)) == 51
    intel.process_pending_enrichments()
    assert len(intel.saves) == 1


def test_a_long_round_is_saved_along_the_way(intel, monkeypatch):
    monkeypatch.setattr(ti, 'ENRICH_SAVE_SECONDS', 0)
    intel.process_pending_enrichments()
    assert len(intel.saves) == 51


def test_a_failed_save_keeps_the_old_file(intel):
    intel.process_pending_enrichments()
    before = open(intel.enriched_findings_file).read()
    intel.enriched_findings['bad'] = object()
    intel.save_enriched_findings()
    assert open(intel.enriched_findings_file).read() == before
    assert not os.path.exists(intel.enriched_findings_file + '.tmp') or before


class Reply:
    status_code = 200

    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


CATALOG = {'vulnerabilities': [
    {'cveID': 'CVE-2024-1', 'dateAdded': '2024-05-01', 'vulnerabilityName': 'Bad thing'}]}


@pytest.fixture
def lookup(tmp_path):
    import asyncio
    import threading
    cls = next(v for v in vars(ti).values() if isinstance(v, type) and hasattr(v, 'query_cisa_kev'))
    obj = object.__new__(cls)
    obj.logger = logging.getLogger('test')
    obj.threat_cache = {}
    obj.threat_cache_file = str(tmp_path / 'cache.json')
    obj._hold_cache_saves = obj._cache_dirty = False
    obj._kev_index, obj._kev_fetched_at, obj._kev_lock = None, 0.0, threading.Lock()
    obj.asked = []
    obj.reply = Reply(CATALOG)

    def get(url):
        obj.asked.append(url)
        if isinstance(obj.reply, Exception):
            raise obj.reply
        return obj.reply
    obj._get = get
    source = SimpleNamespace(url='https://example.test/kev.json')
    obj.ask = lambda cve: asyncio.run(obj.query_cisa_kev(source, {'cve_id': cve}))
    return obj


def test_the_cisa_catalog_is_fetched_once_for_many_findings(lookup):
    hit = lookup.ask('CVE-2024-1')
    assert (hit.source, hit.first_seen, hit.description) == ('CISA_KEV', '2024-05-01', 'CISA KEV: Bad thing')
    assert all(lookup.ask(f'CVE-2020-{i}') is None for i in range(30))
    assert len(lookup.asked) == 1
    with open(lookup.threat_cache_file) as fh:
        assert list(json.load(fh)) == ['cisa_kev_CVE-2024-1']


def test_a_failed_catalog_fetch_is_tried_again_and_an_old_copy_still_serves(lookup, monkeypatch):
    lookup.reply = OSError('offline')
    assert lookup.ask('CVE-2024-1') is None
    lookup.reply = Reply(CATALOG)
    assert lookup.ask('CVE-2024-1') is not None and len(lookup.asked) == 2
    lookup.threat_cache.clear()
    monkeypatch.setattr(ti, 'KEV_MAX_AGE', -1)
    lookup.reply = OSError('offline')
    assert lookup.ask('CVE-2024-1') is not None and len(lookup.asked) == 3
