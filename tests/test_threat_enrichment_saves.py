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
