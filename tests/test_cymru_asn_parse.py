"""_cymru_asn turns an IPv4 address into its origin ASN via one `dig TXT`
lookup. A resolver timeout makes dig print a diagnostic such as
';; communications error to 100.100.100.100#53: timed out' and exit non-zero;
the old first-digits parse read that as ASN "100", corrupting DNS Doctor ASN
comparisons. The parser must accept only a real quoted TXT answer.
"""
import network_diagnostics as nd


def _run_returning(rc, out):
    return lambda cmd, timeout=8: {'rc': rc, 'out': out, 'err': ''}


def _asn(monkeypatch, rc, out):
    nd._cymru_asn_cache.clear()
    monkeypatch.setattr(nd, '_run', _run_returning(rc, out))
    return nd._cymru_asn('1.1.1.1')


def test_parses_a_real_txt_answer(monkeypatch):
    out = '"13335 | 1.1.1.0/24 | US | arin | 2010-07-14"\n'
    assert _asn(monkeypatch, 0, out) == '13335'


def test_resolver_timeout_is_not_an_asn(monkeypatch):
    # dig exits non-zero and prints a diagnostic that contains 100.100.100.100.
    out = ';; communications error to 100.100.100.100#53: timed out\n'
    assert _asn(monkeypatch, 9, out) is None


def test_diagnostic_text_in_stdout_is_ignored(monkeypatch):
    # Even if the diagnostic lands on stdout, a line without quotes is not an answer.
    out = ';; communications error to 100.100.100.100#53: timed out\n'
    assert _asn(monkeypatch, 0, out) is None


def test_empty_answer_is_none(monkeypatch):
    assert _asn(monkeypatch, 0, '') is None


def test_first_quoted_answer_wins_over_later_lines(monkeypatch):
    out = '"23028 | 216.90.108.0/24 | US | arin | 1998-09-25"\n"not-an-asn"\n'
    assert _asn(monkeypatch, 0, out) == '23028'


def test_result_is_cached(monkeypatch):
    calls = []
    nd._cymru_asn_cache.clear()

    def fake_run(cmd, timeout=8):
        calls.append(cmd)
        return {'rc': 0, 'out': '"15169 | 8.8.8.0/24 | US | arin | 2000-03-30"\n', 'err': ''}

    monkeypatch.setattr(nd, '_run', fake_run)
    assert nd._cymru_asn('8.8.8.8') == '15169'
    assert nd._cymru_asn('8.8.8.8') == '15169'
    assert len(calls) == 1
