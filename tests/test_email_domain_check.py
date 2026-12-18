#!/usr/bin/env python3
"""Email Domain Check: the vendored engine's self-test, plus Ragnar's adapter
(network_diagnostics.do_email_domain_check) run against the same loopback
fixture DNS and HTTPS servers. No external network, no root; needs `openssl`
for the throwaway CA, like the engine's own self-test."""
import contextlib
import io
import os
import socket
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PYDIR = os.path.join(_ROOT, 'python')
for _p in (_PYDIR, _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import selftest_email_domain_check as S  # noqa: E402
import network_diagnostics as nd  # noqa: E402

_FIX = {}


def _fixture():
    """One DNS server (UDP+TCP) and one HTTPS server on 127.0.0.1, started once."""
    if not _FIX:
        d = tempfile.mkdtemp(prefix='edc_pytest_')
        _FIX['ca'] = S.make_certs(d)
        _FIX['hport'] = S.https_serve(socket.AF_INET, '127.0.0.1', d)
        _FIX['port'] = S.serve(socket.AF_INET, '127.0.0.1')
    return _FIX


def _check(target, selectors=('s1', 'selector1')):
    f = _fixture()
    return nd.do_email_domain_check(
        target, selectors=list(selectors), resolvers=['127.0.0.1:%d' % f['port']],
        timeout=1.0, _sts_opts={'port': f['hport'], 'cafile': f['ca']})


def test_engine_selftest_passes():
    S.PASS = S.FAIL = 0
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = S.main()
    report = buf.getvalue().strip()
    assert rc == 0, report
    assert S.FAIL == 0, report
    assert S.PASS > 150, report          # ~180 checks per address family; guard against a no-op run


def test_adapter_rejects_bad_input_without_network():
    assert nd.do_email_domain_check('') == {'success': False, 'error': 'no domain or email address'}
    assert nd.do_email_domain_check(None)['success'] is False
    assert nd.do_email_domain_check('-r1.1.1.1')['success'] is False
    assert nd.do_email_domain_check('x' * 321 + '.com')['success'] is False
    assert 'not a domain' in nd.do_email_domain_check('not a domain')['error']
    assert 'not a domain' in nd.do_email_domain_check('user@')['error']
    r = nd.do_email_domain_check('example.com', selectors=['ok', 'bad sel!'])
    assert r == {'success': False, 'error': 'not a DKIM selector: bad sel!'}
    r = nd.do_email_domain_check('example.com', selectors=['s%d' % i for i in range(31)])
    assert r['success'] is False and 'at most 30' in r['error']
    r = nd.do_email_domain_check('example.com', resolvers='1.1.1.1 8.8.8.8 9.9.9.9 1.0.0.1')
    assert r['success'] is False and 'at most 3' in r['error']
    r = nd.do_email_domain_check('example.com', resolvers=['dns.google'])
    assert r['success'] is False and 'resolver' in r['error']
    r = nd.do_email_domain_check('example.com', selectors={'a': 1})
    assert r['success'] is False


def test_adapter_list_parsing():
    assert nd._edc_list(None) == []
    assert nd._edc_list('a, b  c,,a') == ['a', 'b', 'c']
    assert nd._edc_list(['x', ' x ', 'y']) == ['x', 'y']


def test_adapter_good_domain_from_email_address():
    f = _fixture()
    r = _check('Postmaster@Good.TEST', selectors=['selector1'])
    assert r['success'] is True
    assert r['domain'] == 'good.test'
    assert r['verdict'] == 'enforced'
    assert r['mta_sts']['inbound_tls'] == 'enforced'
    assert r['finding_groups'] == [] and r['worst'] is None
    assert r['resolvers'] == ['127.0.0.1:%d' % f['port']]
    assert r['selectors'] == ['selector1'] and r['selectors_probed'] == 1
    assert [k['selector'] for k in r['dkim']] == ['selector1'] and r['dkim'][0]['bits'] == 2048
    assert r['queries'] > 0
    assert r['report'].startswith('== good.test  [enforced]')


def test_adapter_groups_repeated_findings_worst_first():
    r = _check('syntax.test')
    assert r['success'] is True
    groups = r['finding_groups']
    codes = [f['code'] for f in r['findings']]
    assert codes.count('EDC-003') == 4
    g = [x for x in groups if x['code'] == 'EDC-003']
    assert len(g) == 1 and g[0]['count'] == 4 and len(g[0]['details']) == 4
    assert g[0]['severity'] == 'high' and g[0]['area'] == 'SPF'
    order = [nd._EDC_SEV_ORDER[x['severity']] for x in groups]
    assert order == sorted(order)
    assert r['worst'] == groups[0]['severity']
    assert sum(x['count'] for x in groups) == len(r['findings'])


def test_adapter_dangling_mx_is_high():
    r = _check('dangling.test')
    assert r['success'] is True
    g = {x['code']: x for x in r['finding_groups']}
    assert 'EDC-080' in g and g['EDC-080']['severity'] == 'high'
    assert any('mail.gone-provider.test' in d for d in g['EDC-080']['details'])
    assert any('the RDAP card' in d for d in g['EDC-080']['details'])
    assert not any('rdap_lookup' in d for d in g['EDC-080']['details'])


def test_adapter_nxdomain_is_not_reported_as_missing_records():
    r = _check('ghost.test')
    assert r['success'] is True
    assert r['verdict'] == 'nxdomain'
    assert [x['code'] for x in r['finding_groups']] == ['EDC-091']
    assert r['worst'] == 'error'


def test_adapter_default_selector_list():
    r = _check('good.test', selectors=())
    assert r['success'] is True
    assert r['selectors'] is None
    assert r['selectors_probed'] == len(S.M.DEFAULT_SELECTORS)



def test_adapter_uses_the_given_selectors():
    """zzz2026 is not in the engine's built-in list, so its key is only found when
    the selectors given reach the engine."""
    assert 'zzz2026' not in S.M.DEFAULT_SELECTORS
    r = _check('custom.test', selectors=['zzz2026'])
    assert r['success'] is True
    assert [k['selector'] for k in r['dkim']] == ['zzz2026']
    assert 'EDC-040' not in [g['code'] for g in r['finding_groups']]

def test_adapter_resolver_label_keeps_ipv6_brackets():
    try:
        port6 = S.serve(socket.AF_INET6, '::1')
    except OSError:
        return                                   # no IPv6 loopback on this host
    f = _fixture()
    r = nd.do_email_domain_check('good.test', selectors=['selector1'],
                                 resolvers='[::1]:%d' % port6, timeout=1.0,
                                 _sts_opts={'port': f['hport'], 'cafile': f['ca']})
    assert r['success'] is True and r['verdict'] == 'enforced'
    assert r['resolvers'] == ['[::1]:%d' % port6]



def test_route_validates_and_forwards():
    """POST /api/net/email-domain: no target is a 400; a target, selectors and
    resolvers reach the adapter as given (an email address is accepted)."""
    from flask import Flask
    app = Flask(__name__)
    nd.register_network_diagnostics(app)
    c = app.test_client()
    for body in ({}, {'target': ''}, {'target': '   '}, {'target': 5}):
        resp = c.post('/api/net/email-domain', json=body)
        assert resp.status_code == 400, body
        assert resp.get_json()['success'] is False
    f = _fixture()
    real = nd.do_email_domain_check
    seen = {}

    def spy(target, selectors=None, resolvers=None, **kw):
        seen.update(target=target, selectors=selectors, resolvers=resolvers)
        return real(target, selectors=selectors, resolvers=resolvers, timeout=1.0,
                    _sts_opts={'port': f['hport'], 'cafile': f['ca']})
    nd.do_email_domain_check = spy
    try:
        resp = c.post('/api/net/email-domain', json={
            'target': ' someone@good.test ', 'selectors': 'selector1',
            'resolvers': '127.0.0.1:%d' % f['port']})
    finally:
        nd.do_email_domain_check = real
    assert resp.status_code == 200
    d = resp.get_json()
    assert seen == {'target': 'someone@good.test', 'selectors': 'selector1',
                    'resolvers': '127.0.0.1:%d' % f['port']}
    assert d['success'] is True and d['verdict'] == 'enforced' and d['domain'] == 'good.test'


if __name__ == '__main__':
    for _name, _fn in sorted(globals().items()):
        if _name.startswith('test_') and callable(_fn):
            _fn()
    print('ok')
