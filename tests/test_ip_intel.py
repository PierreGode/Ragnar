"""ip_intel: RDAP parsing and the one-screen report, offline.

parse_rdap() must cope with RDAP objects whose port43 is missing or does not
look like whois.<rir>.net, and report() must show the Network line for a
public record."""
from ip_intel import _LOCATION_NOTE, _RDAP_FIXTURE, _self_test, parse_rdap, report


def test_parse_rdap_without_port43_does_not_raise():
    r = parse_rdap({'name': 'X', 'entities': []})
    assert r['abuse_email'] is None
    assert r['registry'] is None


def test_parse_rdap_unmatched_port43_still_finds_abuse_email():
    r = parse_rdap(dict(_RDAP_FIXTURE, port43='whois.registro.br'))
    assert r['abuse_email'] == 'helpdesk@apnic.net'
    assert r['registry'] is None


def test_report_shows_network_line_for_public_record():
    rec = {
        'ip': '1.1.1.1', 'scope': 'public', 'prefix': '1.1.1.0/24',
        'network_name': 'APNIC-LABS', 'asn': 13335, 'as_org': 'CLOUDFLARENET',
        'country': 'AU', 'registry': 'APNIC', 'ptr': 'one.one.one.one',
        'classification': 'hosting', 'abuse_email': 'helpdesk@apnic.net',
        'confidence': 95, 'attribution_note': None,
        'location_note': _LOCATION_NOTE,
    }
    lines = report(rec).splitlines()
    network = [ln for ln in lines if ln.startswith('  Network : 1.1.1.0/24')]
    assert network, '\n'.join(lines)
    assert 'APNIC-LABS' in network[0]


def test_module_self_test_passes():
    assert _self_test() == 0
