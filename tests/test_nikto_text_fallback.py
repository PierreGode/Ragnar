"""Nikto's plain-text fallback parser (used when its JSON output is broken).

It built each VulnerabilityFinding without the required ``port`` field, so the
first one raised TypeError and the scan reported 0 findings. Its header skip
tested the text after the colon, where the label never is.
"""
import types

from advanced_vuln_scanner import AdvancedVulnScanner, VulnSeverity

NIKTO_TEXT = """\
- Nikto v2.5.0
+ Target IP:          192.168.1.50
+ Target Hostname:    192.168.1.50
+ Target Port:        8080
+ Start Time:         2026-12-25 10:00:00 (GMT0)
+ Server: Apache/2.4.41 (Ubuntu)
+ /: The anti-clickjacking X-Frame-Options header is not present.
+ /backup/: Directory indexing found.
+ /login.php: Possible SQL injection, vulnerable parameter.
+ End Time:           2026-12-25 10:05:00 (GMT0) (300 seconds)
+ 1 host(s) tested
"""


def _parse(text):
    fake = types.SimpleNamespace(scan_results={"scan-1": []})
    AdvancedVulnScanner._parse_nikto_text_output(fake, text, "scan-1", "192.168.1.50")
    return fake.scan_results["scan-1"]


def test_findings_are_parsed_and_headers_are_not():
    assert [f.title.split(":")[0] for f in _parse(NIKTO_TEXT)] == [
        "Server", "/", "/backup/", "/login.php"]


def test_port_comes_from_the_target_port_header():
    findings = _parse(NIKTO_TEXT)
    assert findings and all(f.port == 8080 for f in findings)


def test_port_is_none_without_a_header():
    findings = _parse("+ /admin/: This might be interesting.\n")
    assert len(findings) == 1 and findings[0].port is None


def test_severity():
    by_uri = {f.title.split(":")[0]: f for f in _parse(NIKTO_TEXT)}
    assert by_uri["/login.php"].severity is VulnSeverity.HIGH
    assert by_uri["/backup/"].severity is VulnSeverity.MEDIUM
