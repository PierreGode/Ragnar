#!/usr/bin/env python3
"""httpwatch - passive HTTP/1.x, h2c and gRPC observer for Ragnar.

Layer 7. Cleartext only: HTTP over TLS belongs to tlswatch/certwatch.
Emits nothing on the wire. Every finding comes from bytes other hosts
already sent.

Tiers:
  A  HTTP/1.x framing ambiguity (request smuggling / desync)
  B  HTTP.sys parser CVEs
  C  Credential-in-the-clear posture and slow-read abuse
  D  Cleartext HTTP/2 (h2c) and gRPC
  E  Attack-shaped input in request headers and targets
  F  Attack-shaped input in request bodies and parameters
  G  Content-coding validation (needs a patched decoder; see ARMING)

Dual-stack by construction: all rules are L7 over TCP and
address-family agnostic; the capture path admits IPv6 explicitly.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import urllib.parse
import base64
import binascii
import ipaddress
import re
import sys
import unicodedata
import time
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import (Any, Callable, Dict, FrozenSet, Iterable, List,
                    Optional, Sequence, Set, Tuple)

__version__ = "0.1.0-dev"
MODULE = "httpwatch"

# ---------------------------------------------------------------------------
# Finding registry
# ---------------------------------------------------------------------------

INFO, WARN, HIGH, CRITICAL = "info", "warn", "high", "critical"

# confidence classes, as used suite-wide:
#   exact    - the observation IS the condition, no inference
#   shape    - the malformation is read directly; the victim's state is not
#   heuristic- threshold/volume or name-matched, needs judgement
EXACT, SHAPE, HEURISTIC, POSTURE = "exact", "shape", "heuristic", "posture"


@dataclass(frozen=True)
class FindingDef:
    code: str
    name: str
    tier: str
    severity: str
    confidence: str
    summary: str
    cves: Tuple[str, ...] = ()


def _f(code, name, tier, sev, conf, summary, cves=()):
    return FindingDef(code, name, tier, sev, conf, summary, tuple(cves))


FINDING_REGISTRY: Dict[str, FindingDef] = {
    d.code: d
    for d in [
        # ---- Tier A: framing ambiguity ----------------------------------
        _f("HTTP-001", "cl_te_conflict", "A", WARN, POSTURE,
           "Content-Length and Transfer-Encoding both present in one message",
           ["CVE-2026-42584"]),
        _f("HTTP-002", "te_nonstandard", "A", HIGH, SHAPE,
           "Transfer-Encoding is not a clean coding list ending in 'chunked'",
           ["CVE-2026-69205"]),
        _f("HTTP-003", "cl_invalid", "A", HIGH, SHAPE,
           "Content-Length is signed, non-numeric, padded or self-contradictory"),
        _f("HTTP-004", "chunk_size_invalid", "A", HIGH, SHAPE,
           "Chunk size is not plain hex or exceeds 64-bit range",
           ["CVE-2026-42580"]),
        _f("HTTP-005", "chunk_ext_malformed", "A", HIGH, SHAPE,
           "Chunk extension has an unclosed quote, a bare CR/LF or is oversized",
           ["CVE-2026-2332", "CVE-2026-42585"]),
        _f("HTTP-006", "bare_line_terminator", "A", INFO, SHAPE,
           "Bare LF or bare CR used as a line terminator"),
        _f("HTTP-007", "header_name_whitespace", "A", HIGH, SHAPE,
           "Whitespace between a field name and its colon (RFC 9112 5.1)"),
        _f("HTTP-008", "obs_fold_request", "A", WARN, SHAPE,
           "Obsolete line folding in a request header section (RFC 9112 5.2)"),
        _f("HTTP-009", "framer_disagreement", "A", CRITICAL, SHAPE,
           "CL and TE framers end the message at different offsets and the "
           "remainder parses as a request line"),
        _f("HTTP-010", "response_framing_anomaly", "A", HIGH, SHAPE,
           "Response framing is ambiguous or trailing bytes are not a status line"),
        _f("HTTP-011", "host_conflict", "A", WARN, SHAPE,
           "Multiple Host headers, or Host disagrees with an absolute-form target"),
        # ---- Tier B: HTTP.sys -------------------------------------------
        _f("HTTP-020", "cve_2015_1635_range_overflow", "B", CRITICAL, SHAPE,
           "Range header end position at or beyond 2**63 (MS15-034)",
           ["CVE-2015-1635"]),
        _f("HTTP-021", "cve_2021_31166_accept_encoding", "B", CRITICAL, SHAPE,
           "Accept-Encoding with an empty list element after unknown codings",
           ["CVE-2021-31166"]),
        _f("HTTP-022", "cve_2022_21907_request_trailers", "B", WARN, POSTURE,
           "Chunked request carrying trailer fields toward an http.sys host",
           ["CVE-2022-21907"]),
        _f("HTTP-023", "nemesiis_cookieless_compile_breakout", "B",
           CRITICAL, EXACT,
           "ASP.NET cookieless token followed by a dots-only segment - the "
           "NemesIIS runtime-compilation breakout (High without a VB "
           "breakout character)",
           ["CVE-2026-142748"]),
        _f("HTTP-024", "httpsys_multirange_overread", "B", CRITICAL, EXACT,
           "Byte-range response whose last-pos precedes its first-pos - the "
           "IIS2Bleed HTTP.sys out-of-bounds read on the wire",
           ["CVE-2026-145705"]),
        # ---- Tier C: posture ---------------------------------------------
        _f("HTTP-040", "basic_auth_cleartext", "C", HIGH, EXACT,
           "HTTP Basic credentials sent over cleartext HTTP"),
        _f("HTTP-041", "form_password_cleartext", "C", HIGH, HEURISTIC,
           "Form POST carrying a password-like field over cleartext HTTP"),
        _f("HTTP-042", "cookie_credentials_cleartext", "C", HIGH, HEURISTIC,
           "Cookie carrying username-like and password-like keys in cleartext"),
        _f("HTTP-043", "cve_2025_25613_fs_cookie", "C", HIGH, SHAPE,
           "FS S3150-8T2F credential cookie triple (username/password/GSESSIONID)",
           ["CVE-2025-25613"]),
        _f("HTTP-044", "target_credentials", "C", HIGH, EXACT,
           "Credentials in the request target (userinfo or query string)"),
        _f("HTTP-045", "trace_method", "C", INFO, EXACT,
           "TRACE method request observed"),
        _f("HTTP-046", "slow_headers", "C", WARN, HEURISTIC,
           "One source holding many header sections open below the minimum rate"),
        _f("HTTP-047", "slow_body", "C", WARN, HEURISTIC,
           "One source delivering many declared bodies below the minimum rate"),
        _f("HTTP-048", "php_session_cookie_oversized", "C", HIGH, SHAPE,
           "Set-Cookie PHP session value past any size a cookie can work at "
           "(PHP2Shell memory-disclosure stage)",
           ["CVE-2026-109618", "CVE-2026-109619"]),
        _f("HTTP-102", "adcs_enroll_cleartext", "C", HIGH, EXACT,
           "AD CS Web Enrollment reached over cleartext HTTP (the ESC8 "
           "precondition)"),
        _f("HTTP-103", "docker_api_cleartext", "C", HIGH, EXACT,
           "Docker Engine API answering over cleartext HTTP "
           "(unauthenticated root on the host)"),
        # ---- Tier D: h2c / gRPC -------------------------------------------
        _f("HTTP-060", "h2c_cleartext", "D", INFO, EXACT,
           "Cleartext HTTP/2 (h2c) in use; warn when the path is gNMI/gNOI"),
        _f("HTTP-061", "cve_2023_44487_rapid_reset", "D", HIGH, HEURISTIC,
           "Streams opened and reset before any server frame, beyond the "
           "server's advertised concurrency limit",
           ["CVE-2023-44487"]),
        _f("HTTP-062", "continuation_abuse", "D", HIGH, SHAPE,
           "Header block oversized, over-fragmented, or interrupted by another frame",
           ["CVE-2023-32731", "CVE-2023-33953"]),
        _f("HTTP-063", "hpack_overlong_integer", "D", HIGH, SHAPE,
           "HPACK prefix integer with a trailing zero continuation group",
           ["CVE-2023-33953"]),
        _f("HTTP-064", "grpc_header_violation", "D", HIGH, EXACT,
           "gRPC te/:scheme/grpclb_client_stats header violation",
           ["CVE-2023-1428"]),
        _f("HTTP-065", "grpc_metadata_credentials", "D", HIGH, EXACT,
           "Credentials in gRPC metadata on a cleartext h2 connection"),
        # ---- Tier E: attack-shaped request headers -----------------------
        _f("HTTP-080", "shellshock_function_import", "E", HIGH, EXACT,
           "Request header value begins with the bash function-import "
           "prefix '() {' (Shellshock)",
           ["CVE-2014-6271", "CVE-2014-6277", "CVE-2014-6278",
            "CVE-2014-7169", "CVE-2014-7186", "CVE-2014-7187"]),
        _f("HTTP-081", "java4shell_base64_padding", "E", HIGH, EXACT,
           "Authentication header carries Base64 with padding no encoder "
           "produces, at the length that reaches the JDK intrinsic",
           ["CVE-2026-114938"]),
        # ---- Tier F: attack-shaped request bodies and parameters ---------
        _f("HTTP-084", "struts_s2045_content_type_ognl", "E", CRITICAL, EXACT,
           "Content-Type satisfies all three conditions Struts needs to "
           "evaluate it as OGNL (S2-045)",
           ["CVE-2017-5638"]),
        _f("HTTP-086", "exchange_proxylogon_beresource", "E", CRITICAL, EXACT,
           "Exchange back-end cookie carries a value the patch's own host "
           "check rejects (ProxyLogon)",
           ["CVE-2021-26855"]),
        _f("HTTP-088", "sharepoint_toolshell_signout_referer", "E", CRITICAL,
           EXACT,
           "Sign-out-page Referer on a request reaching the SharePoint "
           "ToolPane handler (ToolShell)",
           ["CVE-2025-49706", "CVE-2025-53771"]),
        _f("HTTP-082", "react2shell_flight_path_reference", "F", CRITICAL, SHAPE,
           "RSC Flight reply carries a property-path reference, which a real "
           "encoder never emits (React2Shell)",
           ["CVE-2025-55182", "CVE-2025-66478"]),
        _f("HTTP-083", "spring4shell_class_property_path", "F", CRITICAL, SHAPE,
           "Bean property path runs through 'class' into JVM internals "
           "(Spring4Shell)",
           ["CVE-2022-22965", "CVE-2010-1622"]),
        _f("HTTP-085", "struts_s2046_filename_ognl", "F", CRITICAL, EXACT,
           "Multipart filename carries a NUL and an OGNL opener, which "
           "commons-fileupload echoes into an evaluated message (S2-046)",
           ["CVE-2017-5638"]),
        _f("HTTP-093", "struts_upload_param_override", "F", CRITICAL, EXACT,
           "Parameter overwrites a file-upload property Struts sets itself "
           "(S2-066 / S2-067)",
           ["CVE-2024-53677", "CVE-2023-50164"]),
        _f("HTTP-094", "struts_navigation_prefix_ognl", "F", CRITICAL, EXACT,
           "Navigation-prefix parameter name carries an OGNL expression "
           "(S2-016)",
           ["CVE-2013-2251"]),
        _f("HTTP-095", "struts_dmi_method_ognl", "F", HIGH, EXACT,
           "method: parameter name whose remainder is not a Java identifier "
           "(S2-032 DMI)",
           ["CVE-2016-3081"]),
        _f("HTTP-089", "php_aftershell_object_record", "F", CRITICAL, EXACT,
           "PHP serialized-object header delivered in a multipart parameter "
           "PHP stores in the session (phpAfterShell)",
           ["CVE-2026-126714"]),
        _f("HTTP-096", "rack_method_override_grammar", "F", WARN, EXACT,
           "_method form field is not an RFC 9110 method token; critical "
           "when a growing legacy encoding and 0xDF are both present "
           "(Ruby2Shell)",
           ["CVE-2026-132825"]),
        _f("HTTP-097", "axis_inbound_fault_exceptionname", "F", CRITICAL,
           EXACT,
           "SOAP Fault in a REQUEST whose detail carries an Axis "
           "exceptionName, in the position Axis loads it from",
           ["CVE-2026-90436"]),
        _f("HTTP-098", "soap_doctype_declaration", "F", HIGH, EXACT,
           "Document type declaration in a SOAP request envelope, which "
           "both SOAP versions forbid; critical with an external "
           "identifier or external/parameter entities"),
        _f("HTTP-099", "ncentral_semicolon_forwarded_bypass", "E", CRITICAL,
           EXACT,
           "Path parameter on the guarded first segment together with a "
           "Forwarded for= quoted string carrying a backslash escape",
           ["CVE-2026-86206"]),
        _f("HTTP-100", "adcs_esc8_ntlm_enroll", "E", HIGH, EXACT,
           "NTLM authentication to an AD CS Web Enrollment endpoint where a "
           "healthy domain uses Kerberos (ESC8 landing)"),
        _f("HTTP-101", "adcs_esc8_template_claim", "F", CRITICAL, EXACT,
           "Web Enrollment submission names a privileged certificate "
           "template (ESC8 outcome)"),
        _f("HTTP-104", "docker_host_escape_request", "F", HIGH, EXACT,
           "Host-escape container configuration requested over an "
           "unauthenticated cleartext Docker API"),
        _f("HTTP-105", "runc_leaky_vessels_workdir", "F", CRITICAL, EXACT,
           "Container working directory references a leaked runc file "
           "descriptor under /proc/self/fd (Leaky Vessels)",
           ["CVE-2024-21626"]),
        _f("HTTP-106", "docker_authz_chunked_json", "E", HIGH, EXACT,
           "Chunked JSON body to a Docker API route, the framing that "
           "walked past a pre-fix AuthZ plugin",
           ["CVE-2024-41110"]),
        _f("HTTP-107", "docker_authz_auth_suffix", "E", HIGH, EXACT,
           "Raw request target ends in /auth on a non-auth Docker route, "
           "the partial-match that withheld the body from the AuthZ plugin",
           ["CVE-2024-41110"]),
        _f("HTTP-108", "buildkit_entitlement_bypass", "F", CRITICAL, EXACT,
           "BuildKit interactive container asks for a privileged mode its "
           "own Solve was never granted (Leaky Vessels)",
           ["CVE-2024-23653"]),
        # ---- Tier T: AI pentest-framework tool markers -----------------
        _f("HTTP-109", "ai_pentest_agent_ua", "T", HIGH, EXACT,
           "User-Agent product token, or whole comment element, of an "
           "agentic offensive framework's HTTP agent - ARTEX artex-enrich "
           "and its AntiFox fork, the norma agent library, HexStrike, "
           "PentestCode, RedAmon, BugTraceAI, or CyberStrike (which is a "
           "different tool from CyberStrikeAI, covered by HTTP-111/112)"),
        _f("HTTP-110", "hexstrike_xss_probe", "T", HIGH, EXACT,
           "HexStrike's reflected-XSS probe token as a whole query value"),
        _f("HTTP-111", "cyberstrike_webshell_ua", "T", CRITICAL, EXACT,
           "CyberStrikeAI WebShell-manager User-Agent; the destination "
           "holds a webshell"),
        _f("HTTP-112", "cyberstrike_implant_header", "T", CRITICAL, EXACT,
           "CyberStrikeAI C2 implant check-in header X-Implant-Token; a "
           "host is already compromised and checking in"),
        _f("HTTP-135", "pentestcode_inject_probe", "T", HIGH, EXACT,
           "PentestCode's injection-probe default as a whole query or "
           "cookie value - its nonce tag, one of its five echo payloads, "
           "or one of its nine template probes"),
        _f("HTTP-137", "ai_pentest_canary", "T", HIGH, EXACT,
           "Fixed test canary of an AI pentest framework as a whole header "
           "or query value (Pentest-Swarm-AI, RedAmon, BugTraceAI)"),
        _f("HTTP-136", "oktos_agent_beacon", "T", CRITICAL, EXACT,
           "Oktos agent beacon in its default profile - every field of one "
           "stage on one request: the poll's path, cache-buster query and "
           "Google Referer, or the result upload's path, localhost Origin "
           "and JSON type, each with the agent's lone SESSID cookie"),
        _f("HTTP-113", "geodjango_raster_disk_write", "F", HIGH, EXACT,
           "GeoDjango raster definition whose driver resolves to an "
           "on-disk GDAL driver (Django4Shell); critical when the target "
           "name is outside /vsimem/",
           ["CVE-2026-124827", "CVE-2026-15307"]),
        # ---- Drupal tier (D1-D6) -----------------------------------------
        _f("HTTP-114", "drupal_installer_reopened", "F", CRITICAL, EXACT,
           "An installed Drupal host is serving an installer step form at "
           "/core/install.php (Fail2Install / installer reopen)",
           ["CVE-2026-132165", "CVE-2026-136716"]),
        _f("HTTP-115", "drupal_pathinfo_php_exec", "F", HIGH, SHAPE,
           "Request runs a non-front PHP file via the Drupal .htaccess "
           "PATH_INFO exemption (a URI ending /core/<name>.php)",
           ["CVE-2026-132165"]),
        _f("HTTP-116", "drupal_render_key_injection", "F", HIGH, EXACT,
           "Parameter name carries a render-array '#' key that Drupal's "
           "RequestSanitizer defines as never legitimate (Drupalgeddon)",
           ["CVE-2018-7600", "CVE-2018-7602"]),
        _f("HTTP-117", "drupal_placeholder_key_injection", "F", HIGH, EXACT,
           "Array key at a DB-placeholder position carries a byte outside "
           "[A-Za-z0-9_], which has no legitimate placeholder form",
           ["CVE-2026-9082", "CVE-2014-3704"]),
        _f("HTTP-118", "httpoxy_proxy_header", "F", WARN, EXACT,
           "Request carries a 'Proxy' header (httpoxy); no standard client "
           "sends one and it becomes HTTP_PROXY under CGI/FastCGI",
           ["CVE-2016-5385"]),
        _f("HTTP-119", "drupal_installer_reachable", "F", INFO, POSTURE,
           "An installed Drupal host answers /core/install.php instead of "
           "denying it (installer not blocked)"),
        _f("HTTP-133", "drupal_jsonapi_column_traversal", "F", HIGH, SHAPE,
           "A JSON:API filter or sort path continues past the scalar column "
           "target_id/target_revision_id - the shape the 11.5.1 resolver "
           "answers 400 (SA-CORE-2026-020); critical when the continuation "
           "reaches a user-sensitive leaf",
           ["CVE-2026-154269"]),
        _f("HTTP-134", "drupal_jsonapi_omitted_meta", "F", WARN, POSTURE,
           "A JSON:API response carries meta.omitted, which core emits only "
           "when the jsonapi.debug parameter it ships false is on - JSON:API "
           "unpatched or in debug mode; verify patch level "
           "(12.0.1 / 11.5.1 / 11.4.15 / 10.6.24)"),
        # ---- WordPress core tier (W1-W4) ---------------------------------
        _f("HTTP-120", "wp_template_pagename_traversal", "F", CRITICAL, EXACT,
           "A pagename value reaches get_page_template() as a path "
           "validate_file() refuses (double-encoded traversal)",
           ["CVE-2026-87902"]),
        _f("HTTP-121", "wp_rest_batch_desync", "F", HIGH, EXACT,
           "A REST batch member whose path PHP cannot parse desyncs the "
           "request/handler arrays, or a non-integer author_exclude",
           ["CVE-2026-63030", "CVE-2026-60137"]),
        _f("HTTP-122", "wp_upgrade_staging_request", "F", HIGH, SHAPE,
           "A request for a path under wp-content/upgrade/, which nothing in "
           "WordPress ever fetches over HTTP",
           ["CVE-2026-119977"]),
        _f("HTTP-123", "wp_xmlrpc_multicall_pingback", "F", WARN, POSTURE,
           "An XML-RPC system.multicall carrying two or more pingback.ping "
           "members, the shape WordPress 7.1.4 made inert"),
        # ---- WordPress core tier (W5) ------------------------------------
        _f("HTTP-124", "wp_comment_blockquote_attr_newline", "F", HIGH, EXACT,
           "A comment submission carrying a blockquote start tag with a CR or "
           "LF inside its cite attribute value (Comment2Shell)",
           ["CVE-2026-93485"]),
        # ---- vBulletin tier (S1, S2) -------------------------------------
        _f("HTTP-125", "vbulletin_settings_object", "F", HIGH, EXACT,
           "A contententry_editor render carrying a serialized PHP object in "
           "conversation[attachments][*][settings] (vBulletin2Shell)",
           ["CVE-2026-137330"]),
        _f("HTTP-126", "vbulletin_widget_php_render", "F", CRITICAL, EXACT,
           "A widget_php render carrying a non-empty widgetConfig[code], a "
           "request a patched vBulletin renders for nobody",
           ["CVE-2019-16759"]),
        # ---- cPanel tier (X1, X2) ----------------------------------------
        _f("HTTP-127", "cpanel_basic_auth_crlf", "E", CRITICAL, EXACT,
           "cPanel Basic credentials whose base64 decodes to bytes carrying a "
           "CR or LF - the session-file line injection of CVE-2026-41940",
           ["CVE-2026-41940"]),
        _f("HTTP-128", "http_basic_auth_ctl", "E", HIGH, EXACT,
           "Basic credentials whose base64 decodes to bytes carrying a C0/DEL "
           "control character, an RFC 7617 violation no compliant client sends"),
        _f("HTTP-129", "screenconnect_setupwizard_pathinfo", "E", HIGH, EXACT,
           "ScreenConnect SetupWizard.aspx reached with PathInfo - the "
           "setup-filter auth bypass of CVE-2024-1709 (Critical on POST)",
           ["CVE-2024-1709"]),
        _f("HTTP-130", "automate_agent_cleartext", "C", HIGH, POSTURE,
           "ConnectWise Automate agent traffic under /LabTech/ carried in "
           "cleartext - the enabling condition of CVE-2025-11492",
           ["CVE-2025-11492"]),
        _f("HTTP-025", "iis_cookieless_dotdot_query", "B", CRITICAL, EXACT,
           "Cookieless token and a dot-dot segment immediately before the "
           "query mark - the CVE-2026-105519 IIS path-equivalence shape, "
           "read off the raw request-target",
           ["CVE-2026-105519"]),
        _f("HTTP-026", "iis_cookieless_dotdot_query_encoded", "B", HIGH,
           EXACT,
           "The CVE-2026-105519 shape formed only after one percent-decode "
           "(critical with Exchange context, where it crashes the worker)",
           ["CVE-2026-105519"]),
        _f("HTTP-087", "exchange_proxyshell_logon_strip", "F", CRITICAL, EXACT,
           "Explicit-logon strip moves the request off the autodiscover "
           "handler it was routed by (ProxyShell / ProxyNotShell)",
           ["CVE-2021-34473", "CVE-2022-41040"]),
        # ---- Oracle XDB tier (Z1 HTTP-131, Z2 HTTP-132) ------------------
        _f("HTTP-131", "oracle_xdb_auth_empty_quoted_user", "E", HIGH, SHAPE,
           "An Oracle XDB aws/Basic Authorization header whose quoted "
           "username reaches ':' before any closing quote - the "
           "CVE-2026-127507 (Oracle24Shell) underflow shape",
           ["CVE-2026-127507"]),
        _f("HTTP-132", "oracle_xdb_http_exposed", "C", INFO, POSTURE,
           "A TNS CONNECT whose connect-data selects PRESENTATION=HTTP "
           "and/or an XDB service - XDB HTTP reachable via the listener; "
           "verify patch level (19.33 / 23.26.4 / CPU465)"),
        # ---- Tier G: content-coding validation ---------------------------
        _f("HTTP-091", "log4shell_jndi_lookup", "E", CRITICAL, EXACT,
           "JNDI lookup delivered in a field Log4j interpolates (Log4Shell)",
           ["CVE-2021-44228", "CVE-2021-45046"]),
        _f("HTTP-092", "text4shell_interpolator_lookup", "E", CRITICAL, EXACT,
           "script, url or dns lookup delivered in a field Commons Text "
           "interpolates (Text4Shell)",
           ["CVE-2022-42889"]),
        _f("HTTP-090", "brotli_block_switch_violation", "G", CRITICAL, EXACT,
           "Brotli-coded body contains a block switch for a category with "
           "one block type, which the decoder rejects as a format error",
           ["CVE-2026-111497"]),
    ]
}

# CVE catalog: score of record, dissent, KEV status.  Scores not yet pinned
# against a primary source carry score=None and are never reported as fact.
CVE_CATALOG: Dict[str, Dict[str, Any]] = {
    "CVE-2026-127507": {
        "score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False,
        "cwe": "CWE-191",
        "alias": "Oracle24Shell",
        "note": "Integer underflow in Oracle XML DB's HTTP Authorization "
                "parser (qmhParseAuth), reached before any credential is "
                "verified: an aws-scheme header whose quoted username has no "
                "closing quote before the ':' makes the username length "
                "compute as -1, stored as a 16-bit value (0xffff), so a NUL "
                "is written far past the buffer - pre-auth RCE as the oracle "
                "OS account. Present since 9.2.0.1 (2002). Affects 19.3-"
                "19.32, 21.3-21.24, 23.4.0-23.26.3; fixed 19.33+, 23.26.4+, "
                "21.x CPU465 (December 2026 CSPU, released 2026-12-15). "
                "Credit Taisic Yun of Xint via ZDI-26-1268. Confirmed "
                "2026-12-16 against the CVE Program metadata and a direct "
                "read of CISA's KEV catalog (catalogVersion 2026.12.16, "
                "1849 entries): NOT in KEV at that point, and Xint reports "
                "no known exploitation - a PoC repository appeared the same "
                "day and was deliberately not fetched. Oracle Database is "
                "closed and could not run in this sandbox (the registry host "
                "for the Oracle Free image is blocked at the proxy), so the "
                "detector's shapes come from Xint's and Equixly's write-ups "
                "and from genuine TNS CONNECT packets built by the "
                "python-oracledb thin client and parsed by Wireshark's TNS "
                "dissector - not from a live server. No exploit, trigger or "
                "proof-of-concept request is stored in this repository.",
    },
    "CVE-2015-1635": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2022-02-10", "alias": "MS15-034",
        "note": "http.sys Range integer overflow; DoS confirmed, RCE claimed "
                "by Microsoft but never publicly demonstrated.",
    },
    "CVE-2021-31166": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2022-04-06", "kev_due": "2022-04-27",
        "note": "http.sys Accept-Encoding use-after-free. KEV confirmed "
                "2026-11-16. Public PoCs achieve DoS only, but CISA lists it "
                "as exploited, so it is treated as KEV-priority.",
    },
    "CVE-2022-21907": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False,
        "note": "http.sys HTTP trailer handling. NOT in the CISA KEV catalog "
                "(checked 2026-11-16); VulnCheck KEV lists it from 2024-05-07 "
                "and CISA's own ADP records Exploitation: none, so the "
                "evidence conflicts and CISA's is the one recorded here. "
                "Microsoft named the component but not the malformation: "
                "posture-of-possible is the ceiling.",
    },
    "CVE-2026-86206": {
        "score": 6.9,
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/"
                  "SC:N/SI:N/SA:N",
        "kev": False, "cwe": "CWE-791", "cvss_version": "4.0",
        "note": "N-central internal-API access-control filter bypass. "
                "Fixed in 2026.3 Hotfix 3 (2026.3.1.13); the CNA range is "
                "everything below that build. The score is the CNA's "
                "(N-able) CVSS v4 and is the only one published: NVD was "
                "Awaiting Analysis and CISA-ADP supplied SSVC data only. "
                "NOT in the CISA KEV catalog (checked 2026-11-24), though "
                "Huntress reported it used in a chain against a fully "
                "patched server. It is the entry point CVE-2026-86207 "
                "needs, which is why covering it covers that one's "
                "doorway.",
    },
    "CVE-2024-21626": {
        "score": 8.6,
        "vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
        "kev": False, "cwe": "CWE-403",
        "note": "runc \"Leaky Vessels\" file-descriptor escape, fixed in "
                "runc 1.1.12. httpwatch covers the LITERAL-PATH variant "
                "only: a container or exec create whose WorkingDir "
                "references /proc/self/fd/<n>. The malicious-image variant, "
                "where an innocuous WORKDIR is a symlink into "
                "/proc/self/fd, never crosses the wire as that path and is "
                "host-internal. NOT in the CISA KEV catalog (the preflight "
                "checked catalog 2026.11.27). OSV also lists CWE-668.",
    },
    "CVE-2026-124827": {
        "score": 8.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "kev": False, "cwe": "CWE-73",
        "note": "Django4Shell. django.contrib.gis.db.models.RasterField "
                "took a raster data definition on the ASSIGNMENT path, "
                "where the CVE-2026-87890 lookup guard never ran, so a "
                "staff user submitting a crafted definition through a "
                "ModelForm or the admin had GDAL write a file at a "
                "name of their choosing as the web-server user - a "
                "Python import path away from code execution. Fixed in "
                "6.1.4, 6.0.11 and 5.2.20 by defaulting RasterField to "
                "editable=False and adding init_raster, which refuses a "
                "dict whose driver resolves to anything but MEM. CVSS 4.0 "
                "is 8.7. Reported by Mohammed Fathy. Scores read from the "
                "CNA record on 2026-12-02; the sandbox could not reach "
                "services.nvd.nist.gov or cveawg.mitre.org, so they come "
                "from a CVE aggregator that quotes the CNA, and two "
                "independent sources agree on 8.8.",
    },
    "CVE-2026-15307": {
        "score": 8.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "kev": False, "cwe": "CWE-73",
        "note": "The August half of the same bug class: GeoDjango spatial "
                "LOOKUPS passed the right-hand side to GDALRaster, which "
                "opened it in write mode despite write=False, so a dict or "
                "its JSON string wrote a file, and other strings were "
                "treated as datasources and could be fetched over a GDAL "
                "virtual filesystem handler such as /vsicurl/ (hence "
                "CWE-918 alongside CWE-73). Reachable by a staff user "
                "through an admin changelist filter. Fixed in 5.2.17 and "
                "6.0.8 by check_raster_lookup_value, which refuses any "
                "dict, str or bytes in a lookup. HTTP-113 covers both "
                "CVEs: same wire shape, carrier annotated. The leftover "
                "SSRF on the assignment path and the VRT SSRF "
                "(CVE-2026-87890) stay out on attacker latitude.",
    },
    # ---- Drupal tier (HTTP-114..119) ---------------------------------
    # KEV and score facts confirmed via the Drupal security advisories and
    # multiple independent write-ups on 2026-12-02; the sandbox could not
    # reach the CISA KEV JSON (www.cisa.gov) or NVD directly, so KEV dates
    # come from CISA's own alert pages as quoted by those sources. Drupal
    # rates its own advisories NN/25, not CVSS, and NVD had assigned no
    # score to the 2026 core CVEs when checked, so the Drupal rating is
    # recorded where that is the only published number.
    "CVE-2026-132165": {
        "score": 9.8, "vector": None, "vector_unpublished": True,
        "kev": True, "kev_added": "2026-11-24", "kev_due": "2026-11-27",
        "alias": "Fail2Install", "cwe": "CWE-668",
        "note": "Drupal SA-CORE-2026-017. install.php decides a site is not "
                "installed from a transient database failure, which an "
                "attacker forces by exhausting connections, ports or file "
                "descriptors - the site then serves setup forms and a fresh "
                "install can be driven, reaching code execution. 9.8 is one "
                "write-up's figure; no CVSS vector was published and Drupal's "
                "own rating is highly critical. HTTP-114 reads the installer "
                "forms a reopened site serves; HTTP-115 covers the .htaccess "
                "PATH_INFO delivery step.",
    },
    "CVE-2026-136716": {
        "score": 9.8, "vector": None, "vector_unpublished": True,
        "kev": True, "kev_added": "2026-11-27", "drupal_rating": "21/25",
        "cwe": "CWE-284",
        "note": "Drupal SA-CORE-2026-019, highly critical 21/25. An "
                "install_task recorded with no install_time passed both "
                "guards of the first Fail2Install fix, so the installer "
                "reopened in a steady state with no resource exhaustion "
                "needed. Fixed in 11.4.14 (and the 10.x/11.x siblings) by "
                "refusing to continue when no install_session_token exists - "
                "the guard HTTP-114's bite confirms. NVD/Drupal published "
                "no CVSS (Drupal rates it 21/25); the score is pinned to 9.8 "
                "for triage, matching the Fail2Install RCE it reopens, and "
                "is flagged vector_unpublished. KEV addition 2026-11-27.",
    },
    "CVE-2018-7600": {
        "score": 9.8,
        "vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2021-11-03", "kev_ransomware": True,
        "alias": "Drupalgeddon2", "cwe": "CWE-20",
        "note": "Drupal SA-CORE-2018-002. Render arrays reach form input "
                "because '#'-prefixed keys were processed from request "
                "parameters, so a key such as #post_render or "
                "#lazy_builder executed a callable. Fixed by the "
                "RequestSanitizer, which strips every '#' key from GET, "
                "POST and cookies - HTTP-116 is that definition read off "
                "the wire. KEV with ransomware use Known.",
    },
    "CVE-2018-7602": {
        "score": 9.8,
        "vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2021-11-03", "kev_ransomware": True,
        "alias": "Drupalgeddon3", "cwe": "CWE-20",
        "note": "Drupal SA-CORE-2018-004, the follow-up to 7600 on the "
                "same mechanism. The '#' key rides the 'destination' "
                "query parameter, which Drupal parses as an inner URL "
                "with PHP query semantics - a second decode. HTTP-116 "
                "tests that inner query for a '#' that starts a key, and "
                "leaves a legitimate '#'-fragment alone. KEV, ransomware "
                "Known.",
    },
    "CVE-2026-9082": {
        "score": 9.8, "vector": None, "vector_unpublished": True,
        "kev": True, "kev_added": "2026-05-22",
        "cwe": "CWE-89",
        "note": "Drupal SA-CORE-2026-004, highly critical. The PostgreSQL "
                "entity-query builder pasted a raw JSON:API filter array "
                "key into an SQL placeholder name (:field_<key>), so a "
                "non-identifier key was injection. Fixed in 10.4.10 / "
                "10.5.10 / 10.6.9 / 11.1.10 / 11.2.12 / 11.3.10 by wrapping "
                "the value array in array_values() (diff read 11.3.9 -> "
                "11.3.10). HTTP-117 fires on a filter value-position key "
                "with a byte outside [A-Za-z0-9_]. Bites only on "
                "PostgreSQL, which the wire does not show. KEV 2026-05-22; "
                "9.8 is a write-up's figure, no vector published.",
    },
    "CVE-2026-154269": {
        # Drupal does not use CVSS, and NVD was still awaiting analysis on
        # the day this was built, so there is no score to pin. Recording a
        # number here would mean converting Drupal's own 25-point scale into
        # a CVSS figure nobody published, so the score is explicitly absent
        # and the admission basis is the vendor's own Critical rating plus
        # exploitation, not a number. Backfill score/vector if NVD publishes.
        "score": None, "score_unpublished": True,
        "vector": None, "vector_unpublished": True,
        "drupal_rating": "17/25",
        "bar_basis": "vendor_critical_exploited",
        "kev": False,
        "cwe": "CWE-285",
        "note": "Drupal SA-CORE-2026-020, published 2026-12-16 and stated "
                "by the Drupal security team to be EXPLOITED IN THE WILD. "
                "Core's JSON:API module 'doesn't sufficiently check access "
                "to restricted data and values': unauthenticated "
                "information disclosure, with no data modification, code "
                "execution or takeover established by the advisory. Only "
                "sites with JSON:API installed are affected; the advisory's "
                "own mitigation without patching is to uninstall it. "
                "Affected <10.6.24 || >=11.0.0 <11.4.15 || >=11.5.0 "
                "<11.5.1 || >=12.0.0 <12.0.1; fixed 10.6.24 (a one-off for "
                "end-of-life Drupal 10), 11.4.15, 11.5.1 and 12.0.1 - all "
                "four tags confirmed to exist upstream. Credited to "
                "Anthropic's OSS Scanner (ANT-2026-A0G3R7C7, "
                "ANT-2026-5W3IZJDE, ANT-2026-6Q59KHDW) plus eight named "
                "reporters. HTTP-133 fires on the leg the 11.5.1 "
                "FieldResolver guard turns into a 400 (a filter/sort path "
                "continuing past target_id/target_revision_id), read from "
                "the 11.5.0 -> 11.5.1 diff. HTTP-134 carries no CVE claim: "
                "meta.omitted is also legitimate on a patched site running "
                "jsonapi.debug. Which leg is the one exploited in the wild "
                "is NOT published - leg A is the likeliest by mechanism, "
                "but that is inference and is not claimed. CWE-285 is this "
                "module's classification; Drupal publishes a category "
                "(information disclosure), not a CWE. Not in CISA KEV on a "
                "live read of catalogVersion 2026.12.16 (1850 entries). No "
                "public proof-of-concept, request pattern or IOC had been "
                "published, and none was sought.",
    },
    "CVE-2014-3704": {
        "score": 7.5,
        "vector": None, "vector_unpublished": True, "cvss2_vector":
        "AV:N/AC:L/Au:N/C:P/I:P/A:P",
        "kev": False, "alias": "Drupalgeddon", "cwe": "CWE-89",
        "note": "Drupal SA-CORE-2014-005, the original Drupalgeddon. "
                "expandArguments() in the Drupal 7 database layer built "
                "placeholder names from array keys, so a bracketed key in "
                "a login form field (name/pass) was SQL injection, fixed "
                "in 7.32 with the same array_values() shape as 9082. "
                "HTTP-117's Drupal-7 leg covers it. CVSS is the 2.0 base "
                "(the 3.x vector was never assigned). Not in the CISA KEV "
                "catalogue (checked 2026-12-02).",
    },
    "CVE-2016-5385": {
        "score": 8.1,
        "vector": "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False, "alias": "httpoxy", "cwe": "CWE-20",
        "note": "httpoxy: PHP-SAPI read the client 'Proxy' header into the "
                "HTTP_PROXY environment variable under CGI/FastCGI, which "
                "libraries use to route outbound requests, so an attacker "
                "redirected the server's own HTTP calls. Drupal 8.0-8.1.6 "
                "was affected (SA-CORE-2016-003), with siblings across Go, "
                "Python and others. HTTP-118 is the generic signal: no "
                "standard client sends a Proxy header. Not in CISA KEV "
                "(checked 2026-12-02).",
    },
    # ---- WordPress core tier (HTTP-120..123) -------------------------
    # All four are in the CISA KEV catalogue. The sandbox could not reach the
    # KEV JSON or NVD directly, so KEV dates and scores come from the vendor
    # advisories and multiple independent write-ups read on 2026-12-02; where
    # sources disagreed the disagreement is recorded rather than averaged.
    "CVE-2026-87902": {
        "score": 8.1,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2026-09-25", "kev_due": "2026-09-28",
        "cwe": "CWE-22",
        "note": "Unauthenticated page-template file inclusion, conditional "
                "RCE. 8.1 is the CVSS v3.1 base; the same advisories give a "
                "CVSS v4 score of 9.2, which is the figure the preflight "
                "carried. Also filed as CWE-98 (PHP include). Affects 4.7.0 "
                "through 7.1.1, fixed in 7.1.2 and backported across every "
                "maintained branch. HTTP-120 inverts the 7.1.2 guard: "
                "get_page_template() now requires 0 === "
                "validate_file($pagename_decoded) before using the decoded "
                "name, and 7.1.2 adds a second layer, "
                "_wp_is_template_path_allowed(), inside locate_template().",
    },
    "CVE-2026-63030": {
        "score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2026-07-21",
        "alias": "wp2shell", "cwe": "CWE-436",
        "note": "The REST batch endpoint built $requests and $matches in "
                "lockstep but skipped $matches for a member whose path failed "
                "wp_parse_url, so every later member ran under the handler "
                "matched for the one after it. Fixed in 7.0.2 (and 6.9.5) by "
                "the single line $matches[] = $single_request, plus a second "
                "guard making serve_request() refuse a fresh top-level cycle "
                "while a dispatch is in flight. One early write-up scored it "
                "7.5; the vendor advisory and the rest say 9.8 Critical.",
    },
    "CVE-2026-60137": {
        "score": 5.9,
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "kev": True, "kev_added": "2026-07-21", "cwe": "CWE-89",
        "below_bar_because_chained_to": "CVE-2026-63030",
        "note": "WP_Query sanitised author__not_in with absint() only when it "
                "was already an array; a scalar was imploded raw into "
                "post_author NOT IN (...). Fixed in 7.0.2 by routing every "
                "value through wp_parse_id_list(). 5.9 is the published v3.1 "
                "base - below the suite's usual bar, but it is in KEV and is "
                "the second half of the wp2shell chain, so it rides HTTP-121 "
                "as the lower-severity trigger. The preflight carried 7.5, "
                "which no source supports.",
    },
    "CVE-2026-119977": {
        "score": 8.1, "vector": None, "vector_unpublished": True,
        "kev": True, "kev_added": "2026-11-03", "cwe": "CWE-362",
        "note": "During a core update WordPress extracted the release into a "
                "predictable staging directory under wp-content/upgrade/, "
                "where the package's own wp-admin/setup-config.php was "
                "web-reachable and ran as a second, unauthenticated "
                "installer. Affects 2.7.0 through 7.1.3; fixed in 7.1.4, "
                "which gives the working directory a random suffix via "
                "get_working_dir_name() and keeps a silencing index.php in "
                "place (confirmed by reading 7.1.1/7.1.2/7.1.3 without it "
                "and 7.1.4/7.1.5 with it). No CVSS vector was published. "
                "HTTP-122 reports the attempt, which is all the wire shows - "
                "winning the race is not visible.",
    },
    "CVE-2026-105519": {
        "score": 8.1,
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True,
        "kev_added": "2026-12-10",
        "kev_due": "2026-12-13",
        "kev_ransomware": False,
        "cwe": "CWE-41",
        "note": "IIS improper resolution of path equivalence. The ASP.NET "
                "4.x ISAPI filter strips a cookieless /(X(...))/ token out "
                "of the raw URL, and on that second pass iisutil.dll's "
                "UlpCleanAndCopyUrlByType records the query start before a "
                "dot-dot segment ahead of the '?' is backed out, so path "
                "and query lengths describe the pre-backup URL - which "
                "walks the request past ASP.NET access rules and returns "
                "protected source. Fixed by the 2026-12-10 out-of-band "
                "Windows updates (Server 2022 20348.6019, Server 2025 "
                "26100.34034); the 2026-12-08 .NET update for NemesIIS does "
                "NOT fix it, and the fix ships in Windows rather than an "
                "Exchange CU. Microsoft rates it Critical and says publicly "
                "disclosed and exploited; the CVE record carries temporal "
                "metrics /E:F/RL:O/RC:C beside the base vector above. "
                "Confirmed 2026-12-11 against the CVE Program record "
                "(published 2026-12-10T19:17:29) and a direct read of "
                "CISA's KEV catalog (catalogVersion 2026.12.10): added "
                "2026-12-10, due 2026-12-13, ransomware Unknown - recorded "
                "as False here, which is the catalog's Unknown and not a "
                "claim that no ransomware uses it. NVD had not enriched the "
                "record at that point. Two independent patch diffs (CyberOK "
                "on iisutil.dll 20348.6016 vs .6019, Equixly on KB5143579) "
                "agree on the root cause. IIS was not run: it cannot run in "
                "this sandbox, so the shape comes from Microsoft's own WAF "
                "rule and those diffs.",
    },
    "CVE-2026-142748": {
        "score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False,
        "cwe": "CWE-94",
        "note": "NemesIIS. ASP.NET classic runtime-compilation code "
                "injection on .NET Framework 3.5 and 4.6.2-4.8.1; ASP.NET "
                "Core and .NET 5+ are NOT affected. A stock IIS site with "
                "the default ASP.NET handlers is enough - no application "
                "code is needed. Fixed 2026-12-08. Metadata confirmed "
                "against NVD on 2026-12-09 (published 2026-12-08T18:23:30, "
                "vulnStatus 'Awaiting Analysis', CVSS from "
                "secure@microsoft.com as Primary). MSRC's record at rev 1 "
                "says 'Exploitation More Likely' with publiclyDisclosed=No "
                "and exploited=No, which PREDATES the public PoC and the "
                "in-the-wild reports and has not been revised - so the "
                "record understates it and is not the ground for anything "
                "here. Not in CISA's KEV catalog as of catalogVersion "
                "2026.12.08 (direct read, 2026-12-09). HTTP-023 keys on the "
                "three structural ingredients, never on injected source.",
    },
    "CVE-2026-145705": {
        "score": 7.5,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "kev": False,
        "cwe": "CWE-125",
        "note": "IIS2Bleed. An HTTP.sys out-of-bounds read in multi-range "
                "replies over HTTP/2 and HTTP/3; HTTP/1.1 is unaffected. "
                "Researchers chain the leaked machineKey to RCE, which is "
                "why HTTP-024 is Critical although the CVE scores 7.5: the "
                "finding is the leak itself on the wire, not an attempt. "
                "Fixed 2026-12-08. Metadata confirmed against NVD on "
                "2026-12-09 (published 2026-12-08T18:24:07, CWE-125, "
                "secure@microsoft.com Primary). Not in CISA's KEV catalog "
                "as of catalogVersion 2026.12.08 (direct read, 2026-12-09). "
                "Visible leg is h2c only: HTTP/3 is QUIC and always out, "
                "and h2 over TLS needs an offload vantage.",
    },
    "CVE-2024-1709": {
        "score": 10.0,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "kev": True,
        "kev_added": "2024-02-22",
        "kev_due": "2024-02-29",
        "kev_ransomware": True,
        "cwe": "CWE-288",
        "note": "ConnectWise ScreenConnect SetupWizard.aspx authentication "
                "bypass. The setup filter compared Request.Path against "
                "'/SetupWizard.aspx' exactly, while ASP.NET serves "
                "/SetupWizard.aspx/<anything> as the same page with the tail "
                "carried in PathInfo, so the check missed it and the setup "
                "wizard opened on an already-configured instance - an "
                "unauthenticated attacker creates an administrator and "
                "reaches RCE through an extension. Fixed in ScreenConnect "
                "23.9.8 (Feb 2024) by testing the resolved handler instead "
                "of the path string; 23.9.7 and earlier are affected. "
                "Metadata and KEV membership confirmed against NVD and a "
                "direct read of CISA's KEV catalog (catalogVersion "
                "2026.12.04, from cisagov's own repository) on 2026-12-06; "
                "ScreenConnect is closed, licence-gated and Windows-only "
                "and was not run. CWE-288 is the CNA's; NVD records "
                "NVD-CWE-Other. HTTP-129 inverts the fix: no ScreenConnect "
                "client sends PathInfo on that page, patched or not, so the "
                "segment boundary the bypass needs is the whole finding.",
    },
    "CVE-2025-11492": {
        "score": 9.6,
        "vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "kev": False,
        "cwe": "CWE-319",
        "note": "ConnectWise Automate agent-server communication could be "
                "configured to use HTTP instead of HTTPS, letting an on-path "
                "actor intercept, modify or replay agent traffic. Fixed in "
                "Automate 2025.9 (2025-10-16), which forces agents onto "
                "HTTPS. Scored 9.6 by the CNA (AV:A/AC:L/S:C); NVD's primary "
                "is 7.5 (AV:A/AC:H/S:U) - the CNA figure is carried here "
                "because it reflects the on-path position this detector "
                "actually observes. Not in CISA's KEV catalog as of "
                "catalogVersion 2026.12.04 (direct read, 2026-12-06). "
                "HTTP-130 is an exposure finding, not a vulnerable verdict: "
                "cleartext /LabTech/ traffic IS the enabling condition, so "
                "seeing it is the whole claim.",
    },
    "CVE-2025-11493": {
        "score": 8.8,
        "vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False,
        "cwe": "CWE-494",
        "note": "ConnectWise Automate agent downloaded code without an "
                "integrity check, so an on-path actor could substitute the "
                "file. Fixed in Automate 2025.9. CNA 8.8 (AV:A); NVD primary "
                "7.5. Not in CISA's KEV catalog as of catalogVersion "
                "2026.12.04 (direct read, 2026-12-06). No finding code of "
                "its own: under TLS it has nothing on the wire at all, and "
                "the cleartext leg where a substitution would ride is the "
                "cleartext_code_fetch annotation on HTTP-130.",
    },
    "CVE-2026-41940": {
        "score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2026-04-30", "kev_due": "2026-05-03",
        "kev_ransomware": True, "cwe": "CWE-306",
        "note": "cPanel & WHM / WP Squared session-file CRLF auth bypass to "
                "RCE. cpsrvd wrote the password from a Basic credential into "
                "the pre-auth session file without filtering control "
                "characters, so a CR/LF in the decoded credential injected "
                "extra key=value lines "
                "(successful_internal_auth_with_timestamp, user=root, "
                "tfa_verified, hasroot) and forged a root session; the "
                "cookie's ,<obhex> tail is stripped so the password is not "
                "re-encoded. Fixed by moving input filtering into the "
                "session-save routine (the stored password is always "
                "encoded) across every maintained track: 11.86.0.41, "
                "11.110.0.97, 11.118.0.63, 11.126.0.54, 11.130.0.19, "
                "11.132.0.29, 11.134.0.20, 11.136.0.5 and later; WP Squared "
                "before 11.136.1.7. Affects cPanel & WHM from 11.40. Mass "
                "exploited since ~2026-02-23 (Mirai, filemanager backdoor); "
                "CISA KEV with known ransomware campaign use. Metadata "
                "confirmed against CIRCL on 2026-12-04 (cisa.gov not "
                "reached from the sandbox; cPanel is closed/licence-gated "
                "and was not run). HTTP-127 inverts the fix: the stored "
                "password now carries no raw control byte, so a CR/LF in a "
                "decoded Basic credential to a cPanel endpoint is the "
                "attack, not legitimate traffic (RFC 7617 section 2 forbids "
                "control characters in a user-id or password).",
    },
    "CVE-2026-137330": {
        "score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss4_score": 9.3,
        "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/"
                        "SC:N/SI:N/SA:N",
        "kev": False, "cwe": "CWE-502",
        "alias": "vBulletin2Shell",
        "note": "Unauthenticated PHP object injection to RCE. A POST to "
                "ajax/render/contententry_editor carries "
                "conversation[attachments][<idx>][settings]; an "
                "[ATTACH=CONFIG] tag in conversation[rawtext] makes "
                "bbcode::parseWysiwyg read that fake attachment's settings, "
                "and the value reaches unserialize() with no allowed_classes "
                "argument, so bundled Guzzle classes become a gadget chain. "
                "Affects < 6.2.2 PL1, 6.2.3 < PL1 and 6.2.4 < PL1. Both "
                "scores are VulnCheck's: the v3.1 9.8 is NVD Primary and the "
                "v4.0 is 9.3. Not listed in KEV by the sources checked "
                "(cisa.gov was unreachable from the sandbox; CIRCL and "
                "OpenCVE both show no KEV entry). vBulletin is closed "
                "commercial source, so the fix is not available as a diff: "
                "the researcher's claim is that the patch makes unserialize "
                "refuse all objects, and the allowed_classes reading is the "
                "write-up's own inference. HTTP-125 therefore keys on the "
                "object, not on the fix, and stays silent on arrays.",
    },
    "CVE-2019-16759": {
        "score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2021-11-03", "kev_due": "2022-05-03",
        "cwe": "CWE-94",
        "note": "Pre-auth RCE in vBulletin 5.0.0 through 5.5.4: a POST to "
                "ajax/render/widget_php evaluates widgetConfig[code]. The "
                "5.5.5 patch makes the AJAX render handler return an empty "
                "template and empty CSS when the template name from the "
                "route is widget_php, and a cleanRegistered step unsets "
                "widgetConfig from the instance and global registered "
                "variables before rendering; a later evalPhp gate only runs "
                "code while the current template is widget_php. The route "
                "check is not limited by user type, so a patched server "
                "renders this request for nobody and no current client sends "
                "it - which is what makes HTTP-126 false-positive-free. KEV "
                "ransomware use is recorded as Unknown, so no ransomware "
                "flag is set here.",
    },
    "CVE-2026-93485": {
        "score": 7.1,
        # The preflight and the write-ups published only the first five
        # metrics of the v3.1 vector (AV:N/AC:L/PR:N/UI:R/S:C); the impact
        # triad was not published, so it is not invented here. The string is
        # stored exactly as published and flagged partial.
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C",
        "vector_partial": True,
        "kev": False, "cwe": "CWE-79",
        "alias": "Comment2Shell",
        "note": "Unauthenticated stored XSS in wpautop(). An anonymous "
                "comment keeps a blockquote with a cite attribute through "
                "the comment kses set; a raw CR or LF inside the quoted cite "
                "value survives kses and reaches wpautop, whose "
                "'|<p><blockquote([^>]*)>|i' regex stops at the '>' of the "
                "' <!-- wpnl --> ' placeholder that wp_replace_in_html_tags "
                "injects for the newline, inserting '><p>' inside the cite "
                "value and spilling following markup into the tag. Chains to "
                "admin session hijack and RCE when an admin views the "
                "comment (hence UI:R, S:C). Affects 4.7 through 7.1.0; fixed "
                "in 7.1.1 by a one-line regex that skips quoted strings: "
                "'!<p><blockquote((?:[^>\"\\']|\"[^\"]*\"|\\'[^\\']*\\')*)>!i'. "
                "Confirmed as the ONLY change on the comment render path "
                "(kses.php, comment.php, comment-template.php byte-identical "
                "7.1.0->7.1.1) and measured against both trees under PHP 8.3 "
                "in the sandbox on 2026-12-03. Not in KEV; public PoC exists. "
                "7.1 is the published v3.1 base.",
    },
    "CVE-2024-23653": {
        "score": 9.8,
        "vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False, "cwe": "CWE-863",
        "note": "BuildKit \"Leaky Vessels\" entitlement bypass, fixed in "
                "BuildKit v0.12.5. The gateway's interactive container API "
                "(Run and Exec) performed no entitlement check, so a build "
                "could start a privileged or host-network process without "
                "having been granted security.insecure or network.host at "
                "Solve time. The fix adds validateEntitlements in "
                "solver/llbsolver/bridge.go, and HTTP-108 is that same "
                "comparison read off the wire. Scoring disagrees and the "
                "difference matters for triage: NVD carries 9.8 with the "
                "3.0 vector recorded above, while Red Hat's draft entry "
                "gives 7.0 at CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H "
                "on the view that reaching the gateway API already implies "
                "local access to a build. Which is right depends on whether "
                "the daemon's gRPC port is exposed, which is the thing "
                "httpwatch can see. The three other Leaky Vessels CVEs are "
                "not covered: CVE-2024-21626 is HTTP-105, and "
                "CVE-2024-23651 and CVE-2024-23652 are mount-cache and "
                "path-traversal bugs with no wire-visible discriminator "
                "that clears the false-positive bar.",
    },
    "CVE-2024-41110": {
        "score": 9.9,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        "kev": False, "cwe": "CWE-187",
        "note": "Docker Engine AuthZ plugin bypass, fixed in 23.0.14, "
                "25.0.6, 26.1.5 and 27.1.1 - those commits (fc274cd2, "
                "5282cb25, Nov/Dec 2018) finally cherry-picked onto the "
                "19.03-and-later branches. Two wire legs, both measured "
                "against moby v26.1.4 and v27.1.1: chunked framing, because "
                "the pre-fix gate was r.ContentLength > 0 and Go reports -1 "
                "for chunked (HTTP-106); and a raw target ending in /auth, "
                "because the pre-fix endpoint test was "
                "strings.HasSuffix(r.RequestURI, \"/auth\") (HTTP-107). The "
                "advisories' \"Content-Length set to 0\" is not a bypass: "
                "measured, Go hands the handler an empty body and treats "
                "the trailing bytes as the next pipelined request. Exploiting "
                "it needs an AuthZ plugin loaded, which is not visible on "
                "the wire. NOT in the CISA KEV catalog. OSV also lists "
                "CWE-444 and CWE-863; CWE-444 fits the chunked leg.",
    },
    "CVE-2026-90436": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2026-11-18", "kev_due": "2026-11-21",
        "cwe": "CWE-470",
        "note": "Apache Axis 1.x deserializes an inbound SOAP Fault and "
                "loads the class named in <detail><exceptionName> before "
                "any type check. Affected 0 through 1.4; Axis 1.x is EOL "
                "and Apache does not expect to release a 1.x fix, though "
                "the hardening commit 41f3b4e8 exists upstream. The score "
                "recorded is CISA-ADP's (NVD secondary); Red Hat carries a "
                "DRAFT 8.1 differing only in AC:H, and the Apache CNA "
                "record has no CVSS metrics at all. Embedded in N-central "
                "with the Legacy API enabled (removed in 2026.4 HF3, "
                "2026.4.1.39) and in Confluence Data Center (fixed "
                "9.2.28). Checked 2026-11-24.",
    },
    "CVE-2026-132825": {
        "score": 7.4, "vector": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False, "cwe": "CWE-122", "alias": "Ruby2Shell",
        "note": "Ruby heap overflow during case conversion of a single-byte "
                "legacy encoding; one byte written out of bounds per 0xDF. "
                "Affected before 3.3.14, 3.4.0-3.4.12, 4.0.0-4.0.9; 3.2 and "
                "earlier are EOL and get no fix. The score recorded here is "
                "the CNA's, published 2026-11-19, and its AV:L/AC:H "
                "disagrees with Red Hat's DRAFT 9.8 at AV:N/AC:L. The "
                "network vector is the operative one for this module, "
                "because Rack::MethodOverride reaches the conversion "
                "pre-auth from a form field; NVD had not finished analysis "
                "at pin time (status Received, checked 2026-11-24), so the "
                "CNA score is recorded rather than a derived one.",
    },
    "CVE-2025-25613": {
        "score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "kev": False, "cwe": "CWE-312",
        "note": "FS S3150-8T2F firmware < 2.2.0D sends base64 username and "
                "password in a cookie on every POST.",
    },
    "CVE-2023-44487": {
        "score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "kev": True, "kev_added": "2023-10-10", "alias": "HTTP/2 Rapid Reset",
        "note": "Protocol-level: no patch removes RST_STREAM, only limits it.",
    },
    "CVE-2023-33953": {
        "score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "kev": False,
        "note": "gRPC HPACK: unbounded buffering, O(n^2) parse, varint zero-pad.",
    },
    "CVE-2023-32731": {
        "score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "kev": False,
        "note": "gRPC skipped the rest of an HPACK frame after a size error.",
    },
    "CVE-2023-1428": {
        "score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "kev": False,
        "note": "gRPC C++ abort() on te/:scheme/grpclb_client_stats once the "
                "header list passes 8 KiB.",
    },
    "CVE-2026-42584": {
        "score": 9.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H",
        "kev": False,
        "note": "Netty HttpObjectDecoder keeps a conflicting Content-Length on "
                "HTTP/1.0 requests (the 1.1-only guard).",
    },
    # Pinned 2026-11-16 against NVD and the vendor records. Where sources
    # disagree the catalog carries the figure of record AND the dissent,
    # the same discipline tlswatch applies to SWEET32 and CVE-2018-0732.
    "CVE-2026-2332": {
        "score": 9.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "kev": False, "disputed": True,
        "dissent": "Red Hat 7.4, CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N "
                   "(AC:H rather than AC:L)",
        "note": "Jetty terminates chunk-extension parsing at CRLF inside an "
                "unclosed quoted string ('funky chunks'). NVD 9.1; Red Hat "
                "rates the attack complexity higher. Above the bar either way.",
    },
    "CVE-2026-42585": {
        "score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "kev": False, "disputed": True,
        "dissent": "GitHub (CNA) 6.5, "
                   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "note": "Netty quoted-string parsing in chunk extensions. NVD 7.5, "
                "GitHub as CNA 6.5. Clears the 6.5 bar on either figure.",
    },
    "CVE-2026-69205": {
        "score": 8.7, "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
        "kev": False,
        "note": "http4s Ember matched Transfer-Encoding with a case-sensitive "
                "substring test, against RFC 9112 7. Scored by GitHub as CNA; "
                "scope-changed, which is why it outscores its siblings.",
    },
    # Pinned 2026-11-22. Both scores are the PHP security team's own CVSS 4.0
    # figures, confirmed by Tenable's advisory round-up; NVD carries no CVSS
    # 3.1 vector for either, so none is invented here. An earlier 10.0 that
    # circulated before release was withdrawn by the PHP Foundation.
    "CVE-2026-109618": {
        "score": 9.2, "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "cvss_version": "4.0",
        "kev": True, "kev_added": "2026-10-26", "kev_due": "2026-10-29",
        "alias": "PHP2Shell (OOM corruption)",
        "note": "Out-of-memory during partial initialisation of internal "
                "request data leaves cleanup treating that data as valid. "
                "Exploited in the wild. Fixed in 8.2.35, 8.3.36, 8.4.27, "
                "8.5.12; source backports only for 7.4-8.1; nothing for "
                "5.4-7.3. httpwatch sees the memory-disclosure stage of the "
                "public chains, not the host's patch level.",
    },
    "CVE-2026-109619": {
        "score": 9.2, "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "cvss_version": "4.0",
        "kev": True, "kev_added": "2026-10-26", "kev_due": "2026-10-29",
        "alias": "PHP2Shell (stale global state)",
        "note": "Use-after-free: state left by one request points at freed "
                "memory a later request on the same worker reaches. PHP's "
                "advisory lists memory disclosure as a confirmed impact. "
                "Sources split on which of the pair owns the Set-Cookie "
                "leak - Datadog places it in CVE-2026-109618's exploit "
                "requirements, PHP records disclosure under this one - so "
                "HTTP-048 is attributed to the pair and never to one ID.",
    },
    "CVE-2026-42580": {
        "score": 6.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
        "kev": False, "disputed": True,
        "dissent": "SUSE 7.3; Red Hat 6.5 with "
                   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "note": "Netty's chunk size parser silently overflows int (CWE-190 + "
                "CWE-444). Sits exactly ON the 6.5 bar. NOTE: this CVE was "
                "originally recorded here as CVE-2026-41417, which is a "
                "different Netty bug - see DEFERRED_CVES.",
    },
}

# Pinned 2026-11-22 against the vendor and CNA records.
CVE_CATALOG.update({
    # --- Tier E -----------------------------------------------------------
    "CVE-2014-6271": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2021-11-03", "alias": "Shellshock",
        "note": "bash imports a function from an environment variable whose "
                "value begins with the four bytes '() {'. A CGI server copies "
                "every request header into an HTTP_* variable, so the header "
                "value is the delivery vehicle. Fixed by bash 4.3 patch 25; "
                "patch 27 renames imports to BASH_FUNC_name%% and closes the "
                "path. Measured here on bash 5.2.21: the prefix is exactly "
                "those four bytes - no-space, double-space and leading-space "
                "forms are not imported.",
    },
    "CVE-2014-7169": {
        "score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
        "kev": True, "kev_added": "2022-05-03",
        "note": "The incomplete-fix sibling: parser state survives the "
                "patch-25 check. Same four-byte prefix on the wire.",
    },
    "CVE-2014-6277": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False,
        "note": "Function-import parser abuse, uninitialised memory. Same "
                "four-byte prefix. Not separately listed in CISA KEV; the "
                "family entry is CVE-2014-6271.",
    },
    "CVE-2014-6278": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False,
        "note": "Command execution through the function-import path with the "
                "'() { _; } >_[$($())] {' shape, which still begins with the "
                "same four bytes. Not separately in CISA KEV.",
    },
    "CVE-2014-7186": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False,
        "note": "redir_stack parser overflow reached through function import. "
                "Not separately in CISA KEV.",
    },
    "CVE-2014-7187": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False,
        "note": "Nested-loop off-by-one reached through function import. Not "
                "separately in CISA KEV.",
    },
    "CVE-2026-114938": {
        "score": 9.2, "vector": None, "vector_unpublished": True,
        "cvss_version": "4.0",
        "kev": False, "alias": "Java4Shell",
        "disputed": True,
        "dissent": "Oracle 8.1 under CVSS 3.1 in the November CSPU",
        "note": "HotSpot AVX-512 Base64 intrinsic heap overflow, 62-63 bytes "
                "past a heap array. Calif scored it 9.2 under CVSS 4.0 but "
                "published NO vector string, so none is recorded here rather "
                "than one being invented to match the other entries. NOT in "
                "CISA KEV as of 2026-11-22 (probing reported, no confirmed "
                "compromise). Affected: OpenJDK 17.0.6+ and every release "
                "from 18 on, x86-64 with AVX-512 VBMI only; Java 8, 11, "
                "17.0.0-17.0.5 and ARM64 are not affected. Fixed in "
                "17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1. The CPU and JVM "
                "preconditions are host state and are not on the wire.",
    },
    # --- Tier F -----------------------------------------------------------
    "CVE-2025-55182": {
        "score": 10.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "kev": True, "kev_added": "2025-12-05", "kev_due": "2025-12-26",
        "alias": "React2Shell",
        "note": "React Server Components Flight protocol resolved references "
                "through inherited properties. The fix makes requireModule "
                "return a value only when hasOwnProperty.call(moduleExports, "
                "name) holds - own-property-only resolution. Affected: "
                "react-server-dom-{webpack,parcel,turbopack} 19.0, 19.1.0, "
                "19.1.1, 19.2.0; fixed 19.0.1, 19.1.2, 19.2.1.",
    },
    "CVE-2025-66478": {
        "score": 10.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "kev": False,
        "note": "The Next.js-side identifier for the same defect. Affected: "
                "Next.js 15.x, 16.x and 14.3.0-canary.77 onward; 13.x, 14.x "
                "stable, the Pages Router and the Edge Runtime are not "
                "affected. Fixed in 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, "
                "15.5.7 and 16.0.7. CISA listed the upstream React ID, not "
                "this one, so kev is False here and True on CVE-2025-55182: "
                "one defect, two records, and the catalog says which is "
                "which rather than copying the flag across.",
    },
    "CVE-2022-22965": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2022-04-04", "alias": "Spring4Shell",
        "note": "Spring DataBinder binds a request parameter whose name is a "
                "bean property path, and a path through 'class' reaches "
                "getClass() and then reflective JVM internals. Needs JDK 9+; "
                "the public chain also needs a Tomcat WAR deployment. Fixed "
                "in Spring Framework 5.3.18 and 5.2.20.",
    },
    "CVE-2010-1622": {
        "score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "kev": False,
        "note": "The ancestor: class.classLoader reachable through the same "
                "data binder. Covered by the same rule at no extra cost, "
                "which is why it is attributed rather than left unlisted.",
    },
    "CVE-2017-5638": {
        "score": 10.0, "vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "kev": True, "kev_added": "2021-11-03",
        "alias": "Struts S2-045 / S2-046",
        "note": "OGNL injection through the Jakarta multipart parser in "
                "Apache Struts 2, and the entry point of the 2017 Equifax "
                "breach. Struts tracks two advisories under this one CVE: "
                "S2-045 (Content-Type) and S2-046 (Content-Disposition "
                "filename). Affected 2.3.5-2.3.31 and 2.5-2.5.10; fixed "
                "2.3.32 and 2.5.10.1. Three conditions, all set by the "
                "victim's own code, pinned from the shipped source on "
                "2026-11-23 - see the module comment above HTTP-084.",
    },
    # --- Exchange "Proxy" family ------------------------------------------
    "CVE-2021-26855": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2021-11-03", "alias": "ProxyLogon",
        "note": "Pre-auth SSRF in the Exchange client-access front end, "
                "exploited at scale by HAFNIUM; patched March 2021. The "
                "front end picks a back end from the X-BEResource cookie and "
                "builds the back-end URL by concatenation, so path syntax in "
                "the host portion redirects the request. The patch added "
                "Uri.CheckHostName on the host portion - HTTP-086 is that "
                "check, inverted. The chained CVE-2021-26858/CVE-2021-27065 "
                "write stage has no code of its own: when the redirected "
                "request is the OAB virtual-directory reset, HTTP-086 "
                "carries a proxylogon_stage annotation instead.",
    },
    "CVE-2021-34473": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2021-11-03", "alias": "ProxyShell",
        "note": "Pre-auth path confusion. The front end decides a request is "
                "an autodiscover v2 request from Url.AbsolutePath, then "
                "strips the explicit-logon address out of Url.AbsoluteUri - "
                "and that mismatch is the bug. Chained with CVE-2021-34523 "
                "and CVE-2021-31207, neither of which is covered.",
    },
    "CVE-2022-41040": {
        "score": 8.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        "kev": True, "kev_added": "2022-10-03", "alias": "ProxyNotShell",
        "note": "The authenticated repeat of the same explicit-logon "
                "construct, chained with CVE-2022-41082 for RCE. Microsoft's "
                "interim URL-rewrite mitigations were bypassed twice, both "
                "times because they matched the raw URL; HTTP-087 keys on "
                "the strip condition instead and ignores the target.",
    },
    # --- SharePoint ToolShell ---------------------------------------------
    "CVE-2025-49706": {
        "score": 6.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "kev": True, "kev_added": "2025-07-22", "alias": "ToolShell (auth bypass)",
        "note": "PostAuthenticateRequestHandler skips the unauthorized-access "
                "checks when the Referer matches a sign-out page. Fixed by "
                "the July 2025 updates; machine-key rotation is also required "
                "because forged ViewState survives patching.",
    },
    "CVE-2025-53771": {
        "score": 6.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "kev": False, "alias": "ToolShell (bypass of the July 8 patch)",
        # 6.3 is below httpwatch's 6.5 scope bar. It is in scope anyway
        # because it is not a standalone vulnerability: it is the bypass
        # that re-opens CVE-2025-49706, and the chain terminates in
        # CVE-2025-53770 at 9.8. The exemption is per-CVE and names the
        # terminal CVE, so the bar cannot erode by accident - the self-test
        # requires that terminal CVE to be in the catalog and to clear the
        # bar on its own.
        "below_bar_because_chained_to": "CVE-2025-53770",
        "note": "The July 8 patch tested whether the requested path ends with "
                "'ToolPane.aspx'; appending a '/' defeated it. July 20 "
                "replaced that with an allowlist of paths permitted with a "
                "sign-out referrer, which ToolPane.aspx is not on. HTTP-088 "
                "matches the path by SEGMENT, so both the original and the "
                "trailing-slash form are covered.",
    },
    "CVE-2026-126714": {
        # Scored 9.2 under CVSS 4.0 by PHP as CNA; NVD has published no score
        # of its own. Vector recorded because the AT:P (attack requirements
        # present) term is the race this rule cannot see.
        "score": 9.2, "cvss_version": "4.0",
        "vector": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/"
                  "SC:N/SI:N/SA:N",
        "kev": False, "alias": "phpAfterShell",
        "fixed": "8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0",
        "note": "PHP's file session handler rewrites a session file in "
                "place, so an interrupted update can leave a mix of old and "
                "new bytes. The unauthenticated way in is upload-progress "
                "handling, which writes session state before the target "
                "script runs. PHP 8.1 and older are end of life and get no "
                "fix; the code dates to PHP 4.1.0. Verified in php-src: the "
                "fixed releases also flip session.upload_progress.enabled "
                "from \"1\" to \"0\", though it stays ZEND_INI_PERDIR and "
                "can be re-enabled per directory.",
    },
    "CVE-2024-53677": {
        "score": 9.8, "cvss_version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False, "alias": "Struts S2-067",
        "affects": "Struts 2.0.0-2.3.37, 2.5.0-2.5.33, 6.0.0-6.3.0.2",
        "fixed": "6.4.0",
        "note": "FileUploadInterceptor turns a file part named F into the "
                "properties F, F+ContentType and F+FileName and sets them "
                "on the action. The exploit sends a second parameter that "
                "overwrites one of them. Upgrading to 6.4.0 is not enough "
                "on its own: an application still wired to the old "
                "FileUploadInterceptor stays exposed, which is one reason "
                "there is no version oracle worth reading on the wire.",
    },
    "CVE-2023-50164": {
        "score": 9.8, "cvss_version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False, "alias": "Struts S2-066",
        "affects": "Struts 2.0.0-2.5.32, 6.0.0-6.3.0.1",
        "fixed": "2.5.33, 6.3.0.2",
        "note": "The predecessor of S2-067, through the same mechanism "
                "reached by a case variant of the property name. One rule "
                "covers both, because the comparison is case-insensitive.",
    },
    "CVE-2013-2251": {
        "score": 9.8, "cvss_version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2022-03-25", "alias": "Struts S2-016",
        "affects": "Struts 2.0.0-2.3.15", "fixed": "2.3.15.1",
        "note": "DefaultActionMapper treats a parameter name beginning "
                "action:, redirect: or redirectAction: as a navigation "
                "instruction and puts the remainder through variable "
                "translation, which evaluates ${...} and %{...}. The "
                "prefixes are matched as case-sensitive text.",
    },
    "CVE-2016-3081": {
        "score": 8.1, "cvss_version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2026-10-08", "alias": "Struts S2-032",
        "affects": "Struts 2.3.19-2.3.20.2, 2.3.21-2.3.24.1, "
                   "2.3.25-2.3.28, with Dynamic Method Invocation enabled",
        "fixed": "2.3.20.3, 2.3.24.3, 2.3.28.1",
        "note": "With DMI enabled, a parameter name beginning method: "
                "names the method to call and the remainder was evaluated "
                "as OGNL. A legitimate DMI button always puts a Java method "
                "name there, and running code needs #, @ or ( - none of "
                "which can appear in a Java identifier. Whether DMI is "
                "enabled is not on the wire, so this is attack detection "
                "only.",
    },
    "CVE-2021-44228": {
        "score": 10.0, "cvss_version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "kev": True, "kev_added": "2021-12-10", "alias": "Log4Shell",
        "affects": "Log4j 2.0-beta9 through 2.14.1",
        "note": "A JNDI lookup in any field Log4j interpolates. The "
                "obfuscation is Log4j's own lookup grammar, which is why "
                "this is walked rather than string-matched.",
    },
    "CVE-2021-45046": {
        "score": 9.0, "cvss_version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "kev": True, "kev_added": "2021-12-10",
        "alias": "Log4Shell incomplete fix (context lookups)",
        "note": "The incomplete fix in 2.15.0. The attacker's carrier field "
                "still holds the jndi lookup, so the same rule covers it.",
    },
    "CVE-2022-42889": {
        # Not in KEV. The CISA KEV feed is unreachable from the build
        # sandbox, so this is recorded from vendor databases rather than
        # from the feed, and no kev_date is claimed.
        "score": 9.8, "cvss_version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": False, "alias": "Text4Shell",
        "affects": "Apache Commons Text 1.5 through 1.9",
        "fixed": "1.10.0",
        "note": "StringSubstitutor.createInterpolator() resolves script, "
                "url and dns lookups. 1.10.0 disables those three in the "
                "default lookup set rather than removing the code. No "
                "confirmed in-the-wild exploitation; public PoCs only, and "
                "the 9.8 score is widely held to overstate real-world "
                "exploitability, which depends on an application passing "
                "attacker text to an interpolator.",
    },
    "CVE-2025-53770": {
        "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True, "kev_added": "2025-07-20",
        "alias": "ToolShell (deserialization bypass)",
        "note": "The deserialization half, reached through the auth bypass "
                "HTTP-088 detects. The payload itself is NOT matched: "
                "MSOtlPn_DWP is free-form WebPart markup carrying a Base64 "
                "compressed serialized DataSet.",
    },
    # --- Tier G -----------------------------------------------------------
    "CVE-2026-111497": {
        "score": 9.2,
        "vector": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "cvss_version": "4.0",
        "kev": True, "kev_added": "2026-10-27", "kev_due": "2026-11-10",
        "alias": "Node2Shell / HTTP2Shell / Brotli2Shell",
        "cwe": "CWE-252", "disputed": True,
        "dissent": "Microsoft 8.1 under CVSS 3.1 for the .NET surface",
        "note": "Out-of-bounds write in Google's reference Brotli decoder "
                "(c/dec/decode.c), scored 9.2 by Google as CNA. A block "
                "switch for a category declaring one block type returned the "
                "same status as 'needs more input', so the decoder kept "
                "buffering and overran - CWE-252. Affected Brotli 1.0.3 "
                "through 1.2.0; fixed 1.0.10, 1.1.1, 1.2.1, and in Node "
                "22.23.4 / 24.22.1 / 26.12.1, Bun 1.4.4, PyPI Brotli 1.2.1, "
                "brotlicffi 1.2.1.0. Node 20, 23 and 25 are end-of-support "
                "with no fix. Commit 0ed4268a makes a patched decoder return "
                "BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH, which is the "
                "oracle HTTP-090 reads; that commit ships no test vector.",
    },
})

# CVEs considered and deliberately NOT detected, with the reason.  The
# self-test asserts this is disjoint from the detected set and that every
# reason is substantive (ciscoguard DEFERRED_CVES pattern).
DEFERRED_CVES: Dict[str, str] = {
    "CVE-2024-23651": (
        "BuildKit \"Leaky Vessels\", the cache-mount race. The wire "
        "carries two ordinary mount requests inside the LLB graph; "
        "whether they collide is timing inside the daemon, not a "
        "property of either request. There is no condition to test, "
        "and a rule keyed on concurrent cache mounts would fire on "
        "ordinary parallel builds. The sibling CVE-2024-23653 is "
        "HTTP-108 and CVE-2024-21626 is HTTP-105."
    ),
    "CVE-2024-23652": (
        "BuildKit \"Leaky Vessels\", the container-teardown traversal. "
        "The malicious path is a mount destination inside the build "
        "definition, and a mount destination containing .. is not by "
        "itself abnormal - the daemon's own cleanup is what resolves it "
        "outside the container. Nothing on the wire separates a "
        "triggering request from a legitimate one, so detecting it "
        "would mean guessing. Out on the false-positive bar, not for "
        "want of a decoder."
    ),
    "CVE-2026-86207": (
        "N-central's second stage, which the published analysis says is "
        "only reachable through the CVE-2026-86206 bypass. HTTP-099 "
        "detects that doorway, so a separate rule would fire on the same "
        "request for the same reason. Covered at its entry point rather "
        "than deferred for want of a mechanism."
    ),
    "CVE-2026-18556": (
        "N-central. No mechanism has been published, so there is no "
        "condition to test. Registering a rule on the product name alone "
        "would be a posture guess dressed as a detection."
    ),
    "CVE-2026-18577": (
        "N-central. No mechanism has been published, so there is no "
        "condition to test, and nothing distinguishes a triggering request "
        "from an ordinary one."
    ),
    "CVE-2026-86218": (
        "N-central. No mechanism has been published. Deferred until the "
        "vendor or an analysis names the field, and not pursued further: "
        "working it out from the appliance would be exploitation research."
    ),
    "CVE-2013-2248": "Struts S2-017, the open-redirect half of the same "
                     "DefaultActionMapper change. Not in KEV and not RCE.",
    "CVE-2016-3087": "Struts S2-033, a REST-plugin sibling of S2-032. Not "
                     "in KEV and not walked.",
    "CVE-2016-4438": "Struts S2-037, a REST-plugin sibling of S2-032. Not "
                     "in KEV and not walked.",
    "CVE-2021-45105": "Log4j recursion DoS. NVD scores it below this "
                      "module's 6.5 bar. The lookup walker's budget handles "
                      "the self-referential shape safely and emits a "
                      "walker_budget_exceeded signal, but no finding.",
    "CVE-2021-44832": "Log4j JDBC appender RCE. Needs control of the "
                      "logging configuration, not of the wire.",
    "CVE-2026-47291": (
        "HTTP.sys TLS header-line record flood. Assigned to tlswatch on "
        "2026-10-31: it is port-agnostic http.sys over TLS, and the record "
        "layer is tlswatch's to read. Not a cleartext observation."
    ),
    "CVE-2023-4785": (
        "gRPC accept-loop error handling under fd exhaustion. The wire shows "
        "ordinary connection attempts; nothing distinguishes the triggering "
        "flood from load. No observable artifact."
    ),
    "CVE-2024-7246": (
        "gRPC HPACK table poisoning. NVD 5.3, below the 6.5 bar, and Red Hat "
        "scores it lower still at 4.8."
    ),
    "CVE-2023-32732": (
        "gRPC base64 error on -bin suffixed headers. 5.3, below the bar."
    ),
    "CVE-2026-41417": (
        "Netty request-line validation bypass via setUri(): attacker input "
        "reaching that API permits CRLF injection. Deferred on two grounds. "
        "The defect is in an application's use of a library API, not in "
        "anything on the wire - what crosses is an ordinary injected request, "
        "already caught generically by HTTP-009 and HTTP-011 with no CVE "
        "attribution needed. And the CNA scores it 5.3, below the bar (Red "
        "Hat 6.5, NVD none). It was briefly mis-attributed to HTTP-004 as the "
        "chunk-size overflow; that bug is CVE-2026-42580."
    ),
    "CVE-2026-115560": (
        "PHP session-handler RCE vector. Two config preconditions must both "
        "hold (session.upload_progress enabled, AND the application sets "
        "session.serialize_handler to php_binary or php_serialize then "
        "switches it to php with ini_set() before session_start()). The "
        "advisory describes no distinguishing artifact in the request or the "
        "response, and the trigger is entirely host configuration, so "
        "nothing crosses the wire to observe."
    ),
    "CVE-2017-9791": (
        "Struts 2 Showcase OGNL through a Struts 1 action wrapper. The "
        "expression arrives in an ordinary form field, which is free-form, "
        "and the opener alone is the Confluence-class false positive this "
        "module refuses. No fixed shape at the load-bearing bytes."
    ),
    "CVE-2018-11776": (
        "Struts S2-057: OGNL in the URL namespace. Reachable only when the "
        "action configuration omits a namespace and uses a wildcard mapping, "
        "which is host configuration and not on the wire, and the expression "
        "sits in a free-form path segment. Each Struts OGNL CVE needs its "
        "own walk; this one has no fixed wire shape."
    ),
    "CVE-2020-17530": (
        "Struts S2-061: forced double OGNL evaluation through a tag "
        "attribute. The expression is in free-form application parameters "
        "whose names depend on the app's own tags, so there is no fixed "
        "field and no fixed shape."
    ),
    "CVE-2022-26134": (
        "Confluence OGNL injection. Kept here as the contrast that defines "
        "the Struts gate: it has a SINGLE opener in a free-form path, which "
        "collides with real unrendered-template traffic. Struts S2-045 "
        "stacks three fixed conditions set by the victim's own code, which "
        "is why one is in and the other is not."
    ),
    # ---- ConnectWise tier (Preflight W). Ten CVEs walked, all OUT; the
    # grounds are per-CVE, not a blanket vendor verdict.
    "CVE-2026-84869": (
        "ScreenConnect client-side flaw (9.9, KEV 2026-09-11). The traffic "
        "travels over the relay on 8041, a proprietary AES-256 protocol, "
        "and the server is unaffected - nothing structural is on the wire "
        "httpwatch can see. Reopens on a published relay-protocol decode "
        "showing file-transfer actions in cleartext. The SCKit rogue-relay "
        "activity tied to it is IOC-feed territory (relay domains and IPs), "
        "not a structural rule."
    ),
    "CVE-2024-1708": (
        "ScreenConnect ZipSlip path traversal (8.4, KEV 2026-04-28, known "
        "ransomware use). Post-authentication, and the authentication it "
        "needs is reached through CVE-2024-1709, which HTTP-129 already "
        "flags on the same server. Detecting it on its own would mean "
        "inflating upload bodies to inspect archive entry names - a body "
        "sink this module does not have and a cost that buys nothing the "
        "1709 finding does not already give an operator. No reopener as a "
        "rule of its own."
    ),
    "CVE-2025-3935": (
        "ScreenConnect ViewState deserialization (KEV 2025-06-02). The "
        "ViewState is validly signed with the machine keys the attacker "
        "already stole, so the request is cryptographically indistinguishable "
        "from a legitimate one, and the gadget chain inside it is "
        "attacker-chosen - matching it would be the signature engine this "
        "module rejects. No reopener."
    ),
    "CVE-2026-3564": (
        "ScreenConnect (9.0). A token forged with the real machine keys is "
        "byte-for-byte indistinguishable from a legitimate one, so there is "
        "no zero-FP discriminator. No reopener."
    ),
    "CVE-2025-11493": (
        "Automate agent code download without an integrity check (8.8 CNA). "
        "No code of its own: under TLS it has nothing on the wire at all, "
        "and the cleartext leg where a file substitution would ride is the "
        "cleartext_code_fetch annotation on HTTP-130, which fires on a PE "
        "or MSI/OLE magic in a /LabTech/ response body."
    ),
    "CVE-2026-9089": (
        "ConnectWise Automate agent (8.8). The same no-integrity-check "
        "class as CVE-2025-11493: a malicious component looks like any "
        "other component on the wire. The cleartext leg it would ride is "
        "already HTTP-130."
    ),
    "CVE-2026-6066": (
        "Automate Solution Center. Disclosure ceiling: the advisory names "
        "no host, port or path, so there is nothing to key on. Reopens on a "
        "pre-2026.4 capture naming the connections."
    ),
    "CVE-2026-0695": (
        "ConnectWise Manage/PSA (8.7). Authenticated stored XSS in a "
        "free-form field, carried over HTTPS. Manage is not in the tier at "
        "all: every 2025-2026 PSA CVE walked is authenticated, sits in a "
        "free-form field and travels under TLS."
    ),
    "CVE-2026-0696": (
        "ConnectWise Manage/PSA. A missing HttpOnly flag, visible only in a "
        "Set-Cookie inside TLS."
    ),
    "CVE-2025-7204": (
        "ConnectWise Manage/PSA. Authenticated information disclosure whose "
        "requests look like ordinary application traffic."
    ),
    "CVE-2021-27065": (
        "The ProxyLogon post-auth file write (7.8, KEV 2021-11-03). No code "
        "of its own: it arrives through the request HTTP-086 already flags "
        "and the written path and body are free-form. Its one fixed-grammar "
        "stage, the OAB virtual-directory reset through the SSRF, is the "
        "proxylogon_stage annotation on HTTP-086."
    ),
    "CVE-2021-26858": (
        "The other ProxyLogon post-auth file write (7.8, KEV 2021-11-03). "
        "Same verdict as CVE-2021-27065: no code of its own, and the reset "
        "stage the two share is the proxylogon_stage annotation on HTTP-086."
    ),
    "CVE-2021-26857": (
        "ProxyLogon Unified Messaging deserialization (7.8, KEV 2021-11-03). "
        "No fixed-grammar stage marker - the gadget payload is all there is, "
        "and matching it would be the rejected signature engine. HTTP-086 "
        "alone covers the SSRF that reaches it; no annotation."
    ),
    "CVE-2021-31207": (
        "The ProxyShell mailbox-export-to-webshell stage. Free-form "
        "PowerShell and a free-form UNC path, reached through the request "
        "HTTP-087 already flags."
    ),
    "CVE-2022-41082": (
        "The ProxyNotShell PowerShell-remoting RCE stage. Free-form "
        "serialized PowerShell, reached through the request HTTP-087 "
        "already flags."
    ),
    "CVE-2022-41080": (
        "OWASSRF. A different Exchange SSRF that does NOT use the "
        "autodiscover endpoint, so neither HTTP-086 nor HTTP-087 covers "
        "it. Not walked; it needs its own preflight rather than being "
        "folded into these two by assumption."
    ),
    "CVE-2021-34523": (
        "The ProxyShell privilege-elevation stage (Exchange PowerShell "
        "backend). No distinguishing wire shape of its own - it is reached "
        "through the request HTTP-087 flags."
    ),
    "CVE-2020-7768": (
        "grpc-js prototype pollution via loadPackageDefinition. The defect is "
        "in a local API call, not in anything that crosses the wire."
    ),
}


def finding_codes() -> List[str]:
    return sorted(FINDING_REGISTRY)


# ---------------------------------------------------------------------------
# Capture filter
# ---------------------------------------------------------------------------

def build_bpf(tcp_ports: Sequence[int]) -> str:
    """Build the capture filter.

    IPv4 stays port-scoped so the kernel rejects what it can. IPv6 is admitted
    by a bare `ip6` term and the port decision is made after dissection,
    because libpcap's `tcp port N` reads the Next Header field at a fixed
    offset and any extension header puts something other than 6 there - the
    frame is then dropped before the dissector sees it. Measured for tlswatch
    in Sept 2026: a port-only filter matched 2 of 6 probe packets, this shape
    matched all 6.

    The cost is explicit: on an IPv6-heavy segment every IPv6 frame is copied
    to userspace and dropped in Python. That is the price of not silently
    missing HTTP on any link using extension headers.
    """
    if not tcp_ports:
        raise ValueError("at least one TCP port is required")
    ports = sorted({int(p) for p in tcp_ports})
    for p in ports:
        if not 1 <= p <= 65535:
            raise ValueError(f"port out of range: {p}")
    v4 = " or ".join(f"tcp port {p}" for p in ports)
    return f"({v4}) or ip6"


DEFAULT_TCP_PORTS = (80, 8080, 8000, 8888, 5985, 50051, 9339, 6030, 57400,
                     1521)

# Service map. Used only to scope suppressions, never to screen versions.
SERVICE_PORTS: Dict[int, str] = {
    80: "http", 8080: "http", 8000: "http", 8888: "http",
    5985: "winrm", 50051: "grpc", 9339: "gnmi", 6030: "gnmi", 57400: "gnmi",
    1521: "oracle-tns",
}

# rpcwatch owns WinRM authentication posture; do not report it twice.
SERVICE_SUPPRESS: Dict[str, Tuple[str, ...]] = {
    "winrm": ("HTTP-040", "HTTP-041"),
}


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def redact(secret: bytes | str) -> str:
    """Hash a secret to a short correlatable token.

    Findings must never carry a usable credential: a log that leaks what it
    is defending against is worse than no log. Eight hex digits is enough to
    notice the same password twice and useless to anyone reading it.
    """
    if isinstance(secret, str):
        secret = secret.encode("utf-8", "replace")
    return "sha256:" + hashlib.sha256(secret).hexdigest()[:8]


# ---------------------------------------------------------------------------
# HTTP/1.x parsing
# ---------------------------------------------------------------------------

METHOD_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
STATUS_LINE_RE = re.compile(rb"^HTTP/1\.[01] [0-9]{3}")
REQUEST_LINE_RE = re.compile(
    rb"^([!#$%&'*+\-.^_`|~0-9A-Za-z]+) (\S+) HTTP/1\.([01])$")

TOKEN_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

MAX_HEADER_SECTION = 64 * 1024
MAX_CHUNK_EXT = 4096
# How far past the chunked terminator a Content-Length may claim
# before it is treated as bogus rather than waited for.
AMBIGUITY_WINDOW = 64 * 1024

# RFC 9110 content codings plus the ones http.sys knows about. Anything
# outside this set is "unknown" for the CVE-2021-31166 arming condition.
KNOWN_CODINGS = frozenset(
    b"gzip x-gzip deflate compress x-compress br zstd identity *".split())


@dataclass
class ParsedMessage:
    """One HTTP/1 message as it actually appeared on the wire.

    Deviations are recorded, never corrected: a parser that normalises its
    input destroys the only evidence this module exists to find.
    """
    kind: str                       # "request" | "response"
    method: Optional[bytes] = None
    target: Optional[bytes] = None
    version: Optional[bytes] = None
    status: Optional[int] = None
    headers: List[Tuple[bytes, bytes]] = field(default_factory=list)
    # raw observations
    bare_lf: bool = False
    bare_cr: bool = False
    obs_fold: bool = False
    space_before_colon: bool = False
    header_bytes: int = 0
    body_offset: int = 0            # offset of the first body byte
    complete: bool = False
    truncated: bool = False

    def get_all(self, name: bytes) -> List[bytes]:
        low = name.lower()
        return [v for (n, v) in self.headers if n.lower() == low]

    def get(self, name: bytes) -> Optional[bytes]:
        vals = self.get_all(name)
        return vals[0] if vals else None


def split_header_section(buf: bytes) -> Optional[Tuple[bytes, int]]:
    """Return (header section, offset of the first body byte), or None.

    A bare-LF blank line terminates the section too. Servers differ on this
    and that difference is itself a desync primitive, so the parser accepts
    what a tolerant server accepts and records it.
    """
    i = buf.find(b"\r\n\r\n")
    j = buf.find(b"\n\n")
    if i >= 0 and (j < 0 or i + 2 <= j):
        return buf[:i], i + 4
    if j >= 0:
        return buf[:j], j + 2
    return None


def parse_message(buf: bytes, kind: str) -> Optional[ParsedMessage]:
    """Parse one HTTP/1 message head. Returns None if the head is incomplete."""
    split = split_header_section(buf)
    if split is None:
        if len(buf) > MAX_HEADER_SECTION:
            m = ParsedMessage(kind=kind, truncated=True)
            m.header_bytes = len(buf)
            return m
        return None
    section, body_off = split
    msg = ParsedMessage(kind=kind, header_bytes=len(section),
                        body_offset=body_off)

    # Split on LF, then strip one trailing CR. A line that did not end in CR
    # was terminated by a bare LF.
    raw_lines = section.split(b"\n")
    lines: List[bytes] = []
    for idx, ln in enumerate(raw_lines):
        if ln.endswith(b"\r"):
            lines.append(ln[:-1])
        else:
            lines.append(ln)
            # The final element carries no terminator at all - the section was
            # cut before the blank line - so it is never evidence of a bare LF.
            if idx < len(raw_lines) - 1:
                msg.bare_lf = True
    for ln in lines:
        if b"\r" in ln:
            msg.bare_cr = True

    if not lines or not lines[0]:
        return None
    first = lines[0]

    if kind == "request":
        m = REQUEST_LINE_RE.match(first)
        if not m:
            return None
        msg.method, msg.target = m.group(1), m.group(2)
        msg.version = b"1." + m.group(3)
    else:
        if not STATUS_LINE_RE.match(first):
            return None
        msg.version = first[5:8]
        try:
            msg.status = int(first[9:12])
        except ValueError:
            return None

    for ln in lines[1:]:
        if not ln:
            continue
        if ln[:1] in (b" ", b"\t"):
            # obs-fold: continuation of the previous field value
            msg.obs_fold = True
            if msg.headers:
                n, v = msg.headers[-1]
                msg.headers[-1] = (n, v + b" " + ln.strip())
            continue
        c = ln.find(b":")
        if c < 0:
            continue
        name = ln[:c]
        value = ln[c + 1:].strip(b" \t")
        if name != name.strip(b" \t"):
            # RFC 9112 5.1: a recipient MUST reject such a message
            msg.space_before_colon = True
            name = name.strip(b" \t")
        msg.headers.append((name, value))

    msg.complete = True
    return msg


# --- framing ---------------------------------------------------------------

@dataclass
class FramingView:
    """How one framer would delimit this message's body."""
    framer: str                     # "cl" | "te" | "none"
    body_len: Optional[int]         # None when it cannot be determined
    end_offset: Optional[int]       # absolute offset just past the body
    error: Optional[str] = None


def parse_content_length(values: Sequence[bytes]) -> Tuple[Optional[int], List[str]]:
    """Parse Content-Length values. Returns (value, list of defects).

    RFC 9112 6.3: a valid field value is 1*DIGIT, nothing else. A sign, a
    space or a non-digit makes the message invalid, and different stacks
    disagree about which of those they accept - which is the whole attack.
    """
    defects: List[str] = []
    if not values:
        return None, defects
    parsed: List[int] = []
    for v in values:
        # a single field may itself be a comma list
        for part in v.split(b","):
            p = part.strip(b" \t")
            if not p:
                defects.append("empty_value")
                continue
            if not p.isdigit():
                defects.append("non_digit")
                continue
            parsed.append(int(p))
    if not parsed:
        return None, defects
    if len(set(parsed)) > 1:
        defects.append("conflicting_values")
    elif len(parsed) > 1:
        defects.append("duplicate_values")
    return parsed[0], defects


def analyse_transfer_encoding(values: Sequence[bytes]) -> Dict[str, Any]:
    """Decide whether this message is chunked, and record every deviation.

    The comparison is case-insensitive per RFC 9112 7 - the http4s Ember bug
    (CVE-2026-69205) is precisely a case-sensitive test here - but a value
    that needed anything beyond case folding to recognise is reported, since
    the next hop may not fold the same way.
    """
    out: Dict[str, Any] = {
        "present": bool(values), "chunked": False, "defects": [],
        "codings": [],
    }
    if not values:
        return out
    if len(values) > 1:
        out["defects"].append("duplicate_header")
    codings: List[bytes] = []
    for v in values:
        for part in v.split(b","):
            p = part.strip(b" \t")
            codings.append(p)
    out["codings"] = [c.decode("latin-1") for c in codings]
    for c in codings:
        if not c:
            out["defects"].append("empty_coding")
            continue
        if not TOKEN_RE.match(c.split(b";")[0]):
            out["defects"].append("non_token_coding")
    last = codings[-1] if codings else b""
    base = last.split(b";")[0]
    if base.lower() == b"chunked":
        out["chunked"] = True
        if base != b"chunked":
            out["defects"].append("case_variant")
    else:
        # is "chunked" hiding anywhere other than last position?
        for c in codings[:-1]:
            if c.split(b";")[0].lower() == b"chunked":
                out["defects"].append("chunked_not_last")
                out["chunked"] = True
        if not out["chunked"]:
            for c in codings:
                cl = c.lower()
                if b"chunked" in cl and cl.split(b";")[0] != b"chunked":
                    # "notchunked", "chunkedx": a substring test would match
                    out["defects"].append("chunked_substring")
            if not out["defects"]:
                out["defects"].append("unknown_coding")
    return out


@dataclass
class ChunkScan:
    total_body: Optional[int]
    end_offset: Optional[int]
    complete: bool
    defects: List[str] = field(default_factory=list)
    ext_defects: List[str] = field(default_factory=list)
    trailers: List[Tuple[bytes, bytes]] = field(default_factory=list)
    bare_lf: bool = False


def scan_chunked(buf: bytes, start: int) -> ChunkScan:
    """Walk a chunked body from `start`, recording every grammar violation."""
    sc = ChunkScan(total_body=0, end_offset=None, complete=False)
    pos = start
    total = 0
    guard = 0
    while pos < len(buf):
        guard += 1
        if guard > 10000:
            sc.defects.append("too_many_chunks")
            break
        nl = buf.find(b"\n", pos)
        if nl < 0:
            break
        line = buf[pos:nl]
        if line.endswith(b"\r"):
            line = line[:-1]
        else:
            sc.bare_lf = True
        if b"\r" in line:
            sc.ext_defects.append("bare_cr_in_chunk_line")
        semi = line.find(b";")
        size_tok = line if semi < 0 else line[:semi]
        ext = b"" if semi < 0 else line[semi + 1:]
        if ext:
            sc.ext_defects.extend(_scan_chunk_ext(ext))
        size_tok_s = size_tok.strip(b" \t")
        if size_tok_s != size_tok:
            sc.defects.append("chunk_size_padded")
        if not size_tok_s:
            sc.defects.append("chunk_size_empty")
            break
        if not re.match(rb"^[0-9A-Fa-f]+$", size_tok_s):
            sc.defects.append("chunk_size_non_hex")
            break
        if len(size_tok_s.lstrip(b"0") or b"0") > 16:
            sc.defects.append("chunk_size_overflow")
        size = int(size_tok_s, 16)
        if size >= 1 << 64:
            sc.defects.append("chunk_size_overflow")
        pos = nl + 1
        if size == 0:
            # trailer section, then the final CRLF
            while pos < len(buf):
                nl2 = buf.find(b"\n", pos)
                if nl2 < 0:
                    return sc
                tl = buf[pos:nl2]
                if tl.endswith(b"\r"):
                    tl = tl[:-1]
                else:
                    sc.bare_lf = True
                pos = nl2 + 1
                if not tl:
                    sc.complete = True
                    sc.end_offset = pos
                    sc.total_body = total
                    return sc
                c = tl.find(b":")
                if c > 0:
                    sc.trailers.append((tl[:c].strip(b" \t"),
                                        tl[c + 1:].strip(b" \t")))
            return sc
        if pos + size > len(buf):
            sc.total_body = total
            return sc
        total += size
        pos += size
        # the chunk data is followed by CRLF
        if buf[pos:pos + 2] == b"\r\n":
            pos += 2
        elif buf[pos:pos + 1] == b"\n":
            sc.bare_lf = True
            pos += 1
        else:
            sc.defects.append("chunk_data_not_terminated")
            break
    sc.total_body = total
    return sc


def _scan_chunk_ext(ext: bytes) -> List[str]:
    """Check a chunk extension string against RFC 9112 7.1.1.

    The quoted-string state machine is the point: Jetty (CVE-2026-2332) and
    Netty (CVE-2026-42585) both end extension parsing at CRLF while inside an
    unclosed quote, which lets the attacker's smuggled request ride in the
    extension. An unclosed quote cannot occur in a well-formed extension.
    """
    defects: List[str] = []
    if len(ext) > MAX_CHUNK_EXT:
        defects.append("chunk_ext_oversized")
    in_quote = False
    escaped = False
    for b in ext:
        ch = bytes([b])
        if escaped:
            escaped = False
            continue
        if ch == b"\\" and in_quote:
            escaped = True
            continue
        if ch == b'"':
            in_quote = not in_quote
            continue
        if ch in (b"\r", b"\n") and in_quote:
            defects.append("bare_crlf_in_quoted_ext")
    if in_quote:
        defects.append("unclosed_quoted_string")
    if escaped:
        defects.append("dangling_escape")
    return defects


# ---------------------------------------------------------------------------
# HPACK (RFC 7541) - hand-rolled, no library dissector
# ---------------------------------------------------------------------------

HPACK_STATIC_TABLE: Tuple[Tuple[bytes, bytes], ...] = (
    (b":authority", b""), (b":method", b"GET"), (b":method", b"POST"),
    (b":path", b"/"), (b":path", b"/index.html"), (b":scheme", b"http"),
    (b":scheme", b"https"), (b":status", b"200"), (b":status", b"204"),
    (b":status", b"206"), (b":status", b"304"), (b":status", b"400"),
    (b":status", b"404"), (b":status", b"500"), (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"), (b"accept-language", b""),
    (b"accept-ranges", b""), (b"accept", b""),
    (b"access-control-allow-origin", b""), (b"age", b""), (b"allow", b""),
    (b"authorization", b""), (b"cache-control", b""),
    (b"content-disposition", b""), (b"content-encoding", b""),
    (b"content-language", b""), (b"content-length", b""),
    (b"content-location", b""), (b"content-range", b""),
    (b"content-type", b""), (b"cookie", b""), (b"date", b""), (b"etag", b""),
    (b"expect", b""), (b"expires", b""), (b"from", b""), (b"host", b""),
    (b"if-match", b""), (b"if-modified-since", b""), (b"if-none-match", b""),
    (b"if-range", b""), (b"if-unmodified-since", b""), (b"last-modified", b""),
    (b"link", b""), (b"location", b""), (b"max-forwards", b""),
    (b"proxy-authenticate", b""), (b"proxy-authorization", b""),
    (b"range", b""), (b"referer", b""), (b"refresh", b""), (b"retry-after", b""),
    (b"server", b""), (b"set-cookie", b""), (b"strict-transport-security", b""),
    (b"transfer-encoding", b""), (b"user-agent", b""), (b"vary", b""),
    (b"via", b""), (b"www-authenticate", b""),
)

# RFC 7541 Appendix B. (code, bit length) indexed by symbol 0..256.
_HUFF_SPEC: Tuple[Tuple[int, int], ...] = (
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
    (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
    (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0x1ff9, 13), (0x15, 6),
    (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
    (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5), (0x2, 5),
    (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6), (0x1e, 6),
    (0x1f, 6), (0x5c, 7), (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12),
    (0x3fc, 10), (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7),
    (0x60, 7), (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7), (0x65, 7),
    (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7), (0x6b, 7),
    (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7),
    (0x72, 7), (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19),
    (0x1ffc, 13), (0x3ffc, 14), (0x22, 6), (0x7ffd, 15), (0x3, 5), (0x23, 6),
    (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5),
    (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6),
    (0x77, 7), (0x78, 7), (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
    (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20),
    (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22),
    (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22),
    (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23),
    (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24),
    (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24),
    (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23),
    (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22),
    (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22),
    (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22),
    (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21), (0x7fffea, 23),
    (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21),
    (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21),
    (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23),
    (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20),
    (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23),
    (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23), (0x3ffffe0, 26),
    (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22),
    (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26),
    (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27),
    (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19),
    (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27),
    (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24), (0x1fffe4, 21),
    (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28),
    (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20),
    (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22),
    (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22),
    (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24),
    (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23), (0x3ffffeb, 26),
    (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27),
    (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27),
    (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27),
    (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26), (0x3fffffff, 30),
)


class _HuffmanTree:
    """Bit-by-bit Huffman decoder built once from the RFC table."""

    def __init__(self, spec: Sequence[Tuple[int, int]]):
        self.root: Dict[str, Any] = {}
        for sym, (code, nbits) in enumerate(spec):
            node = self.root
            for i in range(nbits - 1, -1, -1):
                bit = (code >> i) & 1
                if i == 0:
                    node[bit] = sym
                else:
                    node = node.setdefault(bit, {})

    def decode(self, data: bytes) -> bytes:
        out = bytearray()
        node = self.root
        nbits = 0
        for byte in data:
            for i in range(7, -1, -1):
                bit = (byte >> i) & 1
                nxt = node.get(bit)
                if nxt is None:
                    raise HpackError("invalid huffman code")
                if isinstance(nxt, int):
                    if nxt == 256:
                        raise HpackError("EOS symbol in huffman string")
                    out.append(nxt)
                    node = self.root
                    nbits = 0
                else:
                    node = nxt
                    nbits += 1
        if nbits > 7:
            raise HpackError("huffman padding too long")
        return bytes(out)


HUFFMAN = _HuffmanTree(_HUFF_SPEC)


class HpackError(Exception):
    pass


def decode_integer(data: bytes, pos: int, prefix_bits: int
                   ) -> Tuple[int, int, List[str]]:
    """Decode an RFC 7541 prefix integer.

    Returns (value, new position, defects).

    The defect that matters is CVE-2023-33953's varint vector: HPACK integers
    are little-endian groups of 7 bits, so the only value-preserving padding
    is a *trailing* zero group. A correct encoder never emits one; a parser
    that walks them all before deciding the value is the bug. Reading the
    final byte is enough, with no need to count how many were sent.
    """
    defects: List[str] = []
    if pos >= len(data):
        raise HpackError("integer truncated")
    mask = (1 << prefix_bits) - 1
    value = data[pos] & mask
    pos += 1
    if value < mask:
        return value, pos, defects
    shift = 0
    groups = 0
    last = None
    while True:
        if pos >= len(data):
            raise HpackError("integer truncated")
        b = data[pos]
        pos += 1
        groups += 1
        last = b
        value += (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
        if groups > 10:
            defects.append("integer_too_many_groups")
            raise HpackError("integer continuation too long")
    if groups > 1 and last == 0x00:
        defects.append("integer_trailing_zero_group")
    if value > (1 << 32):
        defects.append("integer_exceeds_32bit")
    return value, pos, defects


def decode_string(data: bytes, pos: int) -> Tuple[bytes, int, List[str]]:
    if pos >= len(data):
        raise HpackError("string truncated")
    huff = bool(data[pos] & 0x80)
    length, pos, defects = decode_integer(data, pos, 7)
    if pos + length > len(data):
        raise HpackError("string length past end of block")
    raw = data[pos:pos + length]
    pos += length
    if huff:
        return HUFFMAN.decode(raw), pos, defects
    return raw, pos, defects


class HpackDecoder:
    """Per-connection, per-direction HPACK decoder.

    A tap that joins a connection mid-flight cannot rebuild the dynamic
    table: it never saw the insertions. Such a decoder is marked unsynced,
    header-content rules are skipped for it, and nothing is guessed.
    """

    def __init__(self, max_table_size: int = 4096, synced: bool = True):
        self.table: List[Tuple[bytes, bytes]] = []
        self.max_table_size = max_table_size
        self.size = 0
        self.synced = synced

    def _evict(self) -> None:
        while self.size > self.max_table_size and self.table:
            n, v = self.table.pop()
            self.size -= len(n) + len(v) + 32

    def _insert(self, name: bytes, value: bytes) -> None:
        entry_size = len(name) + len(value) + 32
        if entry_size > self.max_table_size:
            self.table.clear()
            self.size = 0
            return
        self.table.insert(0, (name, value))
        self.size += entry_size
        self._evict()

    def _lookup(self, index: int) -> Tuple[bytes, bytes]:
        if index == 0:
            raise HpackError("index 0 is not valid")
        if index <= len(HPACK_STATIC_TABLE):
            return HPACK_STATIC_TABLE[index - 1]
        dyn = index - len(HPACK_STATIC_TABLE) - 1
        if dyn >= len(self.table):
            raise HpackError(f"dynamic index {index} out of range")
        return self.table[dyn]

    def decode(self, block: bytes) -> Tuple[List[Tuple[bytes, bytes]], List[str]]:
        headers: List[Tuple[bytes, bytes]] = []
        defects: List[str] = []
        pos = 0
        while pos < len(block):
            b = block[pos]
            if b & 0x80:                       # indexed field
                index, pos, d = decode_integer(block, pos, 7)
                defects.extend(d)
                headers.append(self._lookup(index))
            elif b & 0x40:                     # incremental indexing
                index, pos, d = decode_integer(block, pos, 6)
                defects.extend(d)
                name, pos, d2 = (self._lookup(index)[0], pos, []) if index \
                    else decode_string(block, pos)
                defects.extend(d2)
                value, pos, d3 = decode_string(block, pos)
                defects.extend(d3)
                self._insert(name, value)
                headers.append((name, value))
            elif b & 0x20:                     # dynamic table size update
                new_size, pos, d = decode_integer(block, pos, 5)
                defects.extend(d)
                self.max_table_size = new_size
                self._evict()
            else:                              # without indexing / never
                index, pos, d = decode_integer(block, pos, 4)
                defects.extend(d)
                name, pos, d2 = (self._lookup(index)[0], pos, []) if index \
                    else decode_string(block, pos)
                defects.extend(d2)
                value, pos, d3 = decode_string(block, pos)
                defects.extend(d3)
                headers.append((name, value))
        return headers, defects


# ---------------------------------------------------------------------------
# HTTP/2 framing
# ---------------------------------------------------------------------------

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

FRAME_DATA, FRAME_HEADERS, FRAME_PRIORITY, FRAME_RST_STREAM = 0, 1, 2, 3
FRAME_SETTINGS, FRAME_PUSH_PROMISE, FRAME_PING = 4, 5, 6
FRAME_GOAWAY, FRAME_WINDOW_UPDATE, FRAME_CONTINUATION = 7, 8, 9

FRAME_NAMES = {
    0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM", 4: "SETTINGS",
    5: "PUSH_PROMISE", 6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE",
    9: "CONTINUATION",
}

FLAG_END_STREAM = 0x1
FLAG_END_HEADERS = 0x4
FLAG_PADDED = 0x8
FLAG_PRIORITY = 0x20

SETTINGS_HEADER_TABLE_SIZE = 0x1
SETTINGS_MAX_CONCURRENT_STREAMS = 0x3
SETTINGS_MAX_HEADER_LIST_SIZE = 0x6

DEFAULT_MAX_HEADER_LIST = 64 * 1024
DEFAULT_MAX_CONCURRENT = 100
MAX_CONTINUATION_FRAMES = 32


@dataclass
class H2Frame:
    length: int
    ftype: int
    flags: int
    stream_id: int
    payload: bytes

    @property
    def name(self) -> str:
        return FRAME_NAMES.get(self.ftype, f"UNKNOWN({self.ftype})")


def parse_frames(buf: bytes, pos: int = 0) -> Tuple[List[H2Frame], int]:
    """Parse whole frames from buf, returning (frames, bytes consumed)."""
    frames: List[H2Frame] = []
    while pos + 9 <= len(buf):
        length = int.from_bytes(buf[pos:pos + 3], "big")
        ftype = buf[pos + 3]
        flags = buf[pos + 4]
        sid = int.from_bytes(buf[pos + 5:pos + 9], "big") & 0x7FFFFFFF
        if pos + 9 + length > len(buf):
            break
        payload = buf[pos + 9:pos + 9 + length]
        frames.append(H2Frame(length, ftype, flags, sid, payload))
        pos += 9 + length
    return frames, pos


def strip_data_padding(frame: H2Frame) -> bytes:
    """Return the application bytes of a DATA frame.

    RFC 9113 6.1: when PADDED is set the first octet is the pad length and
    that many octets at the end are padding. A pad length that overruns the
    frame is a connection error, and yields nothing here rather than a
    negative slice.
    """
    data = frame.payload
    if not frame.flags & FLAG_PADDED:
        return bytes(data)
    if not data:
        return b""
    pad = data[0]
    end = len(data) - pad
    if end < 1:
        return b""
    return bytes(data[1:end])


def strip_header_padding(frame: H2Frame) -> bytes:
    """Return the header block fragment of a HEADERS frame."""
    data = frame.payload
    off = 0
    pad = 0
    if frame.flags & FLAG_PADDED:
        if not data:
            return b""
        pad = data[0]
        off = 1
    if frame.flags & FLAG_PRIORITY:
        off += 5
    end = len(data) - pad
    if end < off:
        return b""
    return data[off:end]


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    code: str
    name: str
    tier: str
    severity: str
    confidence: str
    summary: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    cves: Tuple[str, ...] = ()
    flow: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "code": self.code, "name": self.name, "tier": self.tier,
            "severity": self.severity, "confidence": self.confidence,
            "summary": self.summary, "evidence": self.evidence,
        }
        if self.cves:
            d["cves"] = list(self.cves)
            d["cve_detail"] = {c: CVE_CATALOG[c] for c in self.cves
                               if c in CVE_CATALOG}
        if self.flow:
            d["flow"] = self.flow
        return d


def make_finding(code: str, evidence: Optional[Dict[str, Any]] = None,
                 severity: Optional[str] = None,
                 confidence: Optional[str] = None,
                 flow: Optional[str] = None,
                 cves: Optional[Sequence[str]] = None) -> Finding:
    """Build a finding from the registry, overriding only what is passed.

    `cves` exists for one honest case: a rule whose structural invariant
    also holds on a protocol the CVE does not cover. HTTP-024 is that
    case - the same malformed Content-Range on HTTP/1.1 is a real defect
    worth reporting, but HTTP/1.1 is not CVE-2026-145705's path, so the
    finding goes out with no CVE attribution rather than a wrong one.
    Passing an empty sequence means exactly that: no attribution.
    """
    d = FINDING_REGISTRY[code]
    return Finding(code=d.code, name=d.name, tier=d.tier,
                   severity=severity or d.severity,
                   confidence=confidence or d.confidence,
                   summary=d.summary, evidence=evidence or {},
                   cves=d.cves if cves is None else tuple(cves), flow=flow)


# ---------------------------------------------------------------------------
# HTTP-048: PHP session-cookie memory disclosure (PHP2Shell)
# ---------------------------------------------------------------------------
# The disclosure stage of the public PHP2Shell chains hands back reclaimed
# worker heap in Set-Cookie: PHPSESSID=, percent-encoded by PHP itself: an
# out-of-memory bailout during multipart parsing leaves PS(id) pointing at a
# freed allocation, and a later multipart request on the same worker reaches
# the upload-progress cleanup path before Session initialisation resets it.
# PHP then treats the stale pointer and an attacker-chosen length as a live
# string. It works even where the application never calls session_start().
#
# The rule's boundary was measured, not assumed (PHP 8.3.6, sandbox,
# 2026-11-22), and confirmed over a real loopback HTTP round trip:
#   - the native generator (bits_per_character 4/5/6 x lengths 22/32/256,
#     1,800 cookies) emits only [0-9a-zA-Z,-]; the one escape it can produce
#     is %2C, so its ceiling is 256 * 3 = 768 encoded bytes;
#     NOTE for anyone re-measuring: PHP locks session.sid_length and
#     session.sid_bits_per_character after the first session_create_id()
#     call in a request, and ini_set() then returns false. A single process
#     walking the combinations silently reuses the first one's settings and
#     produces a corpus that looks plausible and is wrong. One process per
#     combination, which is what the self-test's re-measurement does.
#   - session_id() set by the application is emitted unvalidated: 'abc.def',
#     'a%3Db%3Bc' and a 300-character ID all reach the wire as given.
# So neither "outside the alphabet" nor "longer than 256" can be the rule -
# both have legitimate forms. The boundary used instead is RFC 6265 6.1: a
# user agent need only store 4096 bytes per cookie, so a session cookie
# larger than that cannot function as a session and no working application
# emits one. The leak size itself is attacker-chosen; no published source
# fixes it, which is why the threshold is derived from the cookie spec
# rather than from a reported leak size.
PHP_SESSION_COOKIE_NAMES: Tuple[bytes, ...] = (b"PHPSESSID",)
PHP_COOKIE_NATIVE_CEILING = 768      # 256 chars x %2C, measured
PHP_COOKIE_MAX = 4096                # RFC 6265 6.1 minimum UA capability
PHP2SHELL_LABEL = ("PHP2Shell memory-disclosure stage "
                   "(CVE-2026-109618/109619)")
# PHP's own default session.upload_progress.name. Used only to annotate a
# finding that already stands on its own, never to gate one.
PHP_UPLOAD_PROGRESS_FIELD = b"PHP_SESSION_UPLOAD_PROGRESS"
UPLOAD_PROGRESS_WINDOW = 8 * 1024

# Bounds for scanning a header section that has not terminated. A leak
# larger than MAX_HEADER_SECTION never completes one, so the scan has to run
# on the partial buffer; these keep that from becoming quadratic work on a
# flow that never finishes its head.
PHP_SCAN_GROWTH = 4096               # rescan at most once per 4 KiB of growth
PHP_SCAN_CEILING = 256 * 1024        # stop scanning an unterminated head here
HEAD_BUFFER_CEILING = 1024 * 1024    # stop growing an unterminated head here
PHP_DEDUP_WINDOW = 300.0             # one HTTP-048 per server:port per 5 min
# The attack-class codes rate-limit per (code, client, server:port) per five
# minutes. Every one of these fires on attacker-chosen traffic, and an
# internet-facing tap sees scanners hammer them continuously; one alert per
# probe would bury everything else. The count of what was suppressed rides
# on the next finding after the window rolls.
# Codes whose severity is decided by the request itself, and which
# therefore take one attack-dedup slot per severity: a critical finding
# must never be rate-limited away by an earlier high one for the same code
# from the same client. Both members were found by the sealed lab.
SEVERITY_SPLIT_CODES = frozenset({"HTTP-023", "HTTP-026", "HTTP-129",
                                  "HTTP-133"})

ATTACK_DEDUP_WINDOW = 300.0
ATTACK_CODES = frozenset({
    "HTTP-080", "HTTP-081", "HTTP-082", "HTTP-083",
    "HTTP-084", "HTTP-085", "HTTP-086", "HTTP-087", "HTTP-088",
    "HTTP-089", "HTTP-090", "HTTP-091", "HTTP-092",
    "HTTP-093", "HTTP-094", "HTTP-095",
    "HTTP-096", "HTTP-097", "HTTP-098", "HTTP-099",
    "HTTP-100", "HTTP-101",
    "HTTP-104", "HTTP-105", "HTTP-106", "HTTP-107",
    "HTTP-108",
    # CW1. CW2 (HTTP-130) is deliberately NOT here: it is an exposure claim
    # about a server's configuration, and it carries its own 24 h per
    # (client, server) latch with a request count, because agents check in
    # constantly and the attack_dedup window is far shorter.
    "HTTP-129",
    # Y1: a crafted request target, so attack-class and rate-limited like
    # one. HTTP-024 is deliberately NOT here: it reports a server's own
    # malformed response - the leak itself, not an attempt - and one
    # response per stream is already bounded.
    "HTTP-023",
    # Y3/Y3b: a crafted request target, so attack-class.
    "HTTP-025",
    "HTTP-026",
    # Z1: a crafted Authorization header, so attack-class and rate-limited.
    # Z2 (HTTP-132) is deliberately NOT here: it is a per-server exposure
    # claim, rate-limited per server address:port below, not per request.
    "HTTP-131",
    # D7: a crafted JSON:API filter/sort path, so attack-class. D8
    # (HTTP-134) is deliberately NOT here: it reports the server's own
    # response leaking omitted resources, which is posture about the host.
    "HTTP-133",
})

# Codes whose claim is about the server, not the request. Rate-limited per
# server address:port rather than per client/server pair.
POSTURE_DEDUP_CODES = frozenset({"HTTP-048", "HTTP-102", "HTTP-103",
                                 "HTTP-132", "HTTP-134"})

_PCT_ESCAPE_RE = re.compile(rb"%([0-9A-Fa-f]{2})")


@dataclass(frozen=True)
class PhpCookieConfig:
    names: Tuple[bytes, ...] = PHP_SESSION_COOKIE_NAMES
    threshold: int = PHP_COOKIE_MAX


PHP_COOKIE_DEFAULTS = PhpCookieConfig()


# Templates whose issuance is a domain compromise rather than an enrollment.
# Configurable because deployments rename them: a site with a renamed DC
# template would otherwise be silently uncovered, which is worse than a
# list an operator has to maintain.
ADCS_PRIVILEGED_TEMPLATES: Tuple[bytes, ...] = (
    b"domaincontroller",
    b"domaincontrollerauthentication",
    b"kerberosauthentication",
    b"machine",
    b"subca",
)


# ---------------------------------------------------------------------------
# Tier T: AI pentest-framework tool markers
# ---------------------------------------------------------------------------
# Four codes that fire on a literal, fixed value in a fixed-decoding field -
# a User-Agent product token, a comment element, a whole query value, or a
# header name - emitted by the default configuration of three AI pentest
# frameworks. Every value was grepped out of the tool's own source on
# 2026-12-02 (see the README register), never from a write-up. This is NOT
# the rejected signature engine: there is no payload grammar and no
# obfuscation arms race, just an exact list in a carrier that decodes one
# way. An operator who edits a string evades it in one line, which is why
# the finding says so and the tool-agnostic rules stay the backstop.
TOOL_MARKER_CODES = frozenset({"HTTP-109", "HTTP-110", "HTTP-111",
                               "HTTP-112", "HTTP-135", "HTTP-136",
                               "HTTP-137"})
TOOL_MARKER_WINDOW = 3600.0          # one finding per (code, src, dst) / hour

# HTTP-113: Django's global_settings.py DATA_UPLOAD_MAX_MEMORY_SIZE, i.e.
# 2.5 MiB. Django refuses a larger body outright, so a larger body is not
# this attack and padding the bands data cannot push a live definition past
# the scanner.
DJANGO_DATA_UPLOAD_MAX = 2621440

# HTTP-114..119 (Drupal tier). How long installed-evidence for a host is
# trusted after it was last seen, in seconds. Defined above WatchConfig,
# which takes it as a field default.
DRUPAL_EVIDENCE_TTL = 86400.0        # 24 h (preflight-settled)
# HTTP-133/134: core's own jsonapi.base_path default, and the media type
# every JSON:API response carries. Both read from the 11.5.1 tree.
JSONAPI_BASE_DEFAULT = b"/jsonapi"
JSONAPI_CTYPE = b"application/vnd.api+json"
# HTTP-134: a JSON:API document is parsed for meta.omitted only up to this
# much body. 'meta' is merged after 'data' and 'included', so it sits near
# the end of a large collection document and a truncated document does not
# parse at all - above the cap the rule stays silent rather than guessing.
# At the defaults cfg.body_cap (1 MiB) binds first, so the practical ceiling
# is body_cap; an operator closes that gap by raising it. Recorded, not
# hidden: a JSON:API collection larger than the cap is a real blind spot.
JSONAPI_META_SCAN_MAX = 4 * 1024 * 1024


@dataclass(frozen=True)
class WatchConfig:
    """Everything an operator can turn. Defaults are the safe side.

    One object rather than a growing parameter list, so a rule cannot be
    given a default the operator thought they had overridden.
    """
    php: PhpCookieConfig = PHP_COOKIE_DEFAULTS
    # HTTP-080: attacker-authored command text is off by default. It is the
    # attacker's own bytes, but it carries URLs, tokens and staging hosts an
    # operator may not want copied into syslog.
    log_attack_payload: bool = False
    # Tier F: how much decoded request body a rule will inspect. Over this,
    # the finding-free path records inspect_truncated rather than passing.
    body_cap: int = 1024 * 1024
    # HTTP-080 priority only, never a gate.
    internal_cidrs: Tuple[str, ...] = ()
    # Tier G: set by arm_brotli(); None means HTTP-090 is not armed.
    brotli: Optional[Any] = None
    # Tier G response direction. Most outbound fetches are TLS, so off.
    brotli_scan_responses: bool = False
    # HTTP-083 segment comparison. See the README: Spring's introspection
    # capitalisation fallback is not measurable here, so the rule compares
    # case-insensitively, which can only widen matching.
    spring_case_insensitive: bool = True
    # HTTP-101: templates whose issuance is a domain compromise. Lowercased
    # for comparison. Configurable because deployments rename them.
    adcs_privileged_templates: Tuple[bytes, ...] = ADCS_PRIVILEGED_TEMPLATES
    # HTTP-100: accounts an operator has declared legitimate for HTTP+NTLM
    # enrollment. Lowercased "user" or "domain\\user". Empty by default:
    # an allowlist nobody filled in must not silence the rule.
    adcs_enroll_allow: FrozenSet[str] = frozenset()
    # HTTP-103..107. Ports where request-schema arming is attempted first;
    # recognition elsewhere still works through the response triad, so these
    # are a hint and never a gate - 4243 and custom ports are common.
    docker_port_hints: Tuple[int, ...] = (2375, 4243)
    # Allows arming a Docker server from a request alone, for a one-way tap
    # that never sees a response. Turn off to require the response triad.
    docker_arm_on_request_schema: bool = True
    # Tier T: one finding per (code, source, destination) per this window;
    # the suppressed count rides the next window's finding as hits.
    tool_marker_window: float = TOOL_MARKER_WINDOW
    # Tier T: canonical source addresses whose hits drop to info rather than
    # firing - your own sanctioned red-team or honeypot tool hosts. A hit
    # still identifies the tool; the allowlist only says you already know.
    tool_marker_allow_src: FrozenSet[str] = frozenset()
    # HTTP-113: Django refuses a body over DATA_UPLOAD_MAX_MEMORY_SIZE
    # outright, so a larger body is not this attack. Configurable for sites
    # that raise the setting.
    django_raster_max_body: int = DJANGO_DATA_UPLOAD_MAX
    # HTTP-114..119: how long a host's installed-evidence (X-Drupal-* or an
    # "already installed" answer) is trusted after it was last seen. The
    # request rules D2/D3/D4 and the posture D6 arm against it. 24 h was
    # settled in the preflight; configurable for a quieter or busier tap.
    drupal_evidence_ttl: float = DRUPAL_EVIDENCE_TTL
    # HTTP-116: keys a site has allowlisted via
    # $settings['sanitize_input_safe_keys'], which RequestSanitizer then
    # keeps. Empty by default; a site that allows some '#' keys mirrors them
    # here so the rule does not fire on its own legitimate traffic.
    drupal_safe_keys: Tuple[str, ...] = ()
    # HTTP-133: the JSON:API base route. Core ships jsonapi.base_path as
    # /jsonapi and the rule gates on it, so a site that changes the
    # parameter mirrors it here rather than going undetected. Matched
    # case-sensitively, as Symfony routes it.
    jsonapi_base_path: bytes = JSONAPI_BASE_DEFAULT
    # HTTP-122: extra directories to treat like wp-content/upgrade/ when a
    # site relocates wp-content via WP_CONTENT_DIR. Each is matched
    # case-insensitively against the normalised request path.
    wp_upgrade_dirs: Tuple[str, ...] = ()


WATCH_DEFAULTS = WatchConfig()


def adcs_template_config(
        extra: Optional[Sequence[str]] = None) -> Tuple[bytes, ...]:
    """Build the HTTP-101 privileged-template list.

    Operator names ADD to the built-in list rather than replacing it, the
    same way --php-session-cookie-name extends its defaults: an operator
    naming their renamed DC template almost never means "and stop watching
    SubCA". Names are lowercased once here so the rule compares against a
    list that is already in its comparison form, and AD cn matching is
    case-insensitive, so that loses nothing.
    """
    names = list(ADCS_PRIVILEGED_TEMPLATES)
    for n in extra or ():
        if not n or not n.strip():
            continue
        b = n.strip().lower().encode("latin-1", "replace")
        if b not in names:
            names.append(b)
    return tuple(names)


def php_cookie_config(threshold: int = PHP_COOKIE_MAX,
                      extra_names: Sequence[str] = ()) -> PhpCookieConfig:
    """Validate and build the HTTP-048 configuration.

    A threshold at or below the measured native ceiling is refused outright:
    below 768 bytes the rule would fire on a legitimate 256-character session
    ID, which is the one thing the measurement rules out. Anything under the
    4096-byte RFC 6265 figure is accepted but is no longer zero-FP, because
    an application may legitimately set a session ID of any length, so it
    warns.
    """
    if threshold <= PHP_COOKIE_NATIVE_CEILING:
        raise ValueError(
            f"HTTP-048 threshold must exceed the measured native generator "
            f"ceiling of {PHP_COOKIE_NATIVE_CEILING} bytes; {threshold} "
            f"would fire on a legitimate 256-character session ID")
    if threshold < PHP_COOKIE_MAX:
        print(f"httpwatch: warning: HTTP-048 threshold {threshold} is below "
              f"the RFC 6265 6.1 figure of {PHP_COOKIE_MAX}; the rule is no "
              f"longer false-positive-free", file=sys.stderr)
    names = list(PHP_SESSION_COOKIE_NAMES)
    for n in extra_names or ():
        b = n.encode("latin-1") if isinstance(n, str) else n
        if b and b not in names:
            names.append(b)
    return PhpCookieConfig(names=tuple(names), threshold=threshold)


def count_escapes(value: bytes) -> Dict[str, int]:
    """R2: count control and high-byte percent-escapes in a cookie value.

    Corroborating only. An application can pass binary to session_id(), so
    on its own this is near-zero-FP rather than zero-FP; it rides on the
    HTTP-048 evidence and is never a finding of its own.
    """
    control = high = total = 0
    for m in _PCT_ESCAPE_RE.finditer(value):
        total += 1
        b = int(m.group(1), 16)
        if b <= 0x1F or b == 0x7F:
            control += 1
        elif b >= 0x80:
            high += 1
    return {"control_escapes": control, "high_byte_escapes": high,
            "percent_escapes": total}


def header_lines(section: bytes) -> List[bytes]:
    """Split a header section into logical lines, joining obsolete folds.

    Folds are joined because a tolerant client joins them, so a folded
    Set-Cookie must not be a way around a length check. The join is
    length-preserving to within the one byte RFC 9110 5.2 replaces the fold
    with, and the last line may be incomplete - that is the normal case when
    this runs on a head still arriving.
    """
    out: List[bytes] = []
    for ln in section.split(b"\n"):
        if ln.endswith(b"\r"):
            ln = ln[:-1]
        if out and ln[:1] in (b" ", b"\t"):
            out[-1] = out[-1] + b" " + ln.lstrip(b" \t")
        else:
            out.append(ln)
    return out


def _php_cookie_hit(name: bytes, value: bytes,
                    cfg: PhpCookieConfig) -> Dict[str, Any]:
    """Build the evidence for one oversized PHP session cookie.

    The value never appears here, not even a prefix: its first bytes are a
    live session token and the rest is reclaimed worker heap that can hold
    other users' credentials and keys. Only lengths, escape counts and a
    short correlation hash leave this function - the discipline the
    r-services credential findings already follow.
    """
    esc = count_escapes(value)
    return {
        "cookie_name": name.decode("latin-1"),
        "encoded_length": len(value),
        "decoded_length": len(value) - 2 * esc["percent_escapes"],
        "threshold": cfg.threshold,
        "native_generator_ceiling": PHP_COOKIE_NATIVE_CEILING,
        "value_digest": redact(value),
        "control_escapes": esc["control_escapes"],
        "high_byte_escapes": esc["high_byte_escapes"],
    }


def _php_cookie_from_field(field: bytes,
                           cfg: PhpCookieConfig) -> Optional[Dict[str, Any]]:
    """Evaluate one Set-Cookie field value.

    RFC 6265 4.1.1 gives set-cookie-string = cookie-pair *( ";" SP
    cookie-av ), so the value is what lies between the first '=' and the
    first ';'. The cookie-name is compared literally: 6265 folds case for
    attribute names and for the domain, and nowhere for the cookie-name
    itself, and PHP matches session.name literally too - so 'phpsessid' is
    not PHP's cookie and is not treated as one.

    The threshold is deliberately conservative. RFC 6265 6.1 measures its
    4096-byte figure as "the sum of the length of the cookie's name, value,
    and attributes", so a value alone past 4096 is past the whole-cookie
    budget with the name and attributes still to count. Measuring the value
    alone can only ever miss a leak, never invent one.
    """
    eq = field.find(b"=")
    if eq < 0:
        return None
    name = field[:eq]
    if name not in cfg.names:
        return None
    value = field[eq + 1:]
    semi = value.find(b";")
    if semi >= 0:
        value = value[:semi]
    if len(value) <= cfg.threshold:
        return None
    return _php_cookie_hit(name, value, cfg)


def php_cookie_hits(section: bytes,
                    cfg: PhpCookieConfig = PHP_COOKIE_DEFAULTS,
                    ) -> List[Dict[str, Any]]:
    """R1 over an HTTP/1.x header section, complete or not.

    The rule is a length floor, so a value already past the threshold is
    past it whether or not the rest of the header ever arrives. Each
    Set-Cookie is evaluated independently; the field name is matched
    case-insensitively.
    """
    hits: List[Dict[str, Any]] = []
    for ln in header_lines(section):
        # field names are case-insensitive (RFC 9110 5.1)
        if ln[:11].lower() != b"set-cookie:":
            continue
        hit = _php_cookie_from_field(ln[11:].lstrip(b" \t"), cfg)
        if hit is not None:
            hits.append(hit)
    return hits


def php_cookie_hits_fields(headers: Sequence[Tuple[bytes, bytes]],
                           cfg: PhpCookieConfig = PHP_COOKIE_DEFAULTS,
                           ) -> List[Dict[str, Any]]:
    """R1 over decoded h2 response fields.

    The length is measured on the HPACK-decoded value, which is the same
    string an HTTP/1.x response carries literally; the Huffman-coded wire
    form is shorter and would make the threshold mean something else. Every
    set-cookie field is evaluated, not just the first: HTTP/2 carries each
    cookie as its own field and a map would drop all but one.
    """
    hits: List[Dict[str, Any]] = []
    for name, value in headers:
        if name.lower() != b"set-cookie":
            continue
        hit = _php_cookie_from_field(value, cfg)
        if hit is not None:
            hits.append(hit)
    return hits


HTTP048_NOTE = (
    "A PHP session cookie past the RFC 6265 6.1 user-agent minimum cannot "
    "function as a session, so this is not a long session ID; it is the "
    "response carrying back reclaimed worker heap. This records an exploit "
    "stage seen on the wire - it is not a vulnerable-or-not verdict on the "
    "host, and the value is deliberately never logged."
)


def php_cookie_findings(hits: Sequence[Dict[str, Any]],
                        flow_id: Optional[str] = None,
                        http_version: Optional[bytes] = None,
                        upload_progress: bool = False,
                        partial: bool = False,
                        ) -> List[Finding]:
    """Turn R1 hits into HTTP-048 findings, with R2 as attributes.

    `partial` marks a measurement taken on a header section that had not
    terminated, where every length is a floor rather than a total. Saying
    so is the difference between a number and a number that is wrong.
    """
    out: List[Finding] = []
    for hit in hits:
        ev = dict(hit)
        ev["attribution"] = PHP2SHELL_LABEL
        ev["finding_class"] = "exploit_stage_observed"
        if partial:
            ev["measured_on"] = "unterminated_head"
            ev["lengths_are_lower_bounds"] = True
        if http_version is not None:
            ev["http_version"] = (http_version.decode("latin-1")
                                  if isinstance(http_version, bytes)
                                  else str(http_version))
        if upload_progress:
            ev["preceded_by_multipart_upload_progress"] = True
        ev["note"] = HTTP048_NOTE
        out.append(make_finding("HTTP-048", ev, flow=flow_id))
    return out


class LeakDedup:
    """One HTTP-048 per server address:port per window.

    The count of hits suppressed in a window is carried on the first
    finding of the next one, because that is the first moment it can be
    known. Reporting every leaked response from a host under active
    exploitation would bury the one alert that matters.
    """

    def __init__(self, window: float = PHP_DEDUP_WINDOW):
        self.window = window
        self._state: Dict[Tuple[str, int], Tuple[float, int]] = {}

    def allow(self, key: Tuple[str, int], now: float) -> Tuple[bool, int]:
        first, suppressed = self._state.get(key, (None, 0))
        if first is None or now - first > self.window:
            self._state[key] = (now, 0)
            return True, suppressed
        self._state[key] = (first, suppressed + 1)
        return False, 0

    def expire(self, now: float) -> None:
        for key in [k for k, (t, _) in self._state.items()
                    if now - t > self.window * 2]:
            del self._state[key]



# ---------------------------------------------------------------------------
# Shared request-body decode pipeline (Tiers F and G)
# ---------------------------------------------------------------------------
# Nothing above this point decoded a request body. Tier C read Content-Length
# framed bodies as raw bytes and that was enough for a form-field name match;
# the Tier F and G rules need the bytes a server would actually hand its
# application, which means dechunking, and for multipart it means parsing the
# way the server's multipart layer parses.
#
# The parity risk is the whole game here (React2Shell's public tooling ships
# charset, padding, boundary and framing evasions). The approach taken is NOT
# "mirror one server exactly": a parser that under-approximates any affected
# server is an evasion route, and there are several affected stacks. Instead
# every part is decoded every plausible way and the rule matches on any of
# them. Over-approximating can only cost a false positive, and the rules it
# feed are anchored grammars where a spurious match is not a realistic
# outcome - which the measured negative corpora then confirm.

MULTIPART_MAX_PARTS = 256
MULTIPART_MAX_PART_BYTES = 1024 * 1024
# Charsets a multipart part may declare and a server may honour. UTF-16 and
# UTF-32 are in the public React2Shell tooling precisely because byte-level
# matchers miss them.
PART_CHARSETS = ("utf-8", "utf-16-le", "utf-16-be", "utf-16",
                 "utf-32-le", "utf-32-be", "utf-32", "latin-1")


def parse_content_type(value: Optional[bytes]) -> Tuple[bytes, Dict[bytes, bytes]]:
    """Split a Content-Type into its type and its parameters.

    Tolerant in the directions servers are tolerant: parameter names fold
    case, values may be quoted or bare, and a quoted value may contain a
    semicolon.
    """
    if not value:
        return b"", {}
    out: Dict[bytes, bytes] = {}
    main = value
    i = value.find(b";")
    if i >= 0:
        main, rest = value[:i], value[i + 1:]
    else:
        rest = b""
    pos = 0
    while pos < len(rest):
        eq = rest.find(b"=", pos)
        if eq < 0:
            break
        name = rest[pos:eq].strip(b" \t").lower()
        pos = eq + 1
        while pos < len(rest) and rest[pos] in b" \t":
            pos += 1
        if pos < len(rest) and rest[pos:pos + 1] == b'"':
            pos += 1
            buf = bytearray()
            while pos < len(rest):
                ch = rest[pos:pos + 1]
                if ch == b"\\" and pos + 1 < len(rest):
                    buf += rest[pos + 1:pos + 2]
                    pos += 2
                    continue
                if ch == b'"':
                    pos += 1
                    break
                buf += ch
                pos += 1
            val = bytes(buf)
        else:
            end = rest.find(b";", pos)
            if end < 0:
                end = len(rest)
            val = rest[pos:end].strip(b" \t")
            pos = end
        if name:
            out.setdefault(name, val)
        semi = rest.find(b";", pos)
        pos = len(rest) if semi < 0 else semi + 1
    return main.strip(b" \t").lower(), out


def dechunk(raw: bytes, start: int, cap: int) -> Tuple[bytes, bool, bool]:
    """Decode a chunked body. Returns (bytes, complete, truncated_at_cap).

    Bounded by construction: it stops at `cap` and says so, so a 23 MB body
    costs `cap` bytes of memory and not 23 MB. Tolerant of a bare-LF chunk
    line, because a server that accepts one hands its application the same
    bytes - and httpwatch already reports the bare LF separately as
    HTTP-006, so tolerating it here loses no evidence.
    """
    out = bytearray()
    pos = start
    n = len(raw)
    truncated = False
    while pos < n:
        nl = raw.find(b"\n", pos)
        if nl < 0:
            return bytes(out), False, truncated
        line = raw[pos:nl].rstrip(b"\r")
        semi = line.find(b";")
        size_field = line if semi < 0 else line[:semi]
        size_field = size_field.strip()
        try:
            size = int(size_field, 16)
        except ValueError:
            return bytes(out), False, truncated
        pos = nl + 1
        if size == 0:
            return bytes(out), True, truncated
        take = raw[pos:pos + size]
        room = max(cap - len(out), 0)
        if len(take) > room:
            truncated = True
        out += take[:room]
        pos += size
        # step over the chunk's trailing CRLF (or bare LF)
        if raw[pos:pos + 2] == b"\r\n":
            pos += 2
        elif raw[pos:pos + 1] == b"\n":
            pos += 1
    return bytes(out), False, truncated


def request_body(msg: ParsedMessage, raw: bytes,
                 cap: int) -> Tuple[bytes, Dict[str, Any]]:
    """The bytes a server would hand its application, bounded by `cap`.

    Content-coding is NOT undone here. Tier G owns Brotli, and a coded body
    that Tier F cannot read is recorded as such rather than guessed at.
    """
    info: Dict[str, Any] = {"framing": None, "truncated": False,
                            "complete": True, "coded": None}
    te = analyse_transfer_encoding(msg.get_all(b"transfer-encoding"))
    enc = (msg.get(b"content-encoding") or b"").strip().lower()
    if enc and enc != b"identity":
        info["coded"] = enc.decode("latin-1")[:64]
    if te["chunked"]:
        info["framing"] = "chunked"
        body, complete, trunc = dechunk(raw, msg.body_offset, cap)
        info["complete"], info["truncated"] = complete, trunc
        return body, info
    cl, _ = parse_content_length(msg.get_all(b"content-length"))
    if cl is None:
        info["framing"] = "none"
        return b"", info
    info["framing"] = "content-length"
    end = msg.body_offset + cl
    body = raw[msg.body_offset:min(end, len(raw))]
    info["complete"] = len(raw) >= end
    if len(body) > cap:
        body = body[:cap]
        info["truncated"] = True
    return body, info


@dataclass
class MultipartPart:
    index: int
    name: Optional[bytes] = None
    filename: Optional[bytes] = None
    charset: Optional[bytes] = None
    content_type: bytes = b""
    content: bytes = b""
    headers: List[Tuple[bytes, bytes]] = field(default_factory=list)


def parse_multipart(body: bytes, boundary: bytes,
                    max_parts: int = MULTIPART_MAX_PARTS,
                    max_part: int = MULTIPART_MAX_PART_BYTES,
                    ) -> Tuple[List[MultipartPart], Dict[str, Any]]:
    """Parse a multipart body the tolerant way servers parse it.

    Deliberately tolerant about: a preamble before the first delimiter
    (which is where the public tooling's 128 KB of junk goes, and it is
    ignored rather than being treated as an inspection window), LF-only line
    endings, part header name case, and a Content-Disposition whose name
    parameter is quoted, bare, or escaped. Duplicate field names are kept as
    separate parts rather than collapsed, because collapsing them is how a
    parameter-pollution evasion gets through.
    """
    meta: Dict[str, Any] = {"parts": 0, "preamble_bytes": 0,
                            "lf_only": False, "truncated_parts": 0,
                            "closed": False}
    if not boundary:
        return [], meta
    delim = b"--" + boundary
    first = body.find(delim)
    if first < 0:
        return [], meta
    meta["preamble_bytes"] = first
    parts: List[MultipartPart] = []
    pos = first
    while pos < len(body) and len(parts) < max_parts:
        pos += len(delim)
        if body[pos:pos + 2] == b"--":
            meta["closed"] = True
            break
        # skip the delimiter's own line ending
        if body[pos:pos + 2] == b"\r\n":
            pos += 2
        elif body[pos:pos + 1] == b"\n":
            pos += 1
            meta["lf_only"] = True
        nxt = body.find(delim, pos)
        chunk = body[pos:] if nxt < 0 else body[pos:nxt]
        # strip the CRLF that belongs to the following delimiter
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        elif chunk.endswith(b"\n"):
            chunk = chunk[:-1]
            meta["lf_only"] = True
        split = split_header_section(chunk)
        if split is None:
            hdr_bytes, content = chunk, b""
        else:
            hdr_bytes, off = split
            content = chunk[off:]
        part = MultipartPart(index=len(parts))
        for ln in header_lines(hdr_bytes):
            c = ln.find(b":")
            if c < 0:
                continue
            hname = ln[:c].strip(b" \t").lower()
            hval = ln[c + 1:].strip(b" \t")
            part.headers.append((hname, hval))
            if hname == b"content-disposition":
                _, params = parse_content_type(hval)
                part.name = params.get(b"name")
                part.filename = params.get(b"filename")
            elif hname == b"content-type":
                part.content_type, cparams = parse_content_type(hval)
                part.charset = cparams.get(b"charset")
        if len(content) > max_part:
            content = content[:max_part]
            meta["truncated_parts"] += 1
        part.content = content
        parts.append(part)
        if nxt < 0:
            break
        pos = nxt
    meta["parts"] = len(parts)
    return parts, meta


def decode_every_way(data: bytes,
                     declared: Optional[bytes] = None) -> List[Tuple[str, str]]:
    """Decode one part every plausible way, as (charset_label, text) pairs.

    A single "mirror the server" decode is an evasion route: there are
    several affected stacks and the public tooling ships UTF-16 and UTF-32
    declarations precisely because a matcher that guesses wrong misses. So
    the declared charset is honoured AND utf-8 is always tried, and the rule
    above matches on any decode. Over-approximating costs only a possible
    false positive, and the grammars these feed are anchored.
    """
    order: List[str] = ["utf-8"]
    if declared:
        label = declared.decode("latin-1", "replace").strip().strip('"').lower()
        alias = {"utf16": "utf-16", "utf-16le": "utf-16-le",
                 "utf-16be": "utf-16-be", "utf32": "utf-32",
                 "utf-32le": "utf-32-le", "utf-32be": "utf-32-be",
                 "iso-8859-1": "latin-1", "us-ascii": "ascii",
                 "ucs-2": "utf-16-le"}.get(label, label)
        if alias not in order:
            order.insert(0, alias)
    # The wide encodings are always tried: a part may omit the declaration
    # and still be read as UTF-16 by a server that sniffs a BOM.
    for extra in ("utf-16-le", "utf-16-be"):
        if extra not in order:
            order.append(extra)
    out: List[Tuple[str, str]] = []
    seen: set = set()
    for enc in order:
        try:
            text = data.decode(enc)
        except (UnicodeDecodeError, LookupError, ValueError):
            continue
        if text not in seen:
            seen.add(text)
            out.append((enc, text))
    return out


def urldecode(data: bytes) -> bytes:
    """Percent-decode and turn '+' into a space, as a form parser does."""
    data = data.replace(b"+", b" ")
    if b"%" not in data:
        return data
    out = bytearray()
    i = 0
    while i < len(data):
        if data[i:i + 1] == b"%" and i + 2 < len(data) + 1:
            hexpair = data[i + 1:i + 3]
            if len(hexpair) == 2:
                try:
                    out.append(int(hexpair, 16))
                    i += 3
                    continue
                except ValueError:
                    pass
        out += data[i:i + 1]
        i += 1
    return bytes(out)


def urlencoded_names(data: bytes, limit: int = 4096) -> List[bytes]:
    """Parameter NAMES from a query string or urlencoded body.

    Names only. The values are where a web shell and any legitimate form
    data both live, and no rule here reads them.
    """
    names: List[bytes] = []
    for pair in re.split(rb"[&;]", data):
        if not pair:
            continue
        eq = pair.find(b"=")
        raw = pair if eq < 0 else pair[:eq]
        names.append(urldecode(raw))
        if len(names) >= limit:
            break
    return names


# ---------------------------------------------------------------------------
# Tier E: attack-shaped request headers
# ---------------------------------------------------------------------------
# HTTP-080 Shellshock (CVE-2014-6271 and the function-import siblings).
#
# A vulnerable bash imports a function from an environment variable only when
# the value begins with exactly these four bytes, and a CGI server copies
# every request header into an HTTP_* variable. There is no encoding, case or
# spacing latitude at the load-bearing bytes, which is the whole reason this
# is a rule and ${jndi: is not: Log4Shell tolerates nested lookups and lands
# in any logged field, so the attacker has room to vary it. Here they have
# four bytes and no room at all.
#
# Measured on bash 5.2.21 through the patch-27 BASH_FUNC_name%% import path,
# which runs the same STREQN check in variables.c:
#   '() { echo X; }'   imported        '(){ echo X; }'    not imported
#   '() { echo X;}'    imported        '()  { echo X; }'  not imported
#                                      ' () { echo X; }'  not imported
#                                      '() {echo X; }'    not imported
#                                      '(] { echo X; }'   not imported
# So the prefix is the condition, and the body after it is free - which is
# why every family variant, including 6278's '() { _; } >_[$($())] {', still
# begins with these bytes.
SHELLSHOCK_PREFIX = b"() {"
# The 6278 shape's distinguishing marker, recorded as a variant, not matched.
SHELLSHOCK_6278_MARKER = b">_["


def check_shellshock_fields(headers: Sequence[Tuple[bytes, bytes]],
                            obs_fold: bool = False,
                            cfg: WatchConfig = WATCH_DEFAULTS,
                            flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-080 over every request header value.

    Scope is every header name without exception - Cookie, User-Agent,
    Referer and anything custom - because CGI exports them all. Values are
    already OWS-trimmed and obs-folds already joined by parse_message, which
    is the recipient behaviour this has to mirror: a fold is a way to split
    the prefix across two lines, and joining it first closes that.
    """
    findings: List[Finding] = []
    for name, value in headers:
        value = value.strip(b" \t")
        if not value.startswith(SHELLSHOCK_PREFIX):
            # Mid-value is not a finding: bash imports on the prefix only.
            continue
        ev = {
            "header_name": name.decode("latin-1")[:64],
            "value_length": len(value),
            "variant": ("6278_redir_shape"
                        if SHELLSHOCK_6278_MARKER in value else "plain"),
            "value_digest": redact(value),
            "obs_folded": obs_fold,
            "note": "A vulnerable bash imports a function only when the "
                    "value begins with exactly '() {'. Measured: no-space, "
                    "double-space and leading-space forms are not imported, "
                    "so there is no latitude here to vary. This records an "
                    "attempt - whether the target runs bash CGI at all is "
                    "not visible on the wire.",
        }
        if cfg.log_attack_payload:
            ev["payload"] = value.decode("latin-1")[:512]
        findings.append(make_finding("HTTP-080", ev, flow=flow_id))
    return findings


def check_shellshock(msg: ParsedMessage,
                     cfg: WatchConfig = WATCH_DEFAULTS) -> List[Finding]:
    return check_shellshock_fields(msg.headers, obs_fold=msg.obs_fold, cfg=cfg)


# ---------------------------------------------------------------------------
# HTTP-081 Java4Shell (CVE-2026-114938).
#
# Crafted Base64 drives HotSpot's AVX-512 intrinsic 62-63 bytes past a heap
# array. The intrinsic is reached on whole 64-byte blocks, so the published
# minimum is 65 characters on JDK 21/25/27 and 129 on 17; the bad length
# comes from a padded tail in the final partial block.
#
# What makes this a rule rather than a signature: RFC 4648 fixes the output
# shape. A padded encoding has a length that is a multiple of four, padding
# only in a trailing run, and at most two '='. No encoder produces anything
# else. Unpadded Base64 carries no '=' at all and is legitimate at any
# length, so it is never flagged.
#
# Scope is deliberately narrow. Calif withheld the product-specific fields,
# saying only that authentication, file uploads and network messages can
# reach the decoder. This rule covers only fields whose content the protocol
# itself fixes as Base64 - RFC 7617 Basic and RFC 4559 Negotiate credentials
# - and does not go looking for the withheld carriers. Note RFC 9110's
# token68 permits any number of trailing '=', so HTTP does not forbid the
# trigger; the violation is at the Base64 level, inside a field specified as
# Base64.
JAVA4SHELL_SCHEMES = (b"basic", b"negotiate")
# 64 is the intrinsic's block size, and covers the JDK 17 threshold too: a
# longer input still has to pass 64 before it reaches the tail.
JAVA4SHELL_MIN_CORE = 64
B64_STD_ALPHABET = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
B64_URL_ONLY = frozenset(b"-_")


def base64_padding_violations(value: bytes) -> Dict[str, Any]:
    """Describe how a Base64 value departs from RFC 4648, if it does.

    Returns the violation list plus the facts a finding needs. Nothing here
    decodes the value: it is a credentials field and stays unread.
    """
    stripped = value.rstrip(b"=")
    pad_run = len(value) - len(stripped)
    violations: List[str] = []
    if pad_run:
        if len(value) % 4 != 0:
            # The published shape: every reported tail (=, ==, X=, X==, XY=,
            # ===) after a whole block lands here.
            violations.append("len_mod4")
        if pad_run > 2:
            violations.append("pad_run")
    if b"=" in stripped:
        violations.append("inner_pad")
    chars = set(stripped)
    return {
        "violations": violations,
        "core_length": len(stripped),
        "pad_run": pad_run,
        "total_length": len(value),
        "non_alphabet": sorted(
            bytes([c]).decode("latin-1")
            for c in chars - B64_STD_ALPHABET - {ord("=")}),
        "base64url_chars": bool(chars & B64_URL_ONLY),
    }


def check_java4shell_fields(headers: Sequence[Tuple[bytes, bytes]],
                            flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-081 over Authorization and Proxy-Authorization."""
    findings: List[Finding] = []
    by_name: Dict[bytes, List[bytes]] = {}
    for n, v in headers:
        by_name.setdefault(n.lower(), []).append(v)
    for field in (b"authorization", b"proxy-authorization"):
        for raw in by_name.get(field, ()):
            parts = raw.split(None, 1)
            if len(parts) != 2:
                continue
            scheme = parts[0].lower()
            if scheme not in JAVA4SHELL_SCHEMES:
                continue
            creds = parts[1].strip(b" 	")
            info = base64_padding_violations(creds)
            if not info["violations"]:
                continue
            if info["core_length"] < JAVA4SHELL_MIN_CORE:
                # Short malformed values cannot reach the intrinsic. Counter
                # material, not an alert.
                continue
            if info["non_alphabet"]:
                # A value carrying characters outside the alphabet is a
                # client bug, not the trigger shape. Also a counter.
                continue
            ev = {
                "header_name": field.decode("ascii"),
                "scheme": scheme.decode("ascii"),
                "violations": info["violations"],
                "credentials_length": info["total_length"],
                "core_length": info["core_length"],
                "pad_run": info["pad_run"],
                "value_digest": redact(creds),
                "note": "No RFC 4648 encoder emits this padding, and the "
                        "value is long enough to reach the AVX-512 Base64 "
                        "intrinsic (65 characters on JDK 21/25/27, 129 on "
                        "17). Trigger-shaped input sent - the CPU flags and "
                        "JVM build that decide whether the target is "
                        "affected are host state and are not on the wire.",
            }
            findings.append(make_finding("HTTP-081", ev, flow=flow_id))
    return findings


def check_java4shell(msg: ParsedMessage) -> List[Finding]:
    return check_java4shell_fields(msg.headers)


# === cPanel tier (X1 HTTP-127, X2 HTTP-128) ===============================
#
# Both rules key on a structural fact RFC 7617 section 2 forbids: a decoded
# Basic user-id or password "MUST NOT contain any control characters". No
# compliant client ever sends one, so a control byte in the decoded
# credential is attacker-shaped, not a payload signature. X1 is the cPanel
# session-file CRLF line injection of CVE-2026-41940; X2 is the generic
# posture line for any control byte, reusing the Java4Shell scheme split but
# - unlike Java4Shell, which never decodes - decoding leniently to inspect
# the bytes. The injected key NAMES and the other corroborating signals are
# ANNOTATIONS that never gate, which keeps X1 out of the rejected signature
# engine: the trigger is the control byte alone.
CPANEL_COOKIES = (b"whostmgrsession", b"cpsession", b"webmailsession")
# Native cleartext cPanel/WHM/webmail ports, and the TLS ports as seen behind
# an offloader (cpsrvd receives cleartext there, so the sensor does too).
CPANEL_PORTS = frozenset({2082, 2086, 2095, 2083, 2087, 2096})
# Names the exploit injects as extra session lines. Reported as names only;
# their values are never logged, and their presence never gates the finding.
CPANEL_INJECT_KEYS = (b"successful_internal_auth_with_timestamp",
                      b"user", b"tfa_verified", b"hasroot")
CPANEL_LOGIN_WINDOW = 120.0        # a POST /login precursor this recent annotates
# C0 controls plus DEL. CR (0x0D) and LF (0x0A) are the X1 subset.
_CTL_BYTES = frozenset(range(0x00, 0x20)) | {0x7F}
_B64_ALPHABET_STD = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
import re as _re
_CPSESS_RE = _re.compile(rb"/cpsess\d{10}")


def basic_decode_lenient(token: bytes) -> Optional[bytes]:
    """Decode a Basic token as a lenient superset of RFC 4648.

    cpsrvd's own base64 strictness is not known (closed source, not run), so
    this accepts what a tolerant decoder would: surrounding and internal
    whitespace, the URL-safe alphabet, and missing or extra padding. A value
    that cannot be decoded at all - a lone trailing character, or nothing
    left after cleanup - returns None and fires nothing.
    """
    import base64
    t = bytes(c for c in token if c not in b" \t\r\n\x0b\x0c")
    t = t.replace(b"-", b"+").replace(b"_", b"/")
    t = t.rstrip(b"=")
    if not t:
        return None
    if any(c not in _B64_ALPHABET_STD for c in t):
        return None            # a non-alphabet byte: a client bug, not decodable here
    if len(t) % 4 == 1:
        return None            # a single leftover base64 char is not decodable
    t = t + b"=" * ((-len(t)) % 4)
    try:
        out = base64.b64decode(t, validate=False)
    except Exception:
        return None
    return out or None


def _basic_tokens(msg: ParsedMessage) -> List[bytes]:
    """Every Basic credential token on the request, scheme case-insensitive."""
    out: List[bytes] = []
    for raw in (msg.get_all(b"authorization")
                + msg.get_all(b"proxy-authorization")):
        parts = raw.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == b"basic":
            out.append(parts[1].strip(b" \t"))
    return out


class CpanelArmory:
    """Per-client corroboration for the cPanel tier - annotations only.

    Keyed by the client address, because the attack reuses one client across
    several connections (the failed POST /login, the injected GET, the
    token-replay GETs). Nothing here gates a finding; it only enriches the
    evidence so an operator can tell an attempt from one that landed.
    """

    def __init__(self) -> None:
        self.clients: Dict[str, Dict[str, float]] = {}

    def mark_login(self, client: str, now: float) -> None:
        self.clients.setdefault(client, {})["login"] = now

    def login_recent(self, client: str, now: float, window: float) -> bool:
        e = self.clients.get(client)
        return bool(e and 0.0 <= now - e.get("login", -1e18) <= window)

    def mark_cpsess(self, client: str, now: float) -> None:
        self.clients.setdefault(client, {})["cpsess"] = now

    def cpsess_seen(self, client: str, now: float, ttl: float) -> bool:
        e = self.clients.get(client)
        return bool(e and 0.0 <= now - e.get("cpsess", -1e18) <= ttl)


def observe_cpanel_response(msg: ParsedMessage, peer: Optional[Tuple[str, str, int]],
                            armory: Optional["CpanelArmory"], now: float) -> None:
    """Record a 307 whose Location leaks /cpsessNNNNNNNNNN (the injection
    landed on an unpatched server). Response-side, annotation only."""
    if armory is None or peer is None or msg.kind != "response":
        return
    if (msg.status or 0) != 307:
        return
    loc = msg.get(b"location") or b""
    if _CPSESS_RE.search(loc):
        armory.mark_cpsess(peer[0], now)


def check_cpanel_basic(msg: ParsedMessage,
                       peer: Optional[Tuple[str, str, int]] = None,
                       armory: Optional["CpanelArmory"] = None,
                       now: float = 0.0,
                       flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-127 (X1) and HTTP-128 (X2)."""
    if msg.kind != "request":
        return []
    client = peer[0] if peer else ""
    dst_port = peer[2] if peer else 0

    # Precursor annotation: a failed pre-auth POST /login/?login_only=1 arms
    # the client window. Marking it is all this does; it never gates.
    if armory is not None and client and (msg.method or b"").upper() == b"POST":
        path = (msg.target or b"")
        base, _, query = path.partition(b"?")
        if base.rstrip(b"/").endswith(b"/login") or base.endswith(b"login.cgi"):
            if b"login_only=1" in query:
                armory.mark_login(client, now)

    tokens = _basic_tokens(msg)
    if not tokens:
        return []

    # cPanel context: a session cookie on this request, or a cPanel port.
    cookie_names: List[str] = []
    cookie_no_hex_tail = False
    for raw in msg.get_all(b"cookie"):
        for k, v in parse_cookie(raw):
            if k.lower() in CPANEL_COOKIES:
                cookie_names.append(k.lower().decode("latin-1"))
                # the live exploit strips the ",<obhex>" tail so the stored
                # password is not re-encoded; a value without it is a tell.
                tail = v.rsplit(b",", 1)
                if len(tail) != 2 or not tail[1] or any(
                        c not in b"0123456789abcdefABCDEF" for c in tail[1]):
                    cookie_no_hex_tail = True
    port_ctx = dst_port in CPANEL_PORTS
    cpanel_ctx = bool(cookie_names) or port_ctx

    out: List[Finding] = []
    for token in tokens:
        decoded = basic_decode_lenient(token)
        if decoded is None:
            continue
        ctl = sorted({b for b in decoded if b in _CTL_BYTES})
        if not ctl:
            continue
        cr = decoded.count(0x0D)
        lf = decoded.count(0x0A)
        if (cr or lf) and cpanel_ctx:
            # X1 - CVE-2026-41940. Supersedes X2 on this request.
            inj = [k.decode("latin-1") for k in CPANEL_INJECT_KEYS
                   if k + b"=" in decoded]
            ev = {
                "cve": "CVE-2026-41940", "kev": True,
                "port": dst_port,
                "context": ("session_cookie" if cookie_names else "cpanel_port"),
                "cookie_names": sorted(set(cookie_names)) or None,
                "cr_count": cr, "lf_count": lf,
                "scheme": "Basic",
                # annotations - never gates
                "cookie_missing_hex_tail": cookie_no_hex_tail or None,
                "injected_key_names": inj or None,
                "login_precursor_120s": bool(
                    armory and client
                    and armory.login_recent(client, now, CPANEL_LOGIN_WINDOW))
                    or None,
                "cpsess_leak_seen_from_client": bool(
                    armory and client
                    and armory.cpsess_seen(client, now, 3600.0)) or None,
                "note": "A cPanel Basic credential base64-decodes to bytes "
                        "carrying a CR/LF. RFC 7617 forbids control "
                        "characters in a credential, and the CVE-2026-41940 "
                        "fix stores the password always-encoded, so this is "
                        "the session-file line injection, not legitimate "
                        "traffic. Injected key names and the login/cpsess "
                        "signals are corroboration only; the decoded "
                        "credential is never logged.",
            }
            out.append(make_finding("HTTP-127", ev, flow=flow_id))
        else:
            # X2 - generic RFC 7617 control-byte posture. Covers a CR/LF with
            # no cPanel context and any other control byte; X1 has already
            # claimed the cPanel CR/LF case above, so never two findings.
            ev = {
                "port": dst_port,
                "scheme": "Basic",
                "ctl_bytes": ["0x%02X" % b for b in ctl],
                "ctl_count": sum(1 for b in decoded if b in _CTL_BYTES),
                "host": (msg.get(b"host") or b"").decode("latin-1") or None,
                "note": "Basic credentials base64-decode to bytes carrying a "
                        "C0/DEL control character, which RFC 7617 section 2 "
                        "forbids in a user-id or password. No compliant "
                        "client sends this. The decoded credential is never "
                        "logged.",
            }
            out.append(make_finding("HTTP-128", ev, flow=flow_id))
    return out



# ---------------------------------------------------------------------------
# Tier F: attack-shaped request bodies and parameters
# ---------------------------------------------------------------------------
# HTTP-082 React2Shell (CVE-2025-55182 / CVE-2025-66478).
#
# React's Flight protocol serialises a Server Action's arguments as numbered
# form fields holding JSON, in which a leading '$' marks a reference. The
# defect was that reference resolution walked inherited properties, so a
# reference path could step from a chunk onto the prototype chain and reach
# the Function constructor. React's fix is one line of intent: requireModule
# returns a value only when hasOwnProperty.call(moduleExports, name) holds.
#
# The rule is NOT a list of dangerous property names, and that matters.
# Trend Micro's analysis shows the minimum viable chain is $1:then:constructor
# - no __proto__, no prototype, and a single constructor segment - so a rule
# keyed on "__proto__ or prototype, or constructor twice" misses the cheapest
# working payload. Elastic's published rule has the same gap and matches on
# the raw request body, which the public tooling's charset and padding flags
# defeat outright.
#
# What is actually invariant is the path traversal itself. MEASURED, not
# assumed: 704 JSON string values produced by real encodeReply from
# react-server-dom-webpack 19.0.0, 19.0.1, 19.1.1, 19.1.2, 19.2.0 and 19.2.1
# - covering every reference form the reply direction emits ($0 back-refs,
# $Q/$W Map and Set, $K FormData, $B Blob, $o typed array, $x async
# iterable, $@ Promise, $F server reference, $D Date, $n BigInt, $NaN,
# $Infinity, $undefined, $-0), objects whose OWN keys are literally named
# constructor, prototype, then and __proto__, Maps and Sets keyed on those
# names, deep nesting, circular references and strings full of colons - and
# ZERO of them is a property-path reference. A real encoder never emits one.
#
# Two details the measurement settled:
#   - a user string that itself begins with '$' is emitted '$$'-escaped, so
#     user data can never be mistaken for a reference;
#   - a Date is emitted as $D2026-11-22T22:00:00.000Z, which CONTAINS colons.
#     An unanchored "reference with a colon in it" rule fires on every Date
#     in every Server Action. Hence the anchor, and the numeric chunk id.
FLIGHT_PATH_REF = re.compile(r"^\$[0-9]+(?::[^:]+)+$")
# === Oracle XDB tier (Z1 HTTP-131) =======================================
#
# Preflight Oracle24Shell (CVE-2026-127507). One trigger rule on a request
# header and one exposure posture on the TNS listener (HTTP-132, below with
# the TNS framer). Both are passive: the trigger reports a header a client
# sent, the posture reports a CONNECT a client sent. Neither probes.
#
# Z1 keys on the victim's own grammar, inverted. Oracle XDB's qmhParseAuth
# reads an aws-scheme Authorization header as  aws "<username>":<credential>
# - a quoted username, a CLOSING quote, a colon, then the credential. The
# bug is that the length of the username is computed from the two quote
# positions without first confirming a closing quote exists: with no closing
# quote before the colon the length underflows. So the structural tell is
# exactly: an opening quote whose matching close does not arrive before the
# ':' . A compliant client never sends that - a real aws header always
# carries  "A":...  with both quotes - so this is a grammar violation, not a
# payload signature, and it is zero-FP against ordinary AWS SigV4 or S3
# Authorization headers, whose credentials do not begin with a quote at all.
#
# Scheme case-insensitive (confirmed on Xint's page). The Basic variant
# carries the same bytes base64-encoded, so the handler base64-decodes first
# and applies the identical shape test (Xint: the malformed form decodes
# from Ijo= to  ":  ). No whitespace rule is published, so none is assumed
# beyond the one space that RFC 7235 puts between scheme and credential;
# anything subtler is flagged in the README, not guessed (DECODE PARITY).
#
# Oracle Database was not run - it is closed and the sandbox cannot reach
# the container registry. The shape is Xint's and Equixly's; it is checked
# in the xcheck tier against python-oracledb-built packets and the Wireshark
# TNS dissector, neither of which is an Oracle server.
_XDB_AWS_SCHEME = b"aws"


def oracle_xdb_auth_match(credential: bytes) -> Optional[Dict[str, Any]]:
    """Does a credential carry the empty/unterminated quoted-username shape?

    The credential is the part after the scheme. Returns evidence when an
    opening quote is not matched by a closing quote before the first ':',
    else None. Two sub-shapes are distinguished for the evidence only; both
    share the missing-closing-quote invariant that underflows the length:
      - empty_quoted:        ':' immediately after the opening quote  ("::.. no: ":)
      - unterminated_quoted: a username byte, then ':' , still no close ("A:..)
    The documented, demonstrated trigger is the empty case; the unterminated
    case shares the invariant and is reported under the same rule, as the
    preflight's R1 definition directs, with the caveat recorded in the README.
    """
    if not credential or credential[0] != 0x22:      # must begin with a quote
        return None
    colon = credential.find(b":", 1)
    if colon < 0:
        return None                                   # no colon: not this grammar
    close = credential.find(b"\x22", 1)
    if close != -1 and close < colon:
        return None                                   # a closing quote precedes ':'
    shape = "empty_quoted" if colon == 1 else "unterminated_quoted"
    return {"shape": shape, "colon_offset": colon}


def _xdb_auth_schemes(msg: ParsedMessage) -> List[Tuple[str, bytes]]:
    """(scheme_label, credential) pairs for aws and Basic, request-side.

    aws is read as sent; Basic is base64-decoded first. Scheme match is
    case-insensitive. Proxy-Authorization is included - an XDB request
    traversing a proxy carries the same header there.
    """
    out: List[Tuple[str, bytes]] = []
    for raw in (msg.get_all(b"authorization")
                + msg.get_all(b"proxy-authorization")):
        parts = raw.split(None, 1)
        if len(parts) != 2:
            continue
        scheme, cred = parts[0].lower(), parts[1].strip(b" \t")
        if scheme == _XDB_AWS_SCHEME:
            out.append(("aws", cred))
        elif scheme == b"basic":
            dec = basic_decode_lenient(cred)
            if dec is not None:
                out.append(("Basic", dec))
    return out


def check_oracle_xdb_auth(msg: ParsedMessage,
                          flow_id: Optional[str] = None,
                          transport: str = "http") -> List[Finding]:
    """HTTP-131 (Z1). Request-header trigger for CVE-2026-127507.

    Fires on the first qualifying header. The credential bytes are never
    logged - only the sub-shape and the colon offset, which carry no secret.
    """
    if msg.kind != "request":
        return []
    for scheme, credential in _xdb_auth_schemes(msg):
        hit = oracle_xdb_auth_match(credential)
        if hit is None:
            continue
        ev = {
            "scheme": scheme,
            "quoted_username_shape": hit["shape"],
            "transport": transport,
            "note": "An Oracle XDB aws-form Authorization header whose "
                    "quoted username has no closing quote before the ':'. "
                    "A compliant aws header carries both quotes; this is the "
                    "length-underflow shape of CVE-2026-127507 "
                    "(Oracle24Shell), read structurally from the header. The "
                    "demonstrated trigger is the empty-username case; the "
                    "unterminated case shares the missing-close invariant. "
                    "The credential bytes are never logged.",
        }
        return [make_finding("HTTP-131", ev, flow=flow_id)]
    return []


# === Oracle TNS framer + XDB exposure (Z2 HTTP-132) ======================
#
# Gate G1, settled by measurement rather than a live server. The sandbox
# cannot pull the Oracle Free container (the registry host is blocked at the
# proxy), so the framing was established from genuine client packets and the
# Wireshark TNS dissector:
#   - python-oracledb 26.2 (thin) built a real CONNECT for a
#     (PRESENTATION=HTTP)(SERVICE_NAME=FREEXDB) descriptor; tshark 4.2.2
#     dissected it as TNS Connect(1) with Length/Offset of Connect Data at
#     bytes 24-25 / 26-27, and the connect-data CLEARTEXT and readable.
#   - a benign GET (no Authorization) wrapped in a DATA(6) packet dissected
#     as TNS Data(6) with the HTTP bytes cleartext at offset 10 (8-byte
#     header + 2-byte data flags).
# So on the 1521 listener path the XDB HTTP request rides inside DATA
# packets, in cleartext, UNLESS Oracle Native Network Encryption or TLS is
# negotiated - in which case the DATA payload is ciphertext and Z1 goes
# blind there, exactly as the HTTPS XDB path is opaque. Z2's CONNECT posture
# still stands then, because the CONNECT/ACCEPT handshake precedes any
# encryption negotiation. This framer reads the classic 16-bit-length TNS
# header, which is what the current thin client emits; a session that
# negotiates the larger (32-bit) header would need an extension, and the
# README records that scope. R3 (a listener-version posture) is deferred:
# the server version appears only in the ACCEPT/VSNNUM, which needs a live
# listener the sandbox cannot reach - noted, not guessed.
TNS_CONNECT = 1
TNS_ACCEPT = 2
TNS_REFUSE = 4
TNS_REDIRECT = 5
TNS_DATA = 6
TNS_HEADER_LEN = 8
TNS_DATA_PAYLOAD_OFFSET = 10          # 8-byte header + 2-byte data flags
_TNS_CONNECT_MIN = 58                 # a CONNECT cannot be shorter
_TNS_PKT_MAX = 0x2000                 # SDU ceiling for the classic header

_TNS_PRESENTATION_RE = re.compile(rb"\(\s*PRESENTATION\s*=\s*([A-Za-z0-9]+)",
                                  re.IGNORECASE)
_TNS_SERVICE_RE = re.compile(rb"\(\s*SERVICE_NAME\s*=\s*([^)\s]+)",
                             re.IGNORECASE)
_TNS_SID_RE = re.compile(rb"\(\s*SID\s*=\s*([^)\s]+)", re.IGNORECASE)


def looks_like_tns(data: bytes) -> bool:
    """Is this the start of a TNS CONNECT packet?

    Strict on purpose: the type byte is CONNECT, the packet checksum field
    is zero (as a real client sends it), and the declared length is in the
    CONNECT range. classify() tries HTTP first, so an HTTP request can never
    reach here; this only has to separate a TNS CONNECT from arbitrary bytes.
    """
    if len(data) < TNS_HEADER_LEN:
        return False
    if data[4] != TNS_CONNECT:
        return False
    if data[2:4] != b"\x00\x00":          # packet checksum, zero in practice
        return False
    declared = int.from_bytes(data[0:2], "big")
    return _TNS_CONNECT_MIN <= declared <= _TNS_PKT_MAX


def take_tns_packet(buf: bytearray) -> Optional[Tuple[int, bytes, int]]:
    """Peel one whole TNS packet off the front of buf.

    Returns (type, packet_bytes, consumed) or None if a whole packet is not
    yet present. A packet whose declared length is impossible returns a
    1-byte consume so a desynced stream cannot wedge the parser.
    """
    if len(buf) < TNS_HEADER_LEN:
        return None
    declared = int.from_bytes(buf[0:2], "big")
    if declared < TNS_HEADER_LEN or declared > 0xFFFF:
        return (-1, b"", 1)               # malformed: skip one byte
    if len(buf) < declared:
        return None
    return (buf[4], bytes(buf[:declared]), declared)


def tns_connect_data(packet: bytes) -> Optional[bytes]:
    """The connect-data blob of a CONNECT packet, by its length/offset fields.

    Length at bytes 24-25, offset at bytes 26-27 (both big-endian), as the
    tshark TNS dissector reads them and as a genuine thin-client CONNECT was
    measured to carry. Bounds are checked; nothing is logged by this helper.
    """
    if len(packet) < 28 or packet[4] != TNS_CONNECT:
        return None
    cd_len = int.from_bytes(packet[24:26], "big")
    cd_off = int.from_bytes(packet[26:28], "big")
    if cd_len <= 0 or cd_off < TNS_HEADER_LEN or cd_off + cd_len > len(packet):
        return None
    return packet[cd_off:cd_off + cd_len]


def oracle_xdb_exposure_match(connect_data: bytes) -> Optional[Dict[str, Any]]:
    """Does a CONNECT select XDB HTTP? PRESENTATION=HTTP and/or an XDB service.

    PRESENTATION must be exactly HTTP (not HTTPS, which is the opaque path).
    A SERVICE_NAME or SID whose value ends XDB is the other, independent
    signal. Returns the matched signals, or None.
    """
    signals: Dict[str, Any] = {}
    m = _TNS_PRESENTATION_RE.search(connect_data)
    if m and m.group(1).upper() == b"HTTP":
        signals["presentation"] = "HTTP"
    for rx, key in ((_TNS_SERVICE_RE, "service_name"), (_TNS_SID_RE, "sid")):
        m = rx.search(connect_data)
        if m and m.group(1).upper().endswith(b"XDB"):
            signals[key] = m.group(1).decode("latin-1")
    return signals or None


def check_oracle_xdb_exposure(connect_data: bytes,
                              peer: Optional[Tuple[str, str, int]] = None,
                              now: float = 0.0,
                              flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-132 (Z2). XDB HTTP reachability posture from a TNS CONNECT.

    Never a vulnerable/not verdict and never a CVE claim - it says only that
    the listener will route HTTP into XDB, which is the enabling surface for
    CVE-2026-127507. The connect-data is parsed for the two signals; no
    connect-data bytes beyond the matched service name are logged.
    """
    hit = oracle_xdb_exposure_match(connect_data)
    if hit is None:
        return []
    ev: Dict[str, Any] = dict(hit)
    if peer:
        ev["client"], ev["server"], ev["server_port"] = peer
    ev["note"] = ("A TNS CONNECT selects XDB HTTP on this listener "
                  "(PRESENTATION=HTTP and/or an XDB service). XDB HTTP is "
                  "the surface CVE-2026-127507 is reached through; verify "
                  "the listener is patched (19.33 / 23.26.4 / CPU465). This "
                  "is an exposure signal, not a vulnerability verdict.")
    return [make_finding("HTTP-132", ev, flow=flow_id)]


# Recorded on the finding so an analyst can see which chain was used. These
# never gate the rule - the traversal does.
JS_INHERITED_NAMES = frozenset({
    "__proto__", "prototype", "constructor", "then",
    "toString", "valueOf", "hasOwnProperty", "isPrototypeOf",
    "propertyIsEnumerable", "toLocaleString", "__defineGetter__",
    "__defineSetter__", "__lookupGetter__", "__lookupSetter__",
    "call", "apply", "bind", "arguments", "caller", "__loo",
})
RSC_ACTION_HEADERS = (b"next-action", b"rsc-action-id", b"rsc-action")
_JSON_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')


def json_string_values(text: str) -> List[str]:
    """Every JSON string value in `text`, with escapes resolved.

    A real parse first, because that is what the server does and it resolves
    \\uXXXX for free. The regex fallback exists because an evasive body need
    not be valid JSON overall, and a rule that gave up on a parse error
    would be evaded by one trailing comma.
    """
    out: List[str] = []
    try:
        doc = json.loads(text)
    except Exception:
        doc = None
    if doc is not None:
        stack = [doc]
        while stack:
            node = stack.pop()
            if isinstance(node, str):
                out.append(node)
            elif isinstance(node, dict):
                stack.extend(node.keys())
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
        return out
    for m in _JSON_STRING.finditer(text):
        try:
            out.append(json.loads('"' + m.group(1) + '"'))
        except Exception:
            out.append(m.group(1))
    return out


def flight_path_references(text: str) -> List[Dict[str, Any]]:
    """Property-path Flight references in one decoded part."""
    hits: List[Dict[str, Any]] = []
    for value in json_string_values(text):
        if not FLIGHT_PATH_REF.match(value):
            continue
        chunk, *segments = value[1:].split(":")
        hits.append({
            "chunk_id": chunk,
            "segments": segments,
            "depth": len(segments),
            "traverses_inherited": sorted(
                {sg for sg in segments if sg in JS_INHERITED_NAMES}),
        })
    return hits


def looks_like_flight_field(name: Optional[bytes]) -> bool:
    """Flight numbers its reply fields 0, 1, 2 ... (Next.js also uses an
    $ACTION_ prefix, which is a field NAME and never a reference)."""
    return bool(name) and name.isdigit()


def check_react2shell(msg: ParsedMessage, body: bytes,
                      body_info: Dict[str, Any],
                      cfg: WatchConfig = WATCH_DEFAULTS,
                      stats: Optional[Dict[str, int]] = None) -> List[Finding]:
    """HTTP-082. Gate, decode every way, then apply the invariant."""
    if msg.method != b"POST":
        return []
    names = {n.lower() for n, _ in msg.headers}
    action_header = next((h for h in RSC_ACTION_HEADERS if h in names), None)
    ctype, cparams = parse_content_type(msg.get(b"content-type"))
    is_multipart = ctype == b"multipart/form-data"

    parts: List[MultipartPart]
    meta: Dict[str, Any]
    if is_multipart:
        parts, meta = parse_multipart(body, cparams.get(b"boundary", b""))
    else:
        parts, meta = [MultipartPart(index=0, name=b"0", content=body)], {}
    # The gate is the header OR the body shape, because the other RSC
    # frameworks need not send a Next.js header. A numbered field whose
    # value decodes as JSON containing a $-reference is the body shape.
    numbered = [p for p in parts if looks_like_flight_field(p.name)]
    if action_header is None and not numbered:
        return []

    findings: List[Finding] = []
    evasion: List[str] = []
    if meta.get("lf_only"):
        evasion.append("lf_only_line_endings")
    if meta.get("preamble_bytes", 0) > 1024:
        evasion.append(f"junk_preamble_{meta['preamble_bytes']}_bytes")
    if body_info.get("framing") == "chunked":
        evasion.append("chunked_body")
    if not meta.get("closed", True) and is_multipart:
        evasion.append("no_closing_delimiter")
    if body_info.get("coded"):
        evasion.append(f"content_coding_{body_info['coded']}")

    for part in (numbered or parts):
        for charset, text in decode_every_way(part.content, part.charset):
            hits = flight_path_references(text)
            if not hits:
                continue
            markers = list(evasion)
            if charset != "utf-8":
                markers.append(f"charset_{charset}")
            if part.charset:
                markers.append(
                    "declared_charset_" +
                    part.charset.decode("latin-1", "replace")[:24])
            ev = {
                "gate": ("action_header:" + action_header.decode("ascii")
                         if action_header else "body_shape"),
                "method": msg.method.decode("latin-1"),
                "target": (msg.target or b"").decode("latin-1")[:200],
                "part_index": part.index,
                "field_name": (part.name or b"").decode("latin-1")[:32],
                "decoded_as": charset,
                "references": hits[:8],
                "reference_count": len(hits),
                "traverses_inherited": sorted(
                    {x for h in hits for x in h["traverses_inherited"]}),
                "body_length": len(body),
                "body_truncated": bool(body_info.get("truncated")),
                "evasion_markers": markers,
                "note": "A property-path reference. Measured against real "
                        "encodeReply output from six react-server-dom-webpack "
                        "releases (704 string values, including own keys "
                        "named constructor/prototype/then/__proto__): a "
                        "legitimate encoder emits none. Chunk content is "
                        "never logged - it carries the attacker's command "
                        "and whatever app data sits in the other fields. "
                        "This records an attempt, not a compromise.",
            }
            if action_header is not None:
                val = msg.get(action_header)
                if val:
                    ev["action_id"] = val.decode("latin-1")[:80]
            findings.append(make_finding("HTTP-082", ev))
            break          # one finding per part, whichever decode found it
    if not findings and (body_info.get("truncated")
                         or not body_info.get("complete", True)):
        # An RSC-gated body that did not fit the cap, or had not finished
        # arriving, was only PARTLY inspected. Counting that is the
        # difference between "nothing here" and "we did not look at all of
        # it", and a silent pass would make those two indistinguishable.
        if stats is not None:
            stats["tierf_inspect_truncated"] = (
                stats.get("tierf_inspect_truncated", 0) + 1)
    return findings


# ---------------------------------------------------------------------------
# HTTP-083 Spring4Shell (CVE-2022-22965, and CVE-2010-1622 for free).
#
# Spring's DataBinder treats a request parameter NAME as a bean property
# path, so the payload that matters is the name, not the value. A 'class'
# segment always resolves to getClass(), because no Java bean may declare a
# property called class; a path from there into module, classLoader or
# protectionDomain reaches reflective JVM internals and has no legitimate
# form. The JSP web shell in the parameter VALUES is free-form and is
# ignored entirely - and never logged, because that is also where any
# legitimate form data lives.
SPRING_INTERNAL_AFTER_CLASS = ("module", "classloader", "protectiondomain")
SPRING_CLASS_SEGMENT = "class"


def bean_property_segments(name: bytes) -> List[bytes]:
    """Split a name with Spring's property-path syntax.

    '.' nests, '[...]' indexes, and ['x'] / ["x"] quoted forms unwrap - the
    bracket forms matter because class['module'] is the same path as
    class.module to the binder and a dot-only split misses it.
    """
    segs: List[bytes] = []
    buf = bytearray()
    i = 0
    while i < len(name):
        ch = name[i:i + 1]
        if ch == b".":
            if buf:
                segs.append(bytes(buf))
                buf.clear()
            i += 1
        elif ch == b"[":
            if buf:
                segs.append(bytes(buf))
                buf.clear()
            j = name.find(b"]", i)
            if j < 0:
                i += 1
                continue
            inner = name[i + 1:j].strip(b" \t")
            if (len(inner) >= 2 and inner[:1] in (b"'", b'"')
                    and inner[-1:] == inner[:1]):
                inner = inner[1:-1]
            if inner:
                segs.append(inner)
            i = j + 1
        else:
            buf += ch
            i += 1
    if buf:
        segs.append(bytes(buf))
    return segs


def spring_path_verdict(name: bytes,
                        case_insensitive: bool = True) -> Optional[Dict[str, Any]]:
    """Classify one parameter name. Returns None when it is ordinary.

    Segment comparison is case-insensitive by default. Spring's
    CachedIntrospectionResults has a capitalise/uncapitalise fallback whose
    exact behaviour could not be measured here - Maven is not reachable from
    the build environment, so no real BeanWrapper resolved these paths. The
    README states that. Case-insensitive is the widening direction: it can
    only match more, and the negative corpus is what proves it does not
    match legitimate names.
    """
    segs = bean_property_segments(name)
    if not segs:
        return None
    norm = [sg.decode("latin-1", "replace") for sg in segs]
    cmp = [x.lower() for x in norm] if case_insensitive else norm
    target = SPRING_CLASS_SEGMENT if case_insensitive else "class"
    idx = [i for i, x in enumerate(cmp) if x == target]
    if not idx:
        return None
    first = idx[0]
    after = cmp[first + 1:]
    # Every internal segment reached after the class segment, in order. The
    # canonical chain is class.module.classLoader.resources..., so the first
    # one reached is 'module' and the useful prefix runs through the LAST of
    # them - reporting only 'class.module' would hide that it went on to
    # reach the class loader.
    internal = [(i + first + 1, sg) for i, sg in enumerate(after)
                if sg in SPRING_INTERNAL_AFTER_CLASS]
    # A class loader reached anywhere after a class segment counts, even if
    # the segment right after class is something else.
    adjacent = bool(after) and after[0] in SPRING_INTERNAL_AFTER_CLASS
    if not internal:
        return {
            "segments": norm[:12], "class_segment_index": first,
            "reached_internal": None, "internal_chain": [],
            "matched_prefix": ".".join(norm[:first + 1])[:160],
            "case_varied": any(x != x.lower() for x in norm[:first + 1]),
            "bracket_form": b"[" in name,
        }
    reached = internal[0][1]
    last_idx = internal[-1][0]
    prefix = norm[:last_idx + 1]
    return {
        "segments": norm[:12],
        "class_segment_index": first,
        "reached_internal": reached,
        "internal_chain": [sg for _, sg in internal],
        "adjacent_to_class": adjacent,
        "matched_prefix": ".".join(prefix)[:160],
        "case_varied": any(x != x.lower() for x in norm[:first + 1]),
        "bracket_form": b"[" in name,
    }


def check_spring4shell(msg: ParsedMessage, body: bytes,
                       body_info: Dict[str, Any],
                       cfg: WatchConfig = WATCH_DEFAULTS) -> List[Finding]:
    """HTTP-083 over parameter names from all three carriers."""
    sources: List[Tuple[str, bytes]] = []
    target = msg.target or b""
    q = target.find(b"?")
    if q >= 0:
        for nm in urlencoded_names(target[q + 1:]):
            sources.append(("query", nm))
    ctype, cparams = parse_content_type(msg.get(b"content-type"))
    if ctype == b"application/x-www-form-urlencoded":
        for nm in urlencoded_names(body):
            sources.append(("urlencoded", nm))
    elif ctype == b"multipart/form-data":
        parts, _ = parse_multipart(body, cparams.get(b"boundary", b""))
        for part in parts:
            if part.name:
                sources.append(("multipart", part.name))

    alerting: List[Dict[str, Any]] = []
    corroborating: List[str] = []
    evasion: List[str] = []
    for src, name in sources:
        verdict = spring_path_verdict(name, cfg.spring_case_insensitive)
        if verdict is None:
            continue
        if verdict["reached_internal"] is None:
            # R2: a path through class that stops short, e.g. class.name.
            # An attribute, never a finding of its own.
            corroborating.append(verdict["matched_prefix"])
            continue
        verdict["source"] = src
        alerting.append(verdict)
        if verdict["bracket_form"]:
            evasion.append("bracket_quoted_path")
        if verdict["case_varied"]:
            evasion.append("case_varied_segments")

    if not alerting:
        return []
    if body_info.get("framing") == "chunked":
        evasion.append("chunked_body")
    if body_info.get("coded"):
        evasion.append(f"content_coding_{body_info['coded']}")
    charset = cparams.get(b"charset")
    if charset and charset.lower() not in (b"utf-8", b"utf8"):
        evasion.append("declared_charset_" +
                       charset.decode("latin-1", "replace")[:24])
    ev = {
        "method": (msg.method or b"").decode("latin-1"),
        "target": target.split(b"?")[0].decode("latin-1")[:200],
        "sources": sorted({v["source"] for v in alerting}),
        "matches": alerting[:8],
        "match_count": len(alerting),
        "reached": sorted({v["reached_internal"] for v in alerting}),
        "paths_through_class_only": sorted(set(corroborating))[:8],
        "declared_charset": (charset or b"").decode("latin-1", "replace")[:24]
                            or None,
        "evasion_markers": sorted(set(evasion)),
        "note": "No Java bean may declare a property named 'class', so a "
                "class segment always resolves to getClass(); continuing "
                "into module, classLoader or protectionDomain reaches "
                "reflective JVM internals and has no legitimate form. "
                "Parameter VALUES are never read or logged - the web shell "
                "and any real form data both live there. An attempt is "
                "recorded; the JDK version, Spring version and deployment "
                "type that decide exploitability are not on the wire.",
    }
    return [make_finding("HTTP-083", ev)]




# ---------------------------------------------------------------------------
# HTTP-084 / HTTP-085: Apache Struts S2-045 and S2-046 (CVE-2017-5638).
#
# OGNL injection through the Jakarta multipart parser, CVSS 10.0, in KEV, and
# the entry point of the 2017 Equifax breach. Struts tracks two advisories
# under the one CVE: S2-045 puts the expression in Content-Type, S2-046 puts
# it in a multipart Content-Disposition filename.
#
# What makes this a rule rather than a signature is that THREE conditions
# have to hold at once, and all three are set by the victim's own code, not
# by the attacker. Pinned from the shipped source of the last vulnerable
# releases on 2026-11-23 rather than from a write-up:
#
#   1. Struts routes the request into the multipart parser only when the
#      Content-Type contains the literal lowercase "multipart/form-data".
#      Dispatcher.wrapRequest (struts 2.3.31):
#          String content_type = request.getContentType();
#          if (content_type != null && content_type.contains("multipart/form-data")) {
#      The value is the RAW header. It is not lowercased, trimmed or
#      normalised, and nothing sits between this read and the parser - so
#      the check is case-SENSITIVE on that exact byte sequence.
#
#   2. commons-fileupload raises the exception whose message echoes the
#      header only when the value does NOT start with "multipart/", compared
#      after lowercasing. FileItemIteratorImpl (fileupload 1.3.2):
#          if ((null == contentType)
#                  || (!contentType.toLowerCase(Locale.ENGLISH).startsWith(MULTIPART))) {
#              throw new InvalidContentTypeException(format(
#                  "the request doesn't contain a %s or %s stream, "
#                  "content type header is %s", ...));
#      MULTIPART is "multipart/", and the message carries the ORIGINAL value,
#      not the lowercased one - so the attacker's bytes reach the message.
#
#   3. Struts evaluates that message through its text lookup, which only
#      evaluates behind an opener. XWork TextParseUtil.translateVariables
#      defaults to new char[]{'$', '%'}, each followed by '{' - so "${" and
#      "%{" and nothing else.
#
# Conditions 1 and 2 pull in opposite directions, which is exactly why this
# is zero-FP. The attacker satisfies both by hiding the literal inside a
# quoted parameter of some other media type, so the type stays well-formed:
# text/plain; a="%{...multipart/form-data...}". The rule does not depend on
# grammar validity, which is why that works on it too - but whether they
# bothered is recorded, because it says something about the tooling.
#
# And the near-miss false positive is excluded by construction, not by
# tuning. A broken client template emitting
#     multipart/form-data; boundary=${boundary}
# satisfies 1 and 3 and FAILS 2, because it does start with "multipart/".
# That is the shape that would have made this rule unusable, and the
# victim's own code rules it out.
#
# Contrast with Confluence CVE-2022-26134, which stays OUT: one opener in a
# free-form path, colliding with real unrendered-template traffic. Struts
# stacks three fixed conditions. The difference is the whole gate.
STRUTS_ROUTE_LITERAL = b"multipart/form-data"    # condition 1, case-sensitive
STRUTS_FILEUPLOAD_PREFIX = b"multipart/"         # condition 2, lowercased
OGNL_OPENERS = (b"%{", b"${")                    # condition 3


def ognl_openers_in(value: bytes) -> List[str]:
    return [o.decode("ascii") for o in OGNL_OPENERS if o in value]


def media_type_grammar_valid(value: bytes) -> bool:
    """Does this value obey RFC 9110 8.3's media-type grammar?

    Only '{' and '(' appearing OUTSIDE a quoted-string are treated as
    violations - they cannot occur in a token or a parameter value, so they
    are the cheap tell that the attacker did not bother keeping the type
    well-formed. Recorded as an attribute, never as a condition: the rule
    must hold whether or not they kept it valid, because keeping it valid is
    exactly what the public tooling does.
    """
    in_quotes = False
    i = 0
    while i < len(value):
        ch = value[i:i + 1]
        if in_quotes:
            if ch == b"\\":
                i += 2
                continue
            if ch == b'"':
                in_quotes = False
        elif ch == b'"':
            in_quotes = True
        elif ch in (b"{", b"("):
            return False
        i += 1
    return True


def struts_s2045_verdict(content_type: bytes) -> Optional[Dict[str, Any]]:
    """All three conditions, or None.

    Each condition is evaluated exactly as the corresponding Java does:
    a case-sensitive byte search, a lowercased prefix test, and a literal
    opener search.
    """
    routes = STRUTS_ROUTE_LITERAL in content_type
    throws = not content_type.lower().startswith(STRUTS_FILEUPLOAD_PREFIX)
    openers = ognl_openers_in(content_type)
    if not (routes and throws and openers):
        return None
    return {
        "openers": openers,
        "grammar_valid": media_type_grammar_valid(content_type),
        "value_length": len(content_type),
        "value_digest": redact(content_type),
    }


def check_struts_s2045(msg: ParsedMessage,
                       cfg: WatchConfig = WATCH_DEFAULTS) -> List[Finding]:
    """HTTP-084 over the request's Content-Type header(s).

    Tomcat hands Struts the FIRST Content-Type: MimeHeaders.getHeader
    returns the earliest occurrence, deterministically, whatever its
    javadoc's "an arbitrary one" says. JBoss and WebLogic are also in this
    module's vantage and their choice is not pinned here, so the rule fires
    if ANY Content-Type satisfies the three conditions and records whether
    the one Tomcat would have used was among them. Alerting on the safe
    side, and saying which it was.
    """
    values = msg.get_all(b"content-type")
    if not values:
        return []
    hits = [(i, struts_s2045_verdict(v)) for i, v in enumerate(values)]
    matched = [(i, v) for i, v in hits if v is not None]
    if not matched:
        return []
    first_index, first_verdict = matched[0]
    ev = dict(first_verdict)
    ev.update({
        "advisory": "S2-045",
        "method": (msg.method or b"").decode("latin-1"),
        "target": (msg.target or b"").split(b"?")[0].decode("latin-1")[:200],
        "header_index": first_index,
        "header_count": len(values),
        "multi_header": len(values) > 1,
        "container_visible_match": first_index == 0,
        "matched_header_indexes": [i for i, _ in matched],
        "conditions": {
            "struts_routes_to_multipart_parser": True,
            "fileupload_raises_and_echoes": True,
            "struts_evaluates_behind_opener": True,
        },
        "note": "All three conditions hold at once: the Content-Type "
                "contains the literal 'multipart/form-data' so Struts routes "
                "it into the multipart parser, it does not start with "
                "'multipart/' so commons-fileupload raises the exception "
                "that echoes the header verbatim, and it carries an OGNL "
                "opener so Struts' text lookup evaluates it. All three are "
                "set by the victim's own code. A broken client template "
                "like 'multipart/form-data; boundary=${boundary}' fails the "
                "second and is excluded by construction. This records an "
                "attempt - the Struts version and parser choice are host "
                "state and are not on the wire.",
    })
    if cfg.log_attack_payload:
        ev["payload"] = values[first_index].decode("latin-1")[:512]
    return [make_finding("HTTP-084", ev)]


def check_struts_s2046(msg: ParsedMessage, body: bytes,
                       body_info: Dict[str, Any],
                       cfg: WatchConfig = WATCH_DEFAULTS) -> List[Finding]:
    """HTTP-085 over multipart Content-Disposition filenames.

    commons-fileupload rejects a filename containing a NUL and puts the
    filename in the message. Streams.checkFileName (fileupload 1.3.2):
        if (fileName != null && fileName.indexOf('\\u0000') != -1) {
            ... sb.append("\\\\0"); ...
            throw new InvalidFileNameException(fileName,
                "Invalid file name: " + sb);
    The message is a concatenation, not a format string, and everything in
    the filename other than the NUL itself passes through verbatim - so an
    opener in the filename reaches the evaluated message.

    A NUL in a multipart filename has no legitimate form, which is what
    makes this zero-FP. The opener is required too, because a NUL alone is
    a malformed upload rather than an attack on this CVE.

    NOT covered, and stated as a gap rather than stretched to fit: S2-046's
    oversized-request variant. Its OGNL also sits in the filename, but it
    arrives through JakartaStreamMultiPartRequest, which compares
    request.getContentLength() against struts.multipart.maxSize and then
    calls addFileSkippedError - no NUL involved. Covering it would mean
    "an opener in a filename plus a large body", and large uploads are
    routine while a '${' in a filename is plausible. That is not zero-FP,
    so it is out. It also needs the non-default JakartaStream parser.
    """
    ctype, cparams = parse_content_type(msg.get(b"content-type"))
    if ctype != b"multipart/form-data":
        return []
    parts, meta = parse_multipart(body, cparams.get(b"boundary", b""))
    findings: List[Finding] = []
    for part in parts:
        name = part.filename
        if not name or b"\x00" not in name:
            continue
        openers = ognl_openers_in(name)
        if not openers:
            # A NUL with no opener is a malformed upload, not this attack.
            continue
        ev = {
            "advisory": "S2-046",
            "method": (msg.method or b"").decode("latin-1"),
            "target": (msg.target or b"").split(b"?")[0].decode("latin-1")[:200],
            "part_index": part.index,
            "field_name": (part.name or b"").decode("latin-1")[:64],
            "filename_length": len(name),
            "nul_count": name.count(b"\x00"),
            "openers": openers,
            "filename_digest": redact(name),
            "body_truncated": bool(body_info.get("truncated")),
            "note": "commons-fileupload rejects a filename containing a NUL "
                    "and builds 'Invalid file name: ' + the filename, which "
                    "Struts then evaluates as OGNL. A NUL in a multipart "
                    "filename has no legitimate form. The filename text is "
                    "not logged - OGNL payloads carry commands and staging "
                    "URLs. This records an attempt, not a compromise.",
        }
        if cfg.log_attack_payload:
            ev["payload"] = name.decode("latin-1", "replace")[:512]
        findings.append(make_finding("HTTP-085", ev))
    return findings



# ---------------------------------------------------------------------------
# URI canonicalisation, .NET System.Uri equivalent
# ---------------------------------------------------------------------------
# Three of the rules below compare a path the way a .NET application compares
# it, which means matching what System.Uri.AbsolutePath produces: backslashes
# folded to forward slashes, percent-escapes resolved, dot segments removed,
# query and fragment dropped, and the scheme and authority stripped from an
# absolute URI. Every case is held against real System.Uri in the cross-check
# tier rather than being asserted here.
_PCT = re.compile(rb"%([0-9A-Fa-f]{2})")
_SCHEME = re.compile(rb"^[A-Za-z][A-Za-z0-9+.\-]*:")


def pct_decode(data: bytes) -> bytes:
    """Resolve percent-escapes. A path is not a form body, so '+' stays."""
    if b"%" not in data:
        return data
    out = bytearray()
    i = 0
    while i < len(data):
        m = _PCT.match(data, i)
        if m:
            out.append(int(m.group(1), 16))
            i = m.end()
        else:
            out += data[i:i + 1]
            i += 1
    return bytes(out)


def remove_dot_segments(path: bytes) -> bytes:
    """RFC 3986 5.2.4, matching System.Uri.

    An EMPTY segment is significant and is preserved: measured against real
    System.Uri, /_layouts//15//ToolPane.aspx keeps both doubled slashes and
    //x keeps its leading pair. Collapsing them would be an over-
    approximation in the dangerous direction - /_layouts//SignOut.aspx would
    then compare equal to the sign-out path that HTTP-088 keys on, while the
    real SharePoint would not have skipped its checks, which is a false
    positive. A ".." pops whatever segment precedes it, an empty one
    included (/a//../b resolves to /a/b).
    """
    out: List[bytes] = []
    absolute = path.startswith(b"/")
    trailing = path.endswith((b"/", b"/.", b"/.."))
    segs = path.split(b"/")
    if absolute:
        segs = segs[1:]
    for seg in segs:
        if seg == b".":
            continue
        if seg == b"..":
            if out:
                out.pop()
            continue
        out.append(seg)
    joined = b"/".join(out)
    result = (b"/" + joined) if absolute else joined
    if trailing and not result.endswith(b"/"):
        result += b"/"
    return result or (b"/" if absolute else b"")


def canonical_uri_path(value: bytes) -> Optional[bytes]:
    """The path a .NET application would compare, i.e. AbsolutePath.

    Returns None for something that is not usable as a URI reference at all.
    """
    if value is None:
        return None
    v = value.strip(b" \t")
    if not v:
        return None
    # System.Uri folds backslashes to forward slashes for hierarchical
    # schemes, which is why \\_layouts\\SignOut.aspx canonicalises to the
    # sign-out path. Measured against real System.Uri, not assumed.
    v = v.replace(b"\\", b"/")
    m = _SCHEME.match(v)
    if m and v[m.end():m.end() + 2] == b"//":
        rest = v[m.end() + 2:]
        slash = rest.find(b"/")
        v = rest[slash:] if slash >= 0 else b"/"
    elif v.startswith(b"//"):
        rest = v[2:]
        slash = rest.find(b"/")
        v = rest[slash:] if slash >= 0 else b"/"
    for sep in (b"#", b"?"):
        i = v.find(sep)
        if i >= 0:
            v = v[:i]
    if not v.startswith(b"/"):
        v = b"/" + v
    return remove_dot_segments(pct_decode(v))


# ---------------------------------------------------------------------------
# IIS / HTTP.sys tier additions (HTTP-023 / HTTP-024)
# ---------------------------------------------------------------------------
# Preflight Y, built the day the write-ups landed. Both CVEs were published
# 2026-12-08 and neither is in CISA's KEV catalog (direct read of
# catalogVersion 2026.12.08, 1815 entries, on 2026-12-09).
#
# HTTP-023 NemesIIS (CVE-2026-142748, 9.8, CWE-94) is ASP.NET classic
# runtime-compilation code injection reached through the request target on a
# stock IIS site. Nothing but the target carries it.
#
# HTTP-024 IIS2Bleed (CVE-2026-145705, 7.5, CWE-125) is an HTTP.sys
# out-of-bounds read in multi-range replies. It is the only rule in this
# module that reads a RESPONSE body, and it reads nothing but part headers.

# --- (A) VB breakout characters -------------------------------------------
# Ported from dotnet/roslyn, src/Compilers/VisualBasic/Portable/Scanner/
# CharacterInfo.vb @232cbff: IsDoubleQuote and IsNewLine. The constants are
# the oracle's own (s_fullwidth = 0xFF00 - 0x0020, so FULLWIDTH_QUOTATION_
# MARK is U+FF02), and the xcheck tier asserts these sets still equal the
# oracle's at that pinned commit.
#
# Only the NON-ASCII members are used. ASCII quote, CR and LF never reach
# the compile step - they are stopped before it and are already HTTP.sys and
# control-byte territory, covered by the Tier A and B rules.
#
# Scoped limit, stated once: .NET Framework's ASP.NET compiles with the
# Framework's own vbc, not Roslyn. Roslyn mirrors legacy VB lexing (its own
# comment cites VS 170991) and Framework vbc cannot run in this sandbox, so
# the set is the ORACLE'S, and the rule is a superset by design.
VB_DOUBLE_QUOTE_NONASCII = frozenset("“”＂")
VB_NEWLINE_NONASCII = frozenset("\u0085  ")
VB_BREAKOUT_NONASCII = VB_DOUBLE_QUOTE_NONASCII | VB_NEWLINE_NONASCII

# Roslyn's full predicates, ASCII included, for the conformance tier only.
VB_DOUBLE_QUOTE_ALL = VB_DOUBLE_QUOTE_NONASCII | frozenset('"')
VB_NEWLINE_ALL = VB_NEWLINE_NONASCII | frozenset("\r\n")

NEMESIIS_COMPILE_SUFFIXES = (b".aspx", b".asmx", b".ashx", b".asax")
_IIS_UNICODE_ESCAPE = re.compile(rb"%u([0-9A-Fa-f]{4})")
# (C) three or more dots and nothing else. Two dots is an ordinary parent
# reference and must not count; the fullwidth dot U+FF0E is not a dot here.
_MULTIDOT_RE = re.compile(rb"^\.{3,}$")
# Delimiters for (C). A dots-only run is a breakout wherever it sits, and
# the write-up has HTTP.sys seeing the traversal inside the QUERY portion,
# so the query's own separators delimit segments too.
_IIS_SEGMENT_DELIMS = rb"[/?&=;]"


def vb_is_double_quote(ch: str) -> bool:
    """Roslyn CharacterInfo.IsDoubleQuote, ported."""
    return ch in VB_DOUBLE_QUOTE_ALL


def vb_is_new_line(ch: str) -> bool:
    """Roslyn CharacterInfo.IsNewLine, ported."""
    return ch in VB_NEWLINE_ALL


def cookieless_is_valid_header(inner: bytes) -> bool:
    """A port of System.Web CookielessHelper.IsValidHeader.

    From microsoft/referencesource, System.Web/Security/CookielessHelper.cs
    @ec9fa9a, called by RemoveCookielessValuesFromPath as
    IsValidHeader(path, startPos + 2, endPos) where the path holds
    '/(' + inner + ')/'. `inner` here is exactly that validated region.

    Ported structurally rather than as a regex, loop for loop: minimum
    length 3 ("X()"), then each iteration consumes one "A(XXXX)" group - a
    capital letter, a '(', then a scan to the closing ')' that no '/' may
    appear in - and every character must be consumed.

    Scoped limit, stated once: the token strip in the attack path is the
    native aspnet_filter ISAPI filter, which is closed and cannot be read.
    The managed helper is the published grammar, and the rule accepts it as
    a superset.
    """
    start, end = 0, len(inner)
    if end - start < 3:
        return False
    while start <= end - 3:
        c = inner[start]
        if c < 0x41 or c > 0x5A:          # 'A'..'Z', capital letter
            return False
        if inner[start + 1] != 0x28:      # '('
            return False
        start += 2
        found = False
        while start < end:
            if inner[start] == 0x29:      # ')'
                start += 1
                found = True
                break
            if inner[start] == 0x2F:      # '/', never inside the token
                return False
            start += 1
        if not found:
            return False
    return start >= end


def cookieless_token_groups(inner: bytes) -> List[str]:
    """The identifier letters of a valid token, for the annotation."""
    out: List[str] = []
    i = 0
    while i < len(inner) - 1:
        if 0x41 <= inner[i] <= 0x5A and inner[i + 1] == 0x28:
            out.append(chr(inner[i]))
            j = inner.find(b")", i + 2)
            if j < 0:
                break
            i = j + 1
        else:
            break
    return out


def iis_unicode_decode(value: bytes) -> bytes:
    """Resolve IIS %uNNNN escapes to UTF-8.

    A superset: HTTP.sys rejects this form by default, but older and
    legacy-configured sites accept it, and accepting it here can only
    catch an attempt that would otherwise have been missed.
    """
    if b"%u" not in value and b"%U" not in value:
        return value

    def sub(m: "re.Match") -> bytes:
        cp = int(m.group(1), 16)
        try:
            return chr(cp).encode("utf-8")
        except (ValueError, UnicodeEncodeError):
            return m.group(0)

    return _IIS_UNICODE_ESCAPE.sub(sub, value)


def iis_decode_target(target: Optional[bytes]) -> Optional[Dict[str, Any]]:
    """Decode a request target the way IIS would, as a superset.

    The WHOLE target, path and query together: the published analysis has
    HTTP.sys seeing the traversal inside the query portion, so stopping at
    '?' would miss it. Percent-decoding runs ONCE, as UTF-8, so a
    doubly-encoded escape stays literal. '\\' folds to '/' for splitting.
    """
    if target is None:
        return None
    raw = target.strip(b" \t")
    if not raw:
        return None
    v = raw.split(b"#", 1)[0]
    decoded = pct_decode(iis_unicode_decode(v))
    folded = decoded.replace(b"\\", b"/")
    path_part = folded.split(b"?", 1)[0]
    return {
        "decoded": decoded,
        "folded": folded,
        "path_segments": [sg for sg in path_part.split(b"/") if sg],
        "all_segments": [sg for sg in re.split(_IIS_SEGMENT_DELIMS, folded)
                         if sg],
        "text": decoded.decode("utf-8", "replace"),
    }


def iis_cookieless_segment(dec: Dict[str, Any]) -> Optional[bytes]:
    """(B) the first path segment that is a valid cookieless token."""
    for seg in dec["path_segments"]:
        if (len(seg) >= 2 and seg[0] == 0x28 and seg[-1] == 0x29
                and cookieless_is_valid_header(seg[1:-1])):
            return seg
    return None


def iis_multidot_segment(dec: Dict[str, Any]) -> Optional[bytes]:
    """(C) the first segment that is three or more dots and nothing else."""
    for seg in dec["all_segments"]:
        if _MULTIDOT_RE.match(seg):
            return seg
    return None


def iis_breakout_chars(dec: Dict[str, Any]) -> List[str]:
    """(A) the non-ASCII VB breakout code points present, as U+ labels."""
    seen = {ch for ch in dec["text"] if ch in VB_BREAKOUT_NONASCII}
    return [f"U+{ord(ch):04X}" for ch in sorted(seen)]


def check_nemesiis(msg: ParsedMessage,
                   peer: Optional[Tuple[str, str, int]] = None,
                   flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-023 (Y1): the NemesIIS cookieless compile breakout.

    Three ingredients, and never fewer than two of them:
      (B) a valid cookieless session token segment,
      (C) a dots-only segment of three or more dots,
      (A) a non-ASCII VB breakout character.

    Critical on all three; High on (B) AND (C) with no (A) - the traversal
    stage after a cookieless token, which no legitimate client sends.

    Never on one alone, and that is the whole zero-FP argument: curly
    quotes in a query string are ordinary pasted search text, real
    cookieless-session applications send (B) all day, and a dots-only
    segment on its own is generic scanner noise that belongs elsewhere.
    """
    if msg.kind != "request":
        return []
    dec = iis_decode_target(msg.target)
    if dec is None:
        return []
    token = iis_cookieless_segment(dec)
    if token is None:
        return []
    dots = iis_multidot_segment(dec)
    if dots is None:
        return []
    breakout = iis_breakout_chars(dec)
    ev: Dict[str, Any] = {
        "stage": "compile_breakout" if breakout else "traversal",
        "cookieless_token": token.decode("latin-1")[:64],
        "token_groups": cookieless_token_groups(token[1:-1]),
        "multidot_segment": dots.decode("latin-1")[:16],
        # Capped at 256 bytes on purpose: past the traversal this carries
        # the injected VB source, which is never logged in full.
        "decoded_target": dec["decoded"].decode("latin-1")[:256],
    }
    if breakout:
        ev["breakout_codepoints"] = breakout
    low = dec["path_segments"][-1].lower() if dec["path_segments"] else b""
    if low.endswith(NEMESIIS_COMPILE_SUFFIXES):
        # Annotation only, and it must never become a gate: MSRC says
        # third-party applications and frameworks that use the runtime
        # compilation pipeline are affected too, so the extension list
        # cannot be exhaustive.
        ev["dynamic_compile_target"] = low.rsplit(b".", 1)[-1].decode("ascii")
    if peer:
        ev["client"], ev["server"], ev["server_port"] = peer
    return [make_finding("HTTP-023", ev,
                         severity=CRITICAL if breakout else HIGH,
                         flow=flow_id)]


# --- HTTP-025 / HTTP-026: IIS path equivalence (CVE-2026-105519) ----------
# Preflight Y3. Y1's cookieless token grammar, reused unchanged, plus one new
# test: a dot-dot segment immediately before the first '?'.
#
# CVE-2026-105519, CVSS 3.1 8.1 (AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H),
# CWE-41, Microsoft rates it Critical. Confirmed 2026-12-11 against the CVE
# Program record (published 2026-12-10T19:17:29, title "Microsoft Internet
# Information Services Remote Code Execution Vulnerability") and a direct
# read of CISA's KEV catalog (catalogVersion 2026.12.10, 1825 entries):
# added 2026-12-10, federal due date 2026-12-13, ransomware use Unknown.
# NVD had not enriched it yet at that time - that is NVD lag, not absence.
#
# WHY BOTH INGREDIENTS ARE FORCED, and so why neither alone fires. HTTP.sys
# canonicalizes paths correctly. The broken code in iisutil.dll runs only on
# a SECOND pass, after the ASP.NET 4.x ISAPI filter (aspnet_filter.dll,
# registered server-wide by default) strips a /(X(...))/ token out of the raw
# URL. On that pass the query start is recorded before a dot-dot segment
# ahead of the '?' is backed out, so path length and query length go on
# describing the pre-backup URL. No token means no second pass; no '..'
# immediately before '?' means nothing stale.
#
# NO DECODING in HTTP-025. The shape is read off the RAW request-target,
# which is what CyberOK measured: Suricata's normalized URI no longer holds
# the dot-dot segment, and only their raw-URI rule caught it. Encoded
# spellings are HTTP-026's job, after exactly one decode.
#
# Everything else in the published request is attacker latitude and is never
# keyed on: the token's letter and contents, the file and handler extension,
# filler segments, and whatever follows the '?'.
IIS_PATHEQ_SEPARATORS = (0x2F, 0x5C)          # '/' and '\', both separators
EXCHANGE_ROUTES = (b"/owa", b"/ecp", b"/autodiscover", b"/ews", b"/mapi",
                   b"/rpc", b"/microsoft-server-activesync", b"/oab",
                   b"/powershell", b"/api/@v1")
# Response headers only an Exchange front end sends. Used so a root
# application request - no /owa in its path at all - still gets Exchange
# context, which is what gate G3 asked for.
EXCHANGE_RESPONSE_HEADERS = (b"x-owa-version", b"x-owa-canary",
                             b"x-diaginfo", b"x-feserver",
                             b"x-calculatedbetarget", b"x-owa-diagnosticsinfo",
                             b"x-dagid", b"x-beserver")
EXCHANGE_WATCH_TTL = 7 * 86400.0
PRIOR_LOGIN_WINDOW = 120.0                    # per the preflight


class IisPathEqWatch:
    """The two response-side annotations for HTTP-025 / HTTP-026.

    Both are facts a RESPONSE shows, and a response cannot amend a finding
    already emitted - the same constraint HTTP-129's response_status ran
    into. Each is therefore kept where it keeps its meaning:

    * `stale_path_error` belongs to the SERVER. A 500 whose body carries a
      virtual path containing '?' is the unpatched-server tell CyberOK
      measured, and a server does not stop being unpatched between
      requests, so it is recorded per server and carried on that server's
      later findings.
    * `prior_login_redirect` belongs to a CLIENT and a FILE. It is recorded
      when a 302, 401 or 403 goes back, and read at REQUEST time: this
      client was sent to a login for this file, and is now sending the
      path-equivalence request. The preflight also asks that the Y3
      request's own answer be a 200, which no request-time check can know;
      that clause is the one part not honoured, and the README says so.

    Annotation state only. Nothing here creates or suppresses a finding.
    """

    LOGIN_STATUSES = (302, 401, 403)

    def __init__(self, window: float = PRIOR_LOGIN_WINDOW,
                 ttl: float = EXCHANGE_WATCH_TTL, cap: int = 4096) -> None:
        self.window = window
        self.ttl = ttl
        self.cap = cap
        self.stale: "OrderedDict[str, float]" = OrderedDict()
        self.denied: "OrderedDict[Tuple[str, bytes], float]" = OrderedDict()

    @staticmethod
    def key(addr: str) -> str:
        try:
            return ipaddress.ip_address(addr).compressed
        except ValueError:
            return addr.lower()

    @staticmethod
    def file_of(target: bytes) -> bytes:
        """The file a target is about, ignoring trailing dot segments.

        The path-equivalence shape ENDS in '..', so the last segment is
        never the file: /(S(x))/a/secret.js/..? is about secret.js. Dot
        segments are skipped from the end so the denied file recorded from
        an ordinary request matches the one in the trick request.
        """
        path = target.split(b"?", 1)[0].replace(b"\\", b"/")
        segs = [sg for sg in path.split(b"/") if sg]
        while segs and segs[-1] in (b".", b".."):
            segs.pop()
        return segs[-1].lower() if segs else b""

    def _trim(self, od) -> None:
        while len(od) > self.cap:
            od.popitem(last=False)

    def mark_stale(self, server: str, now: float) -> None:
        k = self.key(server)
        self.stale[k] = now
        self.stale.move_to_end(k)
        self._trim(self.stale)

    def stale_seen(self, server: str, now: float) -> bool:
        at = self.stale.get(self.key(server))
        return at is not None and 0.0 <= now - at <= self.ttl

    def mark_denied(self, client: str, target: bytes, now: float) -> None:
        k = (self.key(client), self.file_of(target))
        self.denied[k] = now
        self.denied.move_to_end(k)
        self._trim(self.denied)

    def denied_recently(self, client: str, target: bytes,
                        now: float) -> bool:
        at = self.denied.get((self.key(client), self.file_of(target)))
        return at is not None and 0.0 <= now - at <= self.window


def stale_path_body(raw: bytes, msg: ParsedMessage) -> bool:
    """Does a 500 body carry a virtual path containing '?'.

    ASP.NET, with detailed errors on, names the stale virtual path in the
    message - and that path still holds the query mark the backup should
    have removed. Only the first 2 KiB of the body is read and no body
    bytes are ever logged.
    """
    if msg.kind != "response" or msg.status != 500 or not msg.body_offset:
        return False
    head = raw[msg.body_offset:msg.body_offset + 2048]
    low = head.lower()
    # The phrase is ASP.NET's own, as CyberOK's response-side rule
    # (sid 1000105193) matches it. Their pcre looks for a quoted path
    # containing "/?" followed by that phrase, so the query mark inside the
    # reported path is the tell - NOT a dot-dot segment, which the backup
    # has already removed by the time the page is rendered.
    i = low.find(b"is not a valid virtual path")
    if i < 0:
        i = low.find(b"virtual path")
        if i < 0:
            return False
        return b"/?" in head[i:i + 400]
    # Look back over the quoted path that precedes the phrase.
    return b"/?" in head[max(0, i - 2048):i]


class ExchangeWatch:
    """Per-server note that a host is an Exchange front end.

    Gate G3: the ProxyLogon rules recognise Exchange from their own cookies
    and routes, which does not help a request to the ROOT application whose
    path carries no /owa. So Exchange is recorded against the SERVER - from
    any Exchange route, or from a response header only Exchange sends - and
    a later root-application request on that server inherits it.

    Annotation state only. It raises HTTP-026 to critical, but it can
    never produce a finding: no finding is created or suppressed here.
    """

    def __init__(self, ttl: float = EXCHANGE_WATCH_TTL,
                 cap: int = 4096) -> None:
        self.ttl = ttl
        self.cap = cap
        self.servers: "OrderedDict[str, Dict[str, float]]" = OrderedDict()

    @staticmethod
    def key(server: str) -> str:
        try:
            return ipaddress.ip_address(server).compressed
        except ValueError:
            return server.lower()

    def mark(self, server: str, how: str, now: float) -> None:
        k = self.key(server)
        entry = self.servers.get(k)
        if entry is None:
            entry = {}
            self.servers[k] = entry
        entry[how] = now
        self.servers.move_to_end(k)
        while len(self.servers) > self.cap:
            self.servers.popitem(last=False)

    def seen(self, server: str, now: float) -> Optional[str]:
        entry = self.servers.get(self.key(server))
        if not entry:
            return None
        fresh = [how for how, at in entry.items()
                 if 0.0 <= now - at <= self.ttl]
        # A response header is the stronger evidence, so it is reported
        # first when both are on file.
        for how in ("response_header", "route"):
            if how in fresh:
                return how
        return None


def exchange_route_match(target: bytes) -> bool:
    """Does a request target sit under a known Exchange virtual directory?"""
    path = target.split(b"?", 1)[0].replace(b"\\", b"/").lower()
    for route in EXCHANGE_ROUTES:
        if path == route or path.startswith(route + b"/"):
            return True
    return False


def exchange_response_marker(msg: ParsedMessage) -> Optional[str]:
    """An Exchange-only response header name, or None."""
    for name, _value in msg.headers:
        low = name.lower()
        if low in EXCHANGE_RESPONSE_HEADERS:
            return low.decode("ascii")
    return None


def iis_patheq_tokens(target: bytes) -> List[bytes]:
    """Every cookieless token segment in a raw target's path.

    The grammar is Y1's port of System.Web CookielessHelper.IsValidHeader,
    reused unchanged - which is also gate G2: that port requires a CAPITAL
    letter, so a lower-case token is rejected exactly as CyberOK measured on
    Server 2022. Backslash counts as a separator, as IIS treats it.
    """
    path = target.split(b"?", 1)[0]
    out: List[bytes] = []
    for seg in path.replace(b"\\", b"/").split(b"/"):
        if (len(seg) >= 2 and seg[0] == 0x28 and seg[-1] == 0x29
                and cookieless_is_valid_header(seg[1:-1])):
            out.append(seg)
    return out


def iis_dotdot_before_query(target: bytes) -> Optional[Dict[str, Any]]:
    """Is there a separator, then '..', then the FIRST '?' - nothing between?

    The stale offset is recorded at the query mark, so the dot-dot segment
    has to be the last thing in the path. One byte between the dots and the
    '?' and the bug is not reached, which is why this is an exact test and
    not a search for '..' anywhere.
    """
    q = target.find(b"?")
    if q < 3:
        return None
    if target[q - 2:q] != b"..":
        return None
    sep = target[q - 3]
    if sep not in IIS_PATHEQ_SEPARATORS:
        return None
    return {"separator": chr(sep), "query_offset": q}


def iis_patheq_match(target: bytes) -> Optional[Dict[str, Any]]:
    """The HTTP-025 core: a cookieless token AND '..' before the first '?'.

    The token must come BEFORE the dot-dot segment, because the ISAPI
    filter's strip is what puts the request on the second pass in the first
    place.
    """
    dd = iis_dotdot_before_query(target)
    if dd is None:
        return None
    tokens = iis_patheq_tokens(target)
    if not tokens:
        return None
    first = target.find(tokens[0])
    if first < 0 or first > dd["query_offset"] - 3:
        return None
    out = dict(dd)
    out["tokens"] = tokens
    return out


def iis_patheq_evidence(target: bytes, hit: Dict[str, Any]) -> Dict[str, Any]:
    """Shared evidence, including the annotations that never gate."""
    tokens = hit["tokens"]
    ev: Dict[str, Any] = {
        "raw_target": target.decode("latin-1")[:256],
        "cookieless_token": tokens[0].decode("latin-1")[:64],
        "token_groups": cookieless_token_groups(tokens[0][1:-1]),
        "dotdot_separator": hit["separator"],
    }
    if len(tokens) > 1:
        # CyberOK did not reach the bug with two stacked tokens in their
        # lab, and it is not legitimate traffic either, so it is recorded
        # rather than used to decide anything.
        ev["stacked_tokens"] = len(tokens)
    tail = target[hit["query_offset"]:]
    shape = []
    if b"\\" in target.split(b"?", 1)[0]:
        shape.append("backslash_separator")
    if tail.count(b"?") > 1:
        shape.append("second_query_mark")
    if shape:
        # The published request's backslashes and second '?' are one choice
        # of tail. Recording the shape keeps that family visible without
        # keying on it.
        ev["tail_shape"] = shape
    return ev


def check_iis_patheq(msg: ParsedMessage,
                     peer: Optional[Tuple[str, str, int]] = None,
                     exchange_watch: Optional["ExchangeWatch"] = None,
                     patheq_watch: Optional["IisPathEqWatch"] = None,
                     now: float = 0.0,
                     flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-025 (Y3) and HTTP-026 (Y3b): IIS path equivalence.

    HTTP-025 reads the raw target, undecoded. HTTP-026 covers the spellings
    that only form after ONE percent-decode - an encoded query mark, token
    or dots - and fires only when HTTP-025 did not, so one request never
    yields both.

    Zero-FP ground: browsers resolve dot segments before sending (WHATWG
    URL), so a raw '..' never leaves a browser, and ASP.NET's own cookieless
    URLs never contain one. CyberOK's 107 real cookieless requests produced
    no matches.
    """
    if msg.kind != "request" or not msg.target:
        return []
    target = msg.target
    hit = iis_patheq_match(target)
    encoded = False
    if hit is None:
        # Exactly one decode, then the same test. Any deeper encoding is
        # not what the server resolves.
        decoded = pct_decode(target)
        if decoded == target:
            return []
        hit = iis_patheq_match(decoded)
        if hit is None:
            return []
        encoded = True
        target = decoded
    ev = iis_patheq_evidence(target, hit)
    if encoded:
        ev["raw_target"] = msg.target.decode("latin-1")[:256]
        ev["decoded_target"] = target.decode("latin-1")[:256]
    severity = CRITICAL
    if peer:
        ev["client"], ev["server"], ev["server_port"] = peer
        if patheq_watch is not None:
            if patheq_watch.stale_seen(peer[1], now):
                ev["stale_path_error"] = True
            if patheq_watch.denied_recently(peer[0], msg.target, now):
                ev["prior_login_redirect"] = True
    if encoded:
        severity = HIGH
        how = None
        if peer and exchange_watch is not None:
            how = exchange_watch.seen(peer[1], now)
        if how is None and exchange_route_match(msg.target):
            how = "route"
        if how is not None:
            # On an unpatched Exchange front end an encoded spelling
            # crashed the OWA or ECP pool's worker in about half of
            # CyberOK's rounds, so the encoded leg is the dangerous one
            # there even though the literal spelling 400s on plain IIS.
            ev["exchange_context"] = how
            ev["exchange_worker_crash_risk"] = True
            severity = CRITICAL
    return [make_finding("HTTP-026" if encoded else "HTTP-025", ev,
                         severity=severity, flow=flow_id)]


# --- HTTP-024 IIS2Bleed: the response-side range invariant ----------------
# RFC 9110  14.4 is unambiguous: in a byte-range-resp the last-pos must be
# greater than or equal to the first-pos. A correct server cannot emit the
# reverse, so this is not an attempt signature - it is the leak itself, the
# wire indicator the researchers published.
#
# Visibility, stated once: HTTP/3 is QUIC and always out of view. HTTP/2
# over TLS needs an offload vantage. The leg this module can actually see is
# h2c, which requires HTTP.sys cleartext HTTP/2 to be switched on. Narrow by
# design, and the rule says so rather than implying broad coverage.
MULTIPART_BYTERANGES = b"multipart/byteranges"
RANGE_PART_HEADER_CAP = 1024          # bytes of headers parsed per part
RANGE_MAX_PARTS = 64                  # parts tracked per response
SHORTNAME_WINDOW = 600.0              # 10 minutes, per the preflight
# 8.3 short name: a base, a tilde, a digit run, optionally a 1-3 char
# extension. Short-name 404s on their own are scanner noise - the
# researchers say so - which is why this can only ever annotate.
_SHORTNAME_RE = re.compile(rb"^[^/.]{1,6}~[0-9]{1,6}(\.[A-Za-z0-9]{1,3})?$")


def parse_content_range(value: bytes) -> Optional[Dict[str, Any]]:
    """Parse a Content-Range field value per RFC 9110 14.4.

    Returns None when the field is not a bytes range or cannot be parsed:
    a rule that fires on a malformed header it did not understand would be
    guessing. An unsatisfied-range ('bytes */1234', sent with 416) parses
    with no first/last and must never fire - that form is correct.
    """
    v = value.strip()
    if not v:
        return None
    parts = v.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != b"bytes":
        return None
    spec = parts[1].strip()
    if b"/" not in spec:
        return None
    rng, _, complete = spec.rpartition(b"/")
    rng, complete = rng.strip(), complete.strip()
    out: Dict[str, Any] = {"raw": v.decode("latin-1")[:128]}
    if complete == b"*":
        out["complete_length"] = None
    else:
        if not complete.isdigit():
            return None
        out["complete_length"] = int(complete)
    if rng == b"*":
        out["unsatisfied"] = True
        return out
    first, sep, last = rng.partition(b"-")
    if not sep or not first.isdigit() or not last.isdigit():
        return None
    out["unsatisfied"] = False
    out["first_pos"] = int(first)
    out["last_pos"] = int(last)
    return out


def content_range_findings(value: bytes, where: str, ctx: Dict[str, Any],
                           flow_id: Optional[str] = None,
                           attribute_cve: bool = True) -> List[Finding]:
    """Fire HTTP-024 when a byte-range-resp inverts its own bounds.

    `attribute_cve` is False on the HTTP/1.1 leg: the invariant is still
    broken and still worth reporting, but HTTP/1.1 is not
    CVE-2026-145705's path, so the finding carries no CVE rather than a
    wrong one.
    """
    cr = parse_content_range(value)
    if cr is None or cr.get("unsatisfied"):
        return []
    first, last = cr.get("first_pos"), cr.get("last_pos")
    if first is None or last is None or last >= first:
        return []
    ev: Dict[str, Any] = dict(ctx)
    ev.update({
        "where": where,
        "content_range": cr["raw"],
        "first_pos": first,
        "last_pos": last,
        "complete_length": cr["complete_length"],
        "inverted_by": first - last,
    })
    if not attribute_cve:
        ev["cve_attribution"] = (
            "none: the same invariant on HTTP/1.1, which is not the CVE's "
            "path")
    # Annotation, never a gate: a part reaching past the stated end of the
    # representation is the over-read's other tell.
    if (cr["complete_length"] is not None
            and last >= cr["complete_length"]):
        ev["part_past_eof"] = True
    return [make_finding("HTTP-024", ev, flow=flow_id,
                         cves=None if attribute_cve else ())]


def multipart_byteranges_boundary(ctype: bytes) -> Optional[bytes]:
    """The boundary of a multipart/byteranges content type, or None."""
    low = ctype.lower()
    if MULTIPART_BYTERANGES not in low:
        return None
    for piece in ctype.split(b";")[1:]:
        name, _, val = piece.partition(b"=")
        if name.strip().lower() != b"boundary":
            continue
        val = val.strip()
        if val.startswith(b'"') and val.endswith(b'"') and len(val) >= 2:
            val = val[1:-1]
        return val or None
    return None


def range_request_count(value: bytes) -> int:
    """How many ranges a Range request header asks for."""
    _, _, spec = value.partition(b"=")
    return len([p for p in spec.split(b",") if p.strip()])


def path_has_shortname(path: bytes) -> bool:
    """Does any path segment look like an 8.3 short name (BASE~1)?"""
    for seg in path.split(b"?", 1)[0].replace(b"\\", b"/").split(b"/"):
        if seg and _SHORTNAME_RE.match(seg):
            return True
    return False


class ShortNameWatch:
    """Per-client note that a short-name path was requested recently.

    Annotation state only, with a 10-minute window and a hard cap. It can
    add context to an HTTP-024 finding and can never produce one: the
    researchers are explicit that short-name probing on its own is scanner
    noise.
    """

    def __init__(self, window: float = SHORTNAME_WINDOW,
                 cap: int = 4096) -> None:
        self.window = window
        self.cap = cap
        self.clients: "OrderedDict[str, float]" = OrderedDict()

    @staticmethod
    def key(client: str) -> str:
        try:
            return ipaddress.ip_address(client).compressed
        except ValueError:
            return client.lower()

    def mark(self, client: str, now: float) -> None:
        k = self.key(client)
        self.clients[k] = now
        self.clients.move_to_end(k)
        while len(self.clients) > self.cap:
            self.clients.popitem(last=False)

    def seen(self, client: str, now: float) -> bool:
        at = self.clients.get(self.key(client))
        return at is not None and 0.0 <= now - at <= self.window


class RangePartScanner:
    """A bounded streaming scanner for multipart/byteranges part headers.

    Constant memory and it never buffers or logs a body byte. It carries
    at most one partial delimiter, or at most RANGE_PART_HEADER_CAP bytes
    of one part's headers, between DATA frames - which is what lets it work
    across frame boundaries without reassembling the response.

    Leaked bytes are the whole point of the CVE, so nothing between the
    part headers is ever kept: only the declared ranges and sizes.
    """

    SCAN, HDRS = 0, 1

    def __init__(self, boundary: bytes, flow_id: Optional[str] = None,
                 ctx: Optional[Dict[str, Any]] = None,
                 attribute_cve: bool = True) -> None:
        self.delim = b"--" + boundary
        self.flow_id = flow_id
        self.ctx = ctx or {}
        self.attribute_cve = attribute_cve
        self.mode = self.SCAN
        self.buf = b""
        self.parts = 0
        self.done = False

    def feed(self, payload: bytes) -> List[Finding]:
        if self.done or not payload:
            return []
        out: List[Finding] = []
        data = self.buf + payload
        self.buf = b""
        i = 0
        while True:
            if self.mode == self.SCAN:
                k = data.find(self.delim, i)
                if k < 0:
                    keep = len(self.delim) - 1
                    self.buf = data[-keep:] if keep > 0 else b""
                    return out
                i = k + len(self.delim)
                self.mode = self.HDRS
            else:
                k = data.find(b"\r\n\r\n", i)
                if k < 0:
                    if len(data) - i > RANGE_PART_HEADER_CAP:
                        # Headers longer than the cap: stop reading this
                        # part rather than growing. Scanning resumes at the
                        # next delimiter, so one odd part cannot blind the
                        # rest of the response.
                        self.mode = self.SCAN
                        self.buf = b""
                        return out
                    self.buf = data[i:]
                    return out
                out.extend(self._part(data[i:k]))
                i = k + 4
                self.mode = self.SCAN
                if self.parts >= RANGE_MAX_PARTS:
                    self.done = True
                    return out

    def _part(self, headers: bytes) -> List[Finding]:
        self.parts += 1
        for line in headers.split(b"\r\n"):
            name, sep, value = line.partition(b":")
            if sep and name.strip().lower() == b"content-range":
                ctx = dict(self.ctx)
                ctx["part_index"] = self.parts
                return content_range_findings(
                    value, "multipart_part", ctx, flow_id=self.flow_id,
                    attribute_cve=self.attribute_cve)
        return []


# ---------------------------------------------------------------------------
# ConnectWise tier (HTTP-129 / HTTP-130): ScreenConnect + Automate
# ---------------------------------------------------------------------------
# Preflight W. Two rules and two annotations over one MSP stack, because
# Automate ships an integrated on-prem ScreenConnect and both run on the same
# servers. Only two surfaces are ever in view: the ScreenConnect web UI
# (on-prem default is plain HTTP on 8040) and Automate agent traffic under
# /LabTech/ over HTTP. The ScreenConnect relay on 8041 is a proprietary
# AES-256 protocol and everything under TLS is out of view by construction.
#
# Neither product was run: both are closed, licence-gated and Windows-only.
# That is the exact scope of the claim and says nothing about whether the
# behaviour can be measured elsewhere. CW1's decode parity rests on
# documented HTTP.sys/ASP.NET behaviour plus the published exploit shapes,
# cross-checked against .NET's own System.Uri in the xcheck tier.

SCREENCONNECT_WIZARD = b"setupwizard.aspx"
SCREENCONNECT_DEFAULT_PORT = 8040
AUTOMATE_SEGMENT = b"labtech"
AUTOMATE_DEFAULT_PORT = 80

# Endpoint set E. Only these two are verified, from ConnectWise's own agent
# PowerShell module: it tests a server with /LabTech/Agent.aspx and pulls
# installers from /LabTech/Deployment.aspx. Everything else a real server
# serves is labelled 'unclassified' rather than guessed at - the build gate
# for widening this is the cs-uri-stem column of Solarflere's own Automate
# IIS logs, which names every live endpoint without decrypting anything.
AUTOMATE_ENDPOINTS: Dict[bytes, str] = {
    b"agent.aspx": "agent",
    b"deployment.aspx": "deployment",
}

# PE and MSI/OLE container magic, for CW-A1. First bytes of a response body
# only; nothing in a body is ever logged.
CODE_MAGIC: Tuple[Tuple[bytes, str], ...] = (
    (b"MZ", "pe"),
    (b"\xd0\xcf\x11\xe0", "msi_ole"),
)

_CW_UNICODE_ESCAPE = re.compile(rb"%u([0-9A-Fa-f]{4})")
CONNECTWISE_ARMORY_TTL = 7 * 86400.0
CONNECTWISE_ARMORY_MAX = 4096
AUTOMATE_DEDUP_WINDOW = 86400.0


def cw_unicode_decode(value: bytes) -> bytes:
    """Resolve IIS %uXXXX escapes. Non-ASCII code points are left alone.

    HTTP.sys accepts this legacy form, and the discriminators both rules key
    on are ASCII, so only the ASCII range can change a verdict. A code point
    above 0x7F is encoded back as UTF-8 so the segment keeps its length
    rather than silently becoming a different string.
    """
    if b"%u" not in value and b"%U" not in value:
        return value

    def sub(m: "re.Match") -> bytes:
        cp = int(m.group(1), 16)
        try:
            return chr(cp).encode("utf-8")
        except (ValueError, UnicodeEncodeError):      # surrogate halves
            return m.group(0)

    return _CW_UNICODE_ESCAPE.sub(sub, value)


def cw_normalize_path(target: Optional[bytes]) -> Optional[Dict[str, Any]]:
    """Normalize a request target as a SUPERSET of HTTP.sys and ASP.NET.

    Returns the normalized path, its segments (case-folded, empties
    dropped) and whether the raw form differed from the normalized one.
    None when there is nothing usable.

    A superset is the safe direction HERE, and only because both rules key
    on discriminators no legitimate client ever sends. If ScreenConnect or
    IIS does not in fact apply one of these decodings, accepting it can
    only catch an attempt that would have failed - it cannot invent a
    finding on legitimate traffic. The same latitude would be wrong on a
    rule whose discriminator appears in ordinary requests.

    Order is load-bearing. %uXXXX and percent-escapes are resolved first,
    then backslashes fold to '/' (so a decoded %5C separates segments the
    way HTTP.sys treats it, which canonical_uri_path deliberately does not
    do because System.Uri folds before decoding). Dot segments resolve
    before trailing dots and spaces are stripped, so '..' is a dot segment
    and not an empty one. Decoding runs ONCE: a doubly-encoded %252F stays
    literal, as it does on the wire.
    """
    if target is None:
        return None
    raw = target.strip(b" \t")
    if not raw:
        return None
    v = raw
    # absolute-form (proxy) target or protocol-relative: keep the path
    m = _SCHEME.match(v)
    if m and v[m.end():m.end() + 2] == b"//":
        rest = v[m.end() + 2:]
        slash = rest.find(b"/")
        v = rest[slash:] if slash >= 0 else b"/"
    # No protocol-relative branch. canonical_uri_path has one because it
    # judges a Referer, which is a URI reference where //host/x names an
    # authority. The carrier HERE is the request target, and an origin-form
    # target is a PATH: IIS reads //SetupWizard.aspx// as a path with an
    # empty leading segment, not as a host, which is why the preflight
    # lists that shape as a positive.
    # query and fragment are never carriers for either rule
    for sep in (b"#", b"?"):
        i = v.find(sep)
        if i >= 0:
            v = v[:i]
    before_decode = v
    v = pct_decode(cw_unicode_decode(v))
    v = v.replace(b"\\", b"/")
    had_trailing_slash = v.endswith(b"/")
    segs: List[bytes] = []
    for seg in v.split(b"/"):
        if not seg or seg == b".":
            continue
        if seg == b"..":
            if segs:
                segs.pop()
            continue
        # HTTP.sys strips trailing dots and spaces from a segment, which is
        # why SetupWizard.aspx./x reaches the same handler. It strips the
        # TRAIL only: SetupWizard.aspx.bak keeps its extension and is a
        # different file, which is what makes that fixture a negative.
        segs.append(seg.rstrip(b". ").lower())
    segs = [sg for sg in segs if sg]
    norm = b"/" + b"/".join(segs)
    if had_trailing_slash and len(norm) > 1:
        norm += b"/"
    return {
        "path": norm,
        "segments": segs,
        "trailing_slash": had_trailing_slash,
        # Compared against the PATH as it arrived, not the whole target, so
        # a query string alone is never reported as an evasion. Case
        # folding alone is not one either: it is how the server compares.
        "evasion": norm != before_decode.lower(),
    }


def cw_setupwizard_match(norm: Dict[str, Any]) -> bool:
    """Is a setupwizard.aspx segment followed by a '/'?

    That slash is the whole discriminator. Before ScreenConnect 23.9.8 the
    setup filter compared Request.Path against '/SetupWizard.aspx'
    exactly, while ASP.NET serves /SetupWizard.aspx/<anything> as the same
    page with the tail in PathInfo - so the check missed it and the wizard
    opened on an already-configured instance. The fix tests the resolved
    handler instead of the path string. No ScreenConnect client sends
    PathInfo on that page, patched or not, which is why a bare trailing
    slash is enough: Horizon3's PoC was exactly /SetupWizard.aspx/.
    Any prefix is allowed, since the application can sit in a virtual
    directory. The attacker owns everything after the slash and this rule
    never looks at it.
    """
    segs = norm["segments"]
    for i, seg in enumerate(segs):
        if seg != SCREENCONNECT_WIZARD:
            continue
        if segs[i + 1:] or norm["trailing_slash"]:
            return True
    return False


def cw_automate_match(norm: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Is this Automate agent traffic, and which endpoint class?

    A whole 'labtech' segment at any depth, because Automate can sit under
    a sub-path. The class is a label only and never gates: an endpoint not
    in the verified set is 'unclassified', not dropped.
    """
    segs = norm["segments"]
    for i, seg in enumerate(segs):
        if seg != AUTOMATE_SEGMENT:
            continue
        nxt = segs[i + 1] if segs[i + 1:] else b""
        return {
            "endpoint_class": AUTOMATE_ENDPOINTS.get(nxt, "unclassified"),
            "endpoint": nxt.decode("latin-1")[:64],
            "depth": i,
        }
    return None


class ConnectWiseArmory:
    """Per-server table behind CW-A2, the cross-product annotation.

    Keyed by server address alone, canonicalised per RFC 5952 so the same
    IPv6 server written two ways is one entry. It outlives flows because
    the two products are seen on different connections: ScreenConnect on
    8040 and the agents on 80. Annotation only - an empty table can remove
    context from a finding but never a finding, so nothing here gates.
    """

    def __init__(self, ttl: float = CONNECTWISE_ARMORY_TTL,
                 cap: int = CONNECTWISE_ARMORY_MAX) -> None:
        self.ttl = ttl
        self.cap = cap
        self.servers: "OrderedDict[str, Dict[str, float]]" = OrderedDict()

    @staticmethod
    def key(server: str) -> str:
        try:
            return ipaddress.ip_address(server).compressed
        except ValueError:
            return server.lower()

    def _mark(self, server: str, what: str, now: float) -> None:
        k = self.key(server)
        entry = self.servers.get(k)
        if entry is None:
            entry = {}
            self.servers[k] = entry
        entry[what] = now
        self.servers.move_to_end(k)
        while len(self.servers) > self.cap:
            self.servers.popitem(last=False)

    def _seen(self, server: str, what: str, now: float) -> bool:
        entry = self.servers.get(self.key(server))
        if not entry:
            return False
        at = entry.get(what)
        return at is not None and 0.0 <= now - at <= self.ttl

    def mark_automate(self, server: str, now: float) -> None:
        self._mark(server, "automate", now)

    def automate_seen(self, server: str, now: float) -> bool:
        return self._seen(server, "automate", now)

    def mark_screenconnect(self, server: str, now: float) -> None:
        self._mark(server, "screenconnect", now)

    def mark_version(self, server: str, version: str, now: float) -> None:
        """Record a version string a server stated about itself.

        A version belongs to the SERVER, not to one request, which is what
        makes it recordable at all: HTTP-130 fires on a request and a later
        response cannot amend it, so the version is kept here and carried
        on that server's next finding. It is stored verbatim and compared
        against nothing - the mapping between Automate's internal build
        numbers and 2025.9 is not verified, so a comparison would be a
        guess dressed as a fact.
        """
        k = self.key(server)
        self._mark(server, "version_at", now)
        self.servers[k]["version"] = version        # type: ignore[assignment]

    def version_for(self, server: str, now: float) -> Optional[str]:
        entry = self.servers.get(self.key(server))
        if not entry:
            return None
        at = entry.get("version_at")
        if at is None or not (0.0 <= now - at <= self.ttl):
            return None
        v = entry.get("version")
        return v if isinstance(v, str) else None

    def screenconnect_seen(self, server: str, now: float) -> bool:
        return self._seen(server, "screenconnect", now)


def check_screenconnect_wizard(msg: ParsedMessage,
                               peer: Optional[Tuple[str, str, int]] = None,
                               armory: Optional["ConnectWiseArmory"] = None,
                               now: float = 0.0,
                               response_status: Optional[int] = None,
                               body: bytes = b"",
                               body_visible: bool = False,
                               flow_id: Optional[str] = None
                               ) -> List[Finding]:
    """HTTP-129 (CW1): the SetupWizard.aspx PathInfo auth bypass.

    High on GET, Critical on POST - a GET opens the wizard, the POST is the
    step that creates the administrator (the Metasploit module POSTs
    __VIEWSTATE to /SetupWizard.aspx/).
    """
    if msg.kind != "request":
        return []
    norm = cw_normalize_path(msg.target)
    if norm is None or not cw_setupwizard_match(norm):
        return []
    method = (msg.method or b"").upper()
    ev: Dict[str, Any] = {
        "method": method.decode("latin-1")[:16],
        "raw_path": (msg.target or b"").decode("latin-1")[:256],
        "normalized_path": norm["path"].decode("latin-1")[:256],
    }
    if peer:
        ev["client"] = peer[0]
        ev["server"] = peer[1]
        ev["server_port"] = peer[2]
        if peer[2] == SCREENCONNECT_DEFAULT_PORT:
            ev["sc_default_port"] = True
        if armory is not None:
            armory.mark_screenconnect(peer[1], now)
            if armory.automate_seen(peer[1], now):
                # CW-A2: the 1709 takeover lands on the box that pushes
                # scripts to the whole agent fleet. Triage that first.
                ev["same_host_automate"] = True
    if norm["evasion"]:
        ev["encoding_evasion"] = True
    if method == b"POST":
        ctype = (msg.get(b"content-type") or b"").lower()
        if (b"application/x-www-form-urlencoded" in ctype and body_visible
                and b"__VIEWSTATE" in body):
            # Presence only. The body is never logged: it carries the
            # wizard's own state and, on a live attack, credentials.
            ev["wizard_postback"] = True
    if response_status is not None:
        # Recorded, not interpreted. This preflight makes no claim about
        # what a patched server answers.
        ev["response_status"] = response_status
    return [make_finding("HTTP-129", ev,
                         severity=CRITICAL if method == b"POST" else HIGH,
                         flow=flow_id)]


def check_automate_cleartext(msg: ParsedMessage,
                             peer: Optional[Tuple[str, str, int]] = None,
                             armory: Optional["ConnectWiseArmory"] = None,
                             dedup: Optional["LeakDedup"] = None,
                             now: float = 0.0,
                             stats: Optional[Dict[str, int]] = None,
                             flow_id: Optional[str] = None
                             ) -> List[Finding]:
    """HTTP-130 (CW2): Automate agent traffic in cleartext (CVE-2025-11492).

    An EXPOSURE finding, not a vulnerable/not-vulnerable verdict. Being
    seen in cleartext IS the enabling condition ConnectWise's own bulletin
    describes - agent communications 'could be configured to use HTTP
    instead of HTTPS', letting an on-path actor intercept, modify or
    replay agent-server traffic. Automate 2025.9 forces agents onto HTTPS,
    so on a current server this only fires for agents that never updated
    or were left configured for HTTP.

    Only ever called on a cleartext leg: httpwatch sees HTTP/1.x and h2c
    and nothing else, so observing the request at all is the condition.
    """
    if msg.kind != "request":
        return []
    norm = cw_normalize_path(msg.target)
    if norm is None:
        return []
    hit = cw_automate_match(norm)
    if hit is None:
        return []
    # Feed the armory before the dedup, so a suppressed request still
    # records the server for CW-A2. Seeing the prefix is enough; no
    # finding is needed.
    if peer and armory is not None:
        armory.mark_automate(peer[1], now)
    if peer and dedup is not None:
        allowed, suppressed = dedup.allow(
            (f"HTTP-130|{peer[0]}|{peer[1]}", peer[2]), now)
        if not allowed:
            if stats is not None:
                stats["automate_cleartext_suppressed"] = stats.get(
                    "automate_cleartext_suppressed", 0) + 1
            return []
        request_count = suppressed + 1
    else:
        request_count = 1
    ev: Dict[str, Any] = {
        "endpoint_class": hit["endpoint_class"],
        "endpoint": hit["endpoint"],
        "normalized_path": norm["path"].decode("latin-1")[:256],
        "request_count": request_count,
        "dedup_window_seconds": (dedup.window if dedup is not None
                                 else AUTOMATE_DEDUP_WINDOW),
    }
    if peer:
        ev["client"] = peer[0]
        ev["server"] = peer[1]
        ev["server_port"] = peer[2]
        if peer[2] == AUTOMATE_DEFAULT_PORT:
            ev["default_port"] = True
        if armory is not None and armory.screenconnect_seen(peer[1], now):
            ev["same_host_screenconnect"] = True
        if armory is not None:
            ver = armory.version_for(peer[1], now)
            if ver is not None:
                ev["server_version"] = ver
    return [make_finding("HTTP-130", ev, flow=flow_id)]


def automate_code_response(msg: ParsedMessage, raw: bytes,
                           req_path_hint: bytes) -> Optional[Dict[str, Any]]:
    """CW-A1: does a cleartext /LabTech/ response carry code?

    An MZ (PE) or D0 CF 11 E0 (MSI/OLE) magic in the first body bytes, or
    a Deployment.aspx installer response. This is the leg CVE-2025-11493's
    file substitution would ride: with no integrity check on what the
    agent fetches, an on-path actor swaps the bytes. Under TLS that CVE
    has nothing on the wire at all, which is why it gets no code of its
    own and rides CW2 as an annotation.
    """
    if msg.kind != "response":
        return None
    norm = cw_normalize_path(req_path_hint)
    if norm is None:
        return None
    hit = cw_automate_match(norm)
    if hit is None:
        return None
    head = raw[msg.body_offset:msg.body_offset + 8] if msg.body_offset else b""
    for magic, kind in CODE_MAGIC:
        if head.startswith(magic):
            return {"carrier": kind, "endpoint_class": hit["endpoint_class"]}
    if hit["endpoint_class"] == "deployment":
        return {"carrier": "deployment_response",
                "endpoint_class": hit["endpoint_class"]}
    return None


def observe_automate_version(msg: ParsedMessage, raw: bytes,
                             req_path_hint: bytes,
                             peer: Optional[Tuple[str, str, int]],
                             armory: Optional["ConnectWiseArmory"],
                             now: float) -> None:
    """Record a bare version string from an Agent.aspx response body.

    Response side, annotation only, and nothing but the version is read:
    agent payloads carry ConnectWise's own obfuscation and may hold
    credentials, so no other body byte is touched or logged.
    """
    if msg.kind != "response" or not peer or armory is None:
        return
    norm = cw_normalize_path(req_path_hint)
    if norm is None:
        return
    hit = cw_automate_match(norm)
    if hit is None or hit["endpoint_class"] != "agent":
        return
    ver = automate_server_version(msg, raw)
    if ver is not None:
        armory.mark_version(peer[1], ver, now)


def check_automate_code_fetch(msg: ParsedMessage, raw: bytes,
                              req_path_hint: bytes,
                              peer: Optional[Tuple[str, str, int]] = None,
                              armory: Optional["ConnectWiseArmory"] = None,
                              dedup: Optional["LeakDedup"] = None,
                              now: float = 0.0,
                              stats: Optional[Dict[str, int]] = None,
                              flow_id: Optional[str] = None
                              ) -> List[Finding]:
    """CW-A1 on the response leg: HTTP-130 carrying cleartext_code_fetch.

    The annotation belongs on a CW2 finding, and a response cannot amend
    one already emitted, so the code fetch emits its own HTTP-130 under a
    SEPARATE latch slot. That separation is deliberate and was the lesson
    of the ProxyLogon write-stage annotation: a shared slot lets the
    routine event (an agent checking in, which fires first) swallow the
    material one. Routine check-ins stay at one finding per pair per 24 h,
    and a code fetch adds at most one more in the same window.
    """
    hit = automate_code_response(msg, raw, req_path_hint)
    if hit is None:
        return []
    norm = cw_normalize_path(req_path_hint)
    if norm is None:
        return []
    if peer and armory is not None:
        armory.mark_automate(peer[1], now)
    request_count = 1
    if peer and dedup is not None:
        allowed, suppressed = dedup.allow(
            (f"HTTP-130|code_fetch|{peer[0]}|{peer[1]}", peer[2]), now)
        if not allowed:
            if stats is not None:
                stats["automate_cleartext_suppressed"] = stats.get(
                    "automate_cleartext_suppressed", 0) + 1
            return []
        request_count = suppressed + 1
    ev: Dict[str, Any] = {
        "cleartext_code_fetch": True,
        "code_carrier": hit["carrier"],
        "endpoint_class": hit["endpoint_class"],
        "normalized_path": norm["path"].decode("latin-1")[:256],
        "request_count": request_count,
        "dedup_window_seconds": (dedup.window if dedup is not None
                                 else AUTOMATE_DEDUP_WINDOW),
        "response_status": msg.status,
    }
    if peer:
        ev["client"] = peer[0]
        ev["server"] = peer[1]
        ev["server_port"] = peer[2]
        if peer[2] == AUTOMATE_DEFAULT_PORT:
            ev["default_port"] = True
        if armory is not None and armory.screenconnect_seen(peer[1], now):
            ev["same_host_screenconnect"] = True
        if armory is not None:
            ver = armory.version_for(peer[1], now)
            if ver is not None:
                ev["server_version"] = ver
    return [make_finding("HTTP-130", ev, flow=flow_id)]


def automate_server_version(msg: ParsedMessage, raw: bytes) -> Optional[str]:
    """A bare version string in an Agent.aspx response body, or None."""
    body = raw[msg.body_offset:msg.body_offset + 64] if msg.body_offset else b""
    text = body.strip().decode("latin-1", "replace")
    if text and re.fullmatch(r"[0-9]+(\.[0-9]+){1,3}", text):
        return text
    return None


# ---------------------------------------------------------------------------
# HTTP-086: Exchange ProxyLogon (CVE-2021-26855)
# ---------------------------------------------------------------------------
# The client-access front end lets static-resource requests reach the back
# end without authentication - scripts and images have to load before login -
# and picks the back end from a cookie. It then builds the back-end URL by
# concatenation, so path syntax inside the host portion redirects the request
# wherever the attacker likes, authenticated as the front end.
#
# What makes this zero-FP is that the rule IS the patch's own check,
# inverted. Pinned from Project Zero's root-cause analysis:
#
#   BackEndServer.FromString:
#       string[] array = input.Split(new char[]{'~'});
#       if (array.Length != 2 || !int.TryParse(array[1], out version))
#           ... reject
#       // the patch adds:  Uri.CheckHostName(array[0])
#
# Three consequences, and the first two are victim-code conditions that
# narrow the rule rather than widen it:
#   - the value must split on '~' into EXACTLY two parts. A value with two
#     tildes is rejected by Exchange, so it is not an attack and must not
#     alert.
#   - the second part must parse as an integer.
#   - the first part must FAIL Uri.CheckHostName. That is precisely what the
#     patch added, so "would the patched Exchange have rejected this host?"
#     is the whole question, and it is answerable on the wire.
#
# X-AnonResource-Backend is the documented sibling cookie that sets the same
# back-end target. Its value structure is NOT pinned to FromString by any
# source reachable here, so for that cookie the two-part requirement is not
# imposed - the host check is applied to the whole value, and to the part
# before a tilde when there is one. Being less strict on the unpinned cookie
# is the safe direction.
EXCHANGE_BE_COOKIE = b"x-beresource"
EXCHANGE_ANON_COOKIE = b"x-anonresource-backend"
EXCHANGE_BACKEND_COOKIES = (EXCHANGE_BE_COOKIE, EXCHANGE_ANON_COOKIE)
# The admin-impersonation step of the public chain carries this cookie.
EXCHANGE_LOGON_SID_COOKIE = b"msexchlogonmailbox"
# Characters that turn the concatenated back-end URL into a different
# request. Recorded, not the condition - the condition is CheckHostName.
EXCHANGE_INJECT_CHARS = b"/@#?:\\"


def _is_ipv4_literal(text: str) -> bool:
    parts = text.split(".")
    return (len(parts) == 4
            and all(p.isdigit() and p.isascii() and len(p) <= 3
                    and int(p) <= 255 for p in parts))


def _is_ipv6_literal(text: str) -> bool:
    """Validate an IPv6 literal by hand.

    inet_pton would do this in one line, but the module deliberately
    imports no networking library at all: "no send path" is an invariant
    the README verifier enforces by grep, and keeping it absolute is worth
    more than the shortcut. Held against Uri.CheckHostName over a 24-value
    literal corpus in the cross-check tier.
    """
    text = text.split("%", 1)[0]        # a zone id is permitted
    if not text or len(text) > 45:
        return False
    groups = 8
    if "." in text:                     # an embedded IPv4 tail
        head, _, tail = text.rpartition(":")
        if not _is_ipv4_literal(tail):
            return False
        text, groups = head, 6
        if not text:
            return False
    if text.count("::") > 1:
        return False
    if ":::" in text:
        return False
    if "::" in text:
        left, _, right = text.partition("::")
        lo = [p for p in left.split(":") if p != ""] if left else []
        ro = [p for p in right.split(":") if p != ""] if right else []
        if (left and left.endswith(":")) or (right and right.startswith(":")):
            return False
        chunks, exact = lo + ro, False
        if len(chunks) > groups - 1:
            return False
    else:
        chunks = text.split(":")
        exact = True
        if len(chunks) != groups:
            return False
    for chunk in chunks:
        if not 1 <= len(chunk) <= 4:
            return False
        if any(c not in "0123456789abcdefABCDEF" for c in chunk):
            return False
    return True


def check_host_name(host: bytes) -> str:
    """Uri.CheckHostName equivalent: "Dns", "IPv4", "IPv6" or "Unknown".

    Held against real Uri.CheckHostName for every corpus value in the
    cross-check tier, because this is the patch's own predicate and a
    divergence here is a divergence in the rule.
    """
    if not host or len(host) > 255:
        return "Unknown"
    if host.startswith(b"[") and host.endswith(b"]"):
        try:
            inner = host[1:-1].decode("ascii")
        except UnicodeDecodeError:
            return "Unknown"
        return "IPv6" if _is_ipv6_literal(inner) else "Unknown"
    try:
        text = host.decode("ascii")
    except UnicodeDecodeError:
        return "Unknown"
    if _is_ipv4_literal(text):
        return "IPv4"
    # Measured against Uri.CheckHostName: a bare IPv6 literal with NO
    # brackets is accepted. Treating it as Unknown would make HTTP-086 fire
    # on a back-end host the patched Exchange accepts, which is a false
    # positive, so the unbracketed form is validated too.
    if ":" in text and _is_ipv6_literal(text):
        return "IPv6"
    parts = text.split(".")
    labels = parts[:-1] if text.endswith(".") else parts
    if not labels or any(l == "" for l in labels):
        return "Unknown"
    for label in labels:
        if len(label) > 63:
            return "Unknown"
        # Measured against Uri.CheckHostName: a label may not BEGIN with a
        # hyphen or an underscore, though it may end with one ("a-" is Dns,
        # "-a" is Unknown). Getting this backwards would be a false
        # negative on HTTP-086, since the patch rejects what this rejects.
        if not (label[0].isalnum() and label[0].isascii()):
            return "Unknown"
        for ch in label:
            if not (ch.isalnum() and ch.isascii()) and ch not in "-_":
                return "Unknown"
    return "Dns"


# ---------------------------------------------------------------------------
# HTTP-086 annotation: ProxyLogon write stage (CVE-2021-26858 / CVE-2021-27065)
# ---------------------------------------------------------------------------
# Annotation only. It rides on an HTTP-086 finding that already fired and
# tells the responder the redirected request is the webshell WRITE stage -
# the OAB virtual-directory reset driven through the SSRF - rather than just
# an SSRF attempt. It never fires alone, never gates, never changes severity.
#
# Ground truth is Microsoft's own detector, CSS-Exchange
# Security/src/Test-ProxyLogon.ps1, Get-Cve27065, which flags HttpProxy ECP
# log rows where
#     AnchorMailbox -like 'ServerInfo~*/*Reset*VirtualDirectory#'
# The ServerInfo~ anchor is derived from the X-BEResource routing value, so
# the back-end path embedded in that cookie is the primary carrier. That
# script ran here as a sandbox-only oracle (MIT, pwsh 7.5.4), never vendored.
#
# Measured, and the reason the trigger is a parsed field rather than the
# oracle's whole-string pattern: the oracle anchors at the trailing '#', so
# it matches only when the schema parameter is the last thing before the
# fragment. With msExchEcpCanary after the schema it returns False. The
# trigger below reads the schema VALUE and applies the oracle's own
# wildcard to it, so every row the oracle flags on the ECP SetObject path
# is annotated, and the canary-after-schema order is annotated as well.
# That widening is safe only because the parent finding is required.
PROXYLOGON_STAGE = "webshell_write"
PROXYLOGON_STAGE_ATTRIBUTION = ("CVE-2021-26858/CVE-2021-27065 stage "
                                "(OAB virtual-directory reset via SSRF)")
PROXYLOGON_STAGE_PATH = b"/ecp/ddi/ddiservice.svc/setobject"
PROXYLOGON_STAGE_SCHEMA = "*Reset*VirtualDirectory"


def ps_like(text: str, pattern: str) -> bool:
    """PowerShell -like: WildcardPattern, case-insensitive, whole string.

    A port of the matcher rather than a translated regex: '*' is any run
    (including none), '?' exactly one character, '[...]' a set or range,
    and a backtick escapes the next character. Held against real pwsh
    -like over an edge-case corpus in the conformance tier.
    """
    t, p = text.lower(), pattern.lower()
    # Measured against pwsh 7.5.4: a trailing backtick is a literal
    # backtick ('abc`' -like 'abc`' is True), except that a pattern made of
    # one backtick and nothing else matches only the empty string.
    if p == "`":
        return t == ""
    # tokenise the pattern
    toks: List[Tuple[str, Any]] = []
    i = 0
    while i < len(p):
        c = p[i]
        if c == "`" and i + 1 < len(p):
            toks.append(("lit", p[i + 1]))
            i += 2
        elif c == "*":
            if not toks or toks[-1][0] != "star":
                toks.append(("star", None))
            i += 1
        elif c == "?":
            toks.append(("any", None))
            i += 1
        elif c == "[":
            j = p.find("]", i + 1)
            if j < 0:
                return False        # pwsh rejects an unterminated set
            body = p[i + 1:j]
            items: List[Tuple[str, str]] = []
            k = 0
            while k < len(body):
                if k + 2 < len(body) and body[k + 1] == "-":
                    items.append((body[k], body[k + 2]))
                    k += 3
                else:
                    items.append((body[k], body[k]))
                    k += 1
            toks.append(("set", items))
            i = j + 1
        else:
            toks.append(("lit", c))
            i += 1
    # dynamic programme over (token, position): no backtracking blow-up
    reach = {0}
    for kind, arg in toks:
        nxt = set()
        if kind == "star":
            lo = min(reach) if reach else len(t) + 1
            nxt = set(range(lo, len(t) + 1))
        else:
            for pos in reach:
                if pos >= len(t):
                    continue
                ch = t[pos]
                if (kind == "any"
                        or (kind == "lit" and ch == arg)
                        or (kind == "set"
                            and any(a <= ch <= b for a, b in arg))):
                    nxt.add(pos + 1)
        reach = nxt
        if not reach:
            return False
    return len(t) in reach


def proxylogon_stage_match(path_and_query: bytes) -> bool:
    """True when a request target is the OAB virtual-directory reset.

    The path must start with the ECP DDI SetObject endpoint, case-
    insensitively, and a 'schema' query value must be -like
    '*Reset*VirtualDirectory'. A fragment ends the target. No further
    decoding: callers hand in the form the parent rule already judged.
    """
    target = path_and_query.split(b"#", 1)[0]
    path, _, query = target.partition(b"?")
    if not path.lower().startswith(PROXYLOGON_STAGE_PATH):
        return False
    for pair in query.split(b"&"):
        name, eq, value = pair.partition(b"=")
        if eq and name.lower() == b"schema" and ps_like(
                value.decode("latin-1"), PROXYLOGON_STAGE_SCHEMA):
            return True
    return False


def proxylogon_embedded_target(host: bytes) -> Optional[bytes]:
    """The back-end path a ProxyLogon cookie host portion smuggles in.

    The routing value has the shape '<junk>@host:port/path?query#'. Take
    what follows the first '@' when there is one, then everything from the
    first '/'. None when no path is embedded.
    """
    at = host.find(b"@")
    rest = host[at + 1:] if at >= 0 else host
    slash = rest.find(b"/")
    return rest[slash:] if slash >= 0 else None


def exchange_backend_verdict(cookie_name: bytes,
                             value: bytes) -> Optional[Dict[str, Any]]:
    """One back-end cookie value, judged as the patched Exchange would."""
    # Both forms are judged, because whether Exchange decodes the cookie
    # before building the URL is not pinned. A percent sign is not a legal
    # host character either, so the raw form of an encoded injection already
    # fails CheckHostName - but the DECODED form is the one whose evidence
    # names the injected path, so it is tried first and labelled.
    decoded = pct_decode(value)
    candidates = [(decoded, "percent_decoded")] if decoded != value else []
    candidates.append((value, "raw"))
    for form, form_label in candidates:
        parts = form.split(b"~")
        if cookie_name == EXCHANGE_BE_COOKIE:
            # the pinned FromString structure
            if len(parts) != 2:
                continue
            host, version = parts
            if not version.isdigit():
                continue
        else:
            host = parts[0]
            version = parts[1] if len(parts) == 2 else None
        if not host:
            continue
        if check_host_name(host) != "Unknown":
            continue        # a host the patch would have accepted
        injected = sorted({bytes([c]).decode("latin-1")
                           for c in host if c in EXCHANGE_INJECT_CHARS})
        target = None
        for sep in (b"/",):
            i = host.find(sep)
            if i >= 0:
                target = host[i:].split(b"#")[0].split(b"?")[0]
                break
        verdict = {
            "cookie": cookie_name.decode("ascii"),
            "evaluated_on": form_label,
            "host_check": "Unknown",
            "tilde_parts": len(parts),
            "version_is_integer": bool(version and version.isdigit()),
            "injected_characters": injected,
            "target_path": (target or b"").decode("latin-1")[:160] or None,
            "value_length": len(value),
            "value_digest": redact(value),
        }
        embedded = proxylogon_embedded_target(host)
        if embedded is not None and proxylogon_stage_match(embedded):
            verdict["proxylogon_stage"] = PROXYLOGON_STAGE
            verdict["proxylogon_stage_attribution"] = \
                PROXYLOGON_STAGE_ATTRIBUTION
            verdict["proxylogon_stage_carrier"] = "embedded_backend"
        return verdict
    return None


def check_exchange_proxylogon_fields(cookie_headers: Sequence[bytes],
                                     method: bytes, target: bytes,
                                     cfg: WatchConfig = WATCH_DEFAULTS,
                                     flow_id: Optional[str] = None
                                     ) -> List[Finding]:
    """HTTP-086 over whatever carried the Cookie headers.

    Split out from the ParsedMessage wrapper so the h2c path can reach it:
    the rule reads nothing but the Cookie header and the request line, so
    it costs nothing to run over decoded HPACK as well. IIS supports HTTP/2
    only over TLS and falls back to HTTP/1.1 in the clear, so an IIS
    offload leg cannot be h2c - this is deliberate over-approximation for a
    non-IIS front end or proxy in the path, not a claimed Exchange shape.
    """
    findings: List[Finding] = []
    logon_sid = False
    pairs: List[Tuple[bytes, bytes]] = []
    for raw in cookie_headers:
        for name, val in parse_cookie(raw):
            low = name.lower()
            if low == EXCHANGE_LOGON_SID_COOKIE:
                logon_sid = True
            if low in EXCHANGE_BACKEND_COOKIES:
                pairs.append((low, val))
    for low, val in pairs:
        verdict = exchange_backend_verdict(low, val)
        if verdict is None:
            continue
        ev = dict(verdict)
        ev.update({
            "attack": "ProxyLogon",
            "method": (method or b"").decode("latin-1"),
            "target": (target or b"").split(b"?")[0].decode("latin-1")[:200],
            "logon_sid_present": logon_sid,
            "note": "Exchange would accept this cookie's structure - it "
                    "splits on '~' into exactly two parts with an integer "
                    "version - and the host portion is one that "
                    "Uri.CheckHostName rejects, which is exactly the check "
                    "the March 2021 patch added. The back-end URL is built "
                    "by concatenation, so path syntax in the host redirects "
                    "the request. Only the matched cookie is logged, as a "
                    "digest: the other cookies on an Exchange request are "
                    "live credentials. This records an attempt - the patch "
                    "state is not on the wire.",
        })
        if "proxylogon_stage" not in ev:
            # Superset carrier: the outer request-target, raw and then
            # percent-decoded once. Still only on a fired HTTP-086.
            outer = target or b""
            if any(proxylogon_stage_match(f)
                   for f in (outer, pct_decode(outer))):
                ev["proxylogon_stage"] = PROXYLOGON_STAGE
                ev["proxylogon_stage_attribution"] = \
                    PROXYLOGON_STAGE_ATTRIBUTION
                ev["proxylogon_stage_carrier"] = "outer_target"
        if cfg.log_attack_payload:
            ev["payload"] = val.decode("latin-1", "replace")[:512]
        findings.append(make_finding("HTTP-086", ev, flow=flow_id))
    return findings


def check_exchange_proxylogon(msg: ParsedMessage,
                              cfg: WatchConfig = WATCH_DEFAULTS
                              ) -> List[Finding]:
    """HTTP-086 over an HTTP/1.x request."""
    return check_exchange_proxylogon_fields(
        msg.get_all(b"cookie"), msg.method or b"", msg.target or b"", cfg)


# ---------------------------------------------------------------------------
# HTTP-087: Exchange ProxyShell and ProxyNotShell
# ---------------------------------------------------------------------------
# Pinned from Orange Tsai's Black Hat USA 2021 material. The front end
# decides a request is an autodiscover v2 request from one string and then
# rewrites a different one:
#
#   ResolveAnchorMailbox:
#       if (RequestPathParser.IsAutodiscoverV2PreviewRequest(
#               base.ClientRequest.Url.AbsolutePath))
#   IsAutodiscoverV2PreviewRequest(string path):
#       return path.EndsWith("/autodiscover.json",
#                            StringComparison.OrdinalIgnoreCase);
#
#   GetClientUrlForProxy:
#       string absoluteUri = base.ClientRequest.Url.AbsoluteUri;
#       uri = UrlHelper.RemoveExplicitLogonFromUrlAbsoluteUri(
#               absoluteUri, this.explicitLogonAddress);
#   RemoveExplicitLogonFromUrlAbsoluteUri(absoluteUri, explicitLogonAddress):
#       string text = "/" + explicitLogonAddress;
#       if (absoluteUri.IndexOf(text) != -1)
#           return absoluteUri.Substring(0, num)
#                  + absoluteUri.Substring(num + text.Length);
#
# The check reads AbsolutePath; the strip operates on AbsoluteUri. THAT
# MISMATCH IS THE BUG, so the rule is the mismatch rather than any payload:
# the request was routed by the autodiscover handler, and after the strip it
# is no longer pointing at that handler. Microsoft's two interim rewrite
# mitigations both failed because they matched the raw URL looking for the
# back-end target; this keys on the strip condition and ignores the target
# entirely, which is why percent-encoding it changes nothing here.
#
# The explicit-logon address comes from the Email query parameter.
# HttpUtility.ParseQueryString was measured: duplicate keys are COMMA-JOINED
# rather than first-value-wins, and key lookup folds case. Both the joined
# form Exchange would see and each individual value are evaluated, because
# the joined form is what .NET hands the handler.
AUTODISCOVER_V2_SUFFIX = b"/autodiscover.json"
EXPLICIT_LOGON_PARAM = b"email"


def _query_values(target: bytes, key: bytes) -> List[bytes]:
    q = target.find(b"?")
    if q < 0:
        return []
    out: List[bytes] = []
    for pair in re.split(rb"[&;]", target[q + 1:]):
        if not pair:
            continue
        eq = pair.find(b"=")
        if eq < 0:
            continue
        if urldecode(pair[:eq]).lower() == key:
            out.append(urldecode(pair[eq + 1:]))
    return out


def exchange_logon_strip_verdict(target: bytes, host: bytes
                                 ) -> Optional[Dict[str, Any]]:
    """The strip, emulated. Returns a verdict when it moves the handler."""
    path = canonical_uri_path(target)
    if not path or not path.lower().endswith(AUTODISCOVER_V2_SUFFIX):
        return None
    values = _query_values(target, EXPLICIT_LOGON_PARAM)
    if not values:
        return None
    # what .NET's NameValueCollection would hand the handler, plus each
    # individual value
    forms = []
    joined = b",".join(values)
    if joined not in forms:
        forms.append(joined)
    for v in values:
        if v not in forms:
            forms.append(v)
    # Url.AbsoluteUri, measured against real System.Uri: the PATH is
    # normalised (dot segments and %2e resolved) while the QUERY keeps the
    # percent-encoding exactly as it arrived. The strip runs over that
    # string, so building it from the raw target would let a single "/./"
    # defeat the rule - which is how the interim rewrite mitigations fell.
    q = target.find(b"?")
    raw_query = target[q:] if q >= 0 else b""
    absolute = b"http://" + (host or b"host") + path + raw_query
    for form in forms:
        if not form:
            continue
        needle = b"/" + form
        i = absolute.find(needle)
        if i < 0:
            continue
        stripped = absolute[:i] + absolute[i + len(needle):]
        new_path = canonical_uri_path(stripped)
        if new_path is None:
            continue
        if new_path.lower().endswith(AUTODISCOVER_V2_SUFFIX):
            continue        # the strip left it on the same handler
        return {
            "routed_path": path.decode("latin-1")[:200],
            "explicit_logon_values": len(values),
            "evaluated_form": ("comma_joined" if form == joined and
                               len(values) > 1 else "single_value"),
            "stripped_target": new_path.decode("latin-1")[:200],
            "logon_value_length": len(form),
            "logon_value_digest": redact(form),
        }
    return None


EXCHANGE_AUTH_COOKIES = (b"sessionid", b"cadata", b"msexchecpcanary",
                         b"x-owa-canary")


def check_exchange_proxyshell_fields(target: bytes, host: bytes,
                                     method: bytes,
                                     authorization: Optional[bytes],
                                     cookie_headers: Sequence[bytes],
                                     cfg: WatchConfig = WATCH_DEFAULTS,
                                     flow_id: Optional[str] = None
                                     ) -> List[Finding]:
    """HTTP-087 over the request line and headers alone.

    Tiered F because it is about a parameter, but it reads no body at all,
    so the h2c path can run it too. See the note on
    check_exchange_proxylogon_fields for why that is over-approximation.
    """
    if not target:
        return []
    verdict = exchange_logon_strip_verdict(target, host or b"host")
    if verdict is None:
        return []
    authed = bool(authorization)
    if not authed:
        for raw in cookie_headers:
            for name, _ in parse_cookie(raw):
                if name.lower() in EXCHANGE_AUTH_COOKIES:
                    authed = True
                    break
    ev = dict(verdict)
    stripped = verdict["stripped_target"].lower()
    ev.update({
        "attack": "ProxyNotShell" if authed else "ProxyShell",
        "method": (method or b"").decode("latin-1"),
        "authenticated": authed,
        "rce_stage": stripped.startswith("/powershell"),
        "note": "The front end decides this is an autodiscover v2 request "
                "from Url.AbsolutePath, then strips the explicit-logon "
                "address out of Url.AbsoluteUri - and after that strip the "
                "request no longer points at the autodiscover handler. That "
                "mismatch is the defect, so the rule does not look at the "
                "back-end target and cannot be evaded by re-encoding it, "
                "which is how both interim rewrite mitigations were beaten. "
                "An authenticated request is the ProxyNotShell shape, an "
                "unauthenticated one ProxyShell; no other cookie or the "
                "Authorization value is logged. An attempt, not a "
                "compromise.",
    })
    if cfg.log_attack_payload:
        ev["payload"] = target.decode("latin-1", "replace")[:512]
    return [make_finding("HTTP-087", ev, flow=flow_id)]


def check_exchange_proxyshell(msg: ParsedMessage, body: bytes,
                              cfg: WatchConfig = WATCH_DEFAULTS
                              ) -> List[Finding]:
    """HTTP-087 over an HTTP/1.x request."""
    return check_exchange_proxyshell_fields(
        msg.target or b"", msg.get(b"host") or b"host", msg.method or b"",
        msg.get(b"authorization"), msg.get_all(b"cookie"), cfg)


# ---------------------------------------------------------------------------
# HTTP-088: SharePoint ToolShell
# ---------------------------------------------------------------------------
# PostAuthenticateRequestHandler skips the unauthorized-access checks when
# the Referer matches a sign-out page, compared case-insensitively against
# /_layouts/SignOut.aspx, /_layouts/14/SignOut.aspx and
# /_layouts/15/SignOut.aspx. Nothing reachable from here decompiles that
# comparison - Securelist shows it only as an image - so which URI property
# it reads is NOT pinned from source. What IS known is stronger evidence than
# a guess: in the wild, both /_layouts/./SignOut.aspx and full absolute URLs
# carrying a host were accepted. Only a host-stripped, dot-segment-resolved
# comparison behaves that way, and System.Uri.AbsolutePath is the .NET
# property that produces it - so that is what this mirrors, and the
# cross-check tier holds the canonicaliser against real System.Uri.
#
# The target match is by SEGMENT, deliberately. Microsoft's July 8 patch
# tested whether the path ends with "ToolPane.aspx" and appending a "/"
# defeated it (CVE-2025-53771); the July 20 fix replaced that with an
# allowlist. A segment match covers the original shape, the trailing-slash
# bypass, and the observed PathInfo forms, without depending on which patch
# a server has.
SHAREPOINT_SIGNOUT_PATHS = frozenset({
    b"/_layouts/signout.aspx",
    b"/_layouts/14/signout.aspx",
    b"/_layouts/15/signout.aspx",
})
SHAREPOINT_TOOLPANE = b"toolpane.aspx"
SHAREPOINT_LAYOUT_HIVES = frozenset({b"14", b"15", b"16"})
# Microsoft's July 20 allowlist of paths permitted with a sign-out referrer.
# ToolPane.aspx is not on it. Administrators can extend it, which is exactly
# why the broader rule below is a counter and not an alert.
SHAREPOINT_SIGNOUT_ALLOWLIST = frozenset({
    b"/_layouts/15/signout.aspx",
    b"/_layouts/15/1033/initstrings.js",
    b"/_layouts/15/init.js",
    b"/_layouts/15/theming.js",
    b"/_layouts/15/blank.js",
    b"/scriptresource.axd",
    b"/webresource.axd",
    b"/_layouts/15/1033/styles/corev15.css",
    b"/_layouts/15/1033/styles/error.css",
    b"/_layouts/15/images/favicon.ico",
    b"/_layouts/15/1033/strings.js",
    b"/_layouts/15/core.js",
})
SHAREPOINT_DWP_PARAM = b"MSOtlPn_DWP"


def toolpane_segment_match(path: bytes) -> Optional[Dict[str, Any]]:
    """Is this path the ToolPane handler, with or without PathInfo?"""
    segs = [sg for sg in path.split(b"/") if sg]
    for i, seg in enumerate(segs):
        if seg.lower() != SHAREPOINT_TOOLPANE:
            continue
        parent = segs[:i]
        if not parent:
            continue
        if parent[-1].lower() == b"_layouts":
            ok = True
        elif (len(parent) >= 2 and parent[-2].lower() == b"_layouts"
                and parent[-1] in SHAREPOINT_LAYOUT_HIVES):
            ok = True
        else:
            ok = False
        if ok:
            return {
                "handler_path": b"/".join([b""] + parent
                                          + [seg]).decode("latin-1")[:200],
                "pathinfo_suffix": bool(segs[i + 1:]) or path.endswith(b"/"),
                "hive": (parent[-1].decode("latin-1")
                         if parent[-1] in SHAREPOINT_LAYOUT_HIVES else None),
            }
    return None


def check_sharepoint_toolshell_fields(target: bytes,
                                      referer: Optional[bytes],
                                      method: bytes, body: bytes,
                                      body_visible: bool = True,
                                      cfg: WatchConfig = WATCH_DEFAULTS,
                                      stats: Optional[Dict[str, int]] = None,
                                      flow_id: Optional[str] = None
                                      ) -> List[Finding]:
    """HTTP-088 over the request line and headers, plus the counter.

    R1 depends on nothing but the target and the Referer, so the h2c path
    can run it; the body only supplies attributes. DATA frames reach no
    body sink, so body_visible says so outright rather than letting
    dwp_present read as a negative when the body was never seen.
    """
    if not referer:
        return []
    ref_path = canonical_uri_path(referer)
    if ref_path is None or ref_path.lower() not in SHAREPOINT_SIGNOUT_PATHS:
        return []
    target_path = canonical_uri_path(target or b"")
    if target_path is None:
        return []
    hit = toolpane_segment_match(target_path)
    if hit is None:
        # The root bypass applied to ANY page, not just ToolPane, but
        # administrators can extend the allowlist, so a sign-out referrer
        # reaching some other .aspx cannot be zero-FP. Counted, never
        # alerted - which is the only honest place for it.
        if (stats is not None and target_path.lower().endswith(b".aspx")
                and target_path.lower() not in SHAREPOINT_SIGNOUT_ALLOWLIST):
            stats["toolshell_signout_nonallowlisted"] = (
                stats.get("toolshell_signout_nonallowlisted", 0) + 1)
        return []
    query = (target or b"").split(b"?", 1)
    display_mode_edit = False
    if len(query) == 2:
        for name in urlencoded_names(query[1]):
            pass
        for pair in re.split(rb"[&;]", query[1]):
            eq = pair.find(b"=")
            if eq > 0 and urldecode(pair[:eq]).lower() == b"displaymode":
                display_mode_edit = urldecode(pair[eq + 1:]).lower() == b"edit"
    ev = dict(hit)
    ev.update({
        "attack": "ToolShell",
        "method": (method or b"").decode("latin-1"),
        "target_path": target_path.decode("latin-1")[:200],
        # attacker-supplied and not secret, but the path only - never the host
        "referer_path": ref_path.decode("latin-1")[:200],
        "referer_canonicalised": ref_path != referer,
        "display_mode_edit": display_mode_edit,
        "body_visible": body_visible,
        "dwp_present": (SHAREPOINT_DWP_PARAM in body) if body_visible else None,
        "body_length": len(body) if body_visible else None,
        "body_digest": (redact(body) if body else None) if body_visible
                       else None,
        "allowlisted": target_path.lower() in SHAREPOINT_SIGNOUT_ALLOWLIST,
        "note": "A sign-out-page Referer makes "
                "PostAuthenticateRequestHandler skip its unauthorized-access "
                "checks, and this request reaches the ToolPane handler, "
                "which Microsoft's July 20 allowlist does not permit with "
                "that referrer. The path is matched by segment, so the "
                "original shape and the trailing-slash bypass are both "
                "covered. The body, FedAuth and other cookies are never "
                "logged. KEV-driven scanning will hit patched servers too: "
                "every hit is still an attempt, and patch state is not on "
                "the wire.",
    })
    severity_note = "critical" if (method or b"") == b"POST" else "high"
    ev["request_class"] = severity_note
    if cfg.log_attack_payload and body and body_visible:
        ev["payload"] = body.decode("latin-1", "replace")[:512]
    return [make_finding("HTTP-088", ev, flow=flow_id)]


def check_sharepoint_toolshell(msg: ParsedMessage, body: bytes,
                               cfg: WatchConfig = WATCH_DEFAULTS,
                               stats: Optional[Dict[str, int]] = None
                               ) -> List[Finding]:
    """HTTP-088 over an HTTP/1.x request."""
    return check_sharepoint_toolshell_fields(
        msg.target or b"", msg.get(b"referer"), msg.method or b"", body,
        True, cfg, stats)



# ---------------------------------------------------------------------------
# HTTP-089: phpAfterShell (CVE-2026-126714)
# ---------------------------------------------------------------------------
# PHP's file session handler rewrites an existing session file in place, so
# an interrupted update can leave a mix of old and new bytes. The session
# file is a concatenation of key|serialized-value records, so bytes that
# realign as "key|O:8:\"stdClass\":0:{}" become an object on the next read.
# Upload-progress handling is the unauthenticated way in: it writes session
# state from a multipart request before the target script runs.
#
# This rule fires on the delivery, never on the torn write or on a
# deserialization - neither is on the wire. What makes it zero-FP is that
# the object header has to survive PHP's own parameter decoding verbatim and
# satisfy PHP's own unserializer grammar, and both were measured against
# real PHP rather than read off a spec.
#
# Every decoding rule below was measured on PHP 8.3.6 (php -S, upload
# progress on, cleanup off, session file read back). The measurements that
# matter, because each one is a route in or out of the rule:
#
#   accepted and stored verbatim
#     - a quoted value with backslash-escaped quotes, after unescaping
#     - a single-quoted value: ' is a quoting character too
#     - an unquoted value, terminated by ';', space, tab or end of header
#     - parameter names case-folded: FILENAME= works
#     - the header name case-folded: CONTENT-DISPOSITION: works
#     - an obs-folded Content-Disposition, joined
#     - OWS after '=' and any amount of OWS after ';'
#     - a ';' inside a quoted value
#     - a full path: dir/sub\x|O:... is kept whole
#     - an object header in a FILE part's field name, stored as field_name
#   not stored, so not an attack that lands
#     - OWS BEFORE '=' ("filename ="): PHP does not recognise the
#       parameter, the part becomes a plain field, and plain fields
#       contribute nothing
#     - filename*= (RFC 2231) is ignored entirely
#     - the name of a part with NO filename: never stored
#     - a '|' in the progress token: the whole session write fails
#   duplicates
#     - LAST occurrence wins, for filename and for name alike
#
# And the storage precondition, measured symmetrically by reconfiguring the
# server: a NON-FILE part, with a NON-EMPTY value, whose name equals the
# server's configured session.upload_progress.name, must PRECEDE the file
# part. A file part with that name does not arm it, an unrelated plain field
# does not, an empty value does not, and after the file part does not.
#
# That gives two conditions of different strength, and they are kept apart
# on purpose. The configured name is NOT on the wire, so gating on the
# default literal would blind the rule on a server with a custom
# session.upload_progress.name. But "some non-file part with a non-empty
# value precedes the payload part" is necessary on EVERY configuration, so
# gating on that cannot cause a false negative, and it is a real narrowing.
PHP_PROGRESS_FIELD_DEFAULT = b"PHP_SESSION_UPLOAD_PROGRESS"
# The serialized-value tokens of PHP's own format. Used by the corroborating
# counter, never to alert.
PHP_SCALAR_TOKENS = (
    (b"s:", "string"), (b"i:", "int"), (b"d:", "float"),
    (b"b:0;", "bool"), (b"b:1;", "bool"), (b"a:", "array"),
    (b"N;", "null"), (b"E:", "enum"), (b"r:", "reference"),
    (b"R:", "reference"),
)
_PHP_OBJ_OPEN = re.compile(rb'([OC]):(\+?)([0-9]{1,9}):"')
# PHP's unserializer starts a class name with a letter, underscore or a
# high byte; it is the first character that is constrained.
_PHP_CLASS_FIRST = re.compile(rb'[A-Za-z_\x80-\xff]')


def php_disposition_params(value: bytes) -> Tuple[Dict[bytes, bytes],
                                                 Dict[str, Any]]:
    """Decode Content-Disposition parameters the way PHP's RFC 1867 parser
    does, which is NOT the way parse_content_type does.

    Two measured divergences from the generic decoder, each one a route the
    generic decoder would get wrong:

      - duplicates: PHP takes the LAST occurrence, the generic decoder the
        first. Taking the first would fire on a value PHP discards.
      - OWS before '=': PHP does not recognise the parameter at all, while
        the generic decoder accepts it. Accepting it would fire on a part
        PHP never stores.

    Returns the parameters plus meta recording what was rejected, so the
    evidence can say why something is not storable instead of silently
    dropping it.
    """
    out: Dict[bytes, bytes] = {}
    meta: Dict[str, Any] = {"ows_before_eq": 0, "rfc2231_ignored": 0,
                            "duplicates": 0}
    if not value:
        return out, meta
    i = value.find(b";")
    rest = value[i + 1:] if i >= 0 else b""
    pos = 0
    n = len(rest)
    while pos < n:
        while pos < n and rest[pos:pos + 1] in (b" ", b"\t"):
            pos += 1
        eq = rest.find(b"=", pos)
        if eq < 0:
            break
        raw_name = rest[pos:eq]
        name = raw_name.strip(b" \t").lower()
        # OWS before '=' - PHP does not see this parameter at all
        if raw_name != name and raw_name.rstrip(b" \t") != raw_name:
            meta["ows_before_eq"] += 1
            name = None
        pos = eq + 1
        while pos < n and rest[pos:pos + 1] in (b" ", b"\t"):
            pos += 1            # OWS after '=' is accepted (measured)
        quote = rest[pos:pos + 1]
        if quote in (b'"', b"'"):
            pos += 1
            buf = bytearray()
            while pos < n:
                ch = rest[pos:pos + 1]
                if ch == b"\\" and pos + 1 < n:
                    buf += rest[pos + 1:pos + 2]
                    pos += 2
                    continue
                if ch == quote:
                    pos += 1
                    break
                buf += ch
                pos += 1
            val = bytes(buf)
        else:
            end = n
            for sep in (b";", b" ", b"\t"):
                k = rest.find(sep, pos)
                if 0 <= k < end:
                    end = k
            val = rest[pos:end]
            pos = end
        if name:
            if name.endswith(b"*"):
                meta["rfc2231_ignored"] += 1    # PHP ignores filename*
            else:
                if name in out:
                    meta["duplicates"] += 1
                out[name] = val                 # LAST wins (measured)
        semi = rest.find(b";", pos)
        pos = n if semi < 0 else semi + 1
    return out, meta


def php_object_header(value: bytes) -> Optional[Dict[str, Any]]:
    """Find a serialized-object header PHP's unserializer would parse.

    Mirrors the unserializer rather than matching a string: O: or C:, an
    optional '+', a decimal length, ':"', EXACTLY that many bytes of class
    name whose first byte is a letter, underscore or high byte, then '":'.
    The exact-length requirement is what rejects a truncated or
    length-mismatched header such as O:12:"draft.

    Measured on PHP 8.3.6: O:8:"stdClass":0:{} and C:11:"ArrayObject":...
    are accepted; O:+8:, lowercase o:, O: 8: (a space) and a class name
    containing '"; are rejected. The '+' spelling is still matched here and
    reported with spelling_accepted=False, because the finding is that a
    record was DELIVERED - whether this host's unserializer would take that
    spelling is part of the deserialization step the rule explicitly does
    not infer, and no legitimate filename carries it either way.
    """
    for m in _PHP_OBJ_OPEN.finditer(value):
        kind, plus, digits = m.group(1), m.group(2), m.group(3)
        declared = int(digits)
        start = m.end()
        cls = value[start:start + declared]
        if len(cls) != declared:
            continue                    # truncated: the length does not fit
        if value[start + declared:start + declared + 2] != b'":':
            continue                    # the length does not match the name
        if not _PHP_CLASS_FIRST.match(cls[:1]):
            continue
        if b'";' in cls:
            continue                    # PHP rejects this class name
        return {
            "kind": kind.decode("ascii"),
            "class_name": cls.decode("latin-1")[:120],
            "declared_length": declared,
            "plus_length_form": bool(plus),
            "spelling_accepted": not plus,
            "offset": m.start(),
        }
    return None


def php_scalar_record(value: bytes) -> Optional[str]:
    """R2's shape: <name>| followed by a serialized scalar, array or ref.

    Corroborating only, never a finding. A plain session variable can be
    forged this way without an object, but the tokens are short enough that
    a real upload corpus has to vouch for them first.
    """
    bar = value.find(b"|")
    if bar <= 0:
        return None
    tail = value[bar + 1:]
    for tok, label in PHP_SCALAR_TOKENS:
        if tail.startswith(tok):
            return label
    return None


def php_storage_armed(parts: Sequence[MultipartPart],
                      upto: int) -> Dict[str, Any]:
    """Could PHP store anything from a part at index `upto`?

    Measured necessary condition, independent of the server's configured
    session.upload_progress.name: a non-file part with a non-empty value
    must precede it. Gating on a necessary condition cannot cause a false
    negative, and it is what keeps a lone file part from alerting.
    """
    candidates = 0
    default_named = False
    for p in parts[:upto]:
        if p.filename is not None:
            continue                    # a file part does not arm it
        if not p.content.strip(b"\r\n"):
            continue                    # an empty value does not arm it
        candidates += 1
        if (p.name or b"").upper() == PHP_PROGRESS_FIELD_DEFAULT:
            default_named = True
    return {"armed": candidates > 0,
            "preceding_field_parts": candidates,
            "default_progress_field_precedes": default_named}


def check_php_aftershell(msg: ParsedMessage,
                         parts: Sequence[MultipartPart],
                         cfg: WatchConfig = WATCH_DEFAULTS,
                         stats: Optional[Dict[str, int]] = None
                         ) -> List[Finding]:
    """HTTP-089, plus R2's corroborating counter."""
    findings: List[Finding] = []
    for p in parts:
        disp = None
        for hname, hval in p.headers:
            if hname == b"content-disposition":
                disp = hval
                break
        if disp is None:
            continue
        params, pmeta = php_disposition_params(disp)
        # Only these two parameters reach a stored string. A part with no
        # recognised filename is a plain field, and PHP stores nothing of
        # a plain field - measured, so `name` there is reported stored=False.
        is_file = b"filename" in params
        for pname in (b"filename", b"name"):
            val = params.get(pname)
            if not val:
                continue
            hit = php_object_header(val)
            if hit is None:
                if stats is not None and php_scalar_record(val):
                    stats["php_scalar_record_shape"] = (
                        stats.get("php_scalar_record_shape", 0) + 1)
                continue
            armed = php_storage_armed(parts, p.index)
            stored = is_file and armed["armed"]
            ev = dict(hit)
            ev.update({
                "attack": "phpAfterShell",
                "param": pname.decode("ascii"),
                "part_index": p.index,
                "file_part": is_file,
                "record_shape": b"|" in val[:hit["offset"]],
                "stored": stored,
                "value_length": len(val),
                "value_digest": redact(val),
                "session_cookie_present": any(
                    n.lower() == b"phpsessid"
                    for raw in msg.get_all(b"cookie")
                    for n, _ in parse_cookie(raw)),
                "rfc2231_ignored": pmeta["rfc2231_ignored"],
                "duplicate_params": pmeta["duplicates"],
                "ows_before_eq": pmeta["ows_before_eq"],
            })
            ev.update(armed)
            ev["note"] = (
                "A serialized-object header survives PHP's own RFC 1867 "
                "parameter decoding verbatim and satisfies PHP's own "
                "unserializer grammar, including the exact class-name "
                "length. PHP's file session handler rewrites a session file "
                "in place, so an interrupted update can realign these bytes "
                "as a key|value record. This records the delivery only: "
                "whether a torn write happened, and whether anything was "
                "deserialized, is not on the wire and is not inferred. "
                "stored reflects PHP's measured necessary conditions - a "
                "recognised filename parameter, and a non-file part with a "
                "non-empty value before it; the configured "
                "session.upload_progress.name is not on the wire, so it is "
                "reported rather than required. Fixed releases also default "
                "session.upload_progress.enabled to off, which the wire "
                "does not show either.")
            if cfg.log_attack_payload:
                ev["payload"] = val.decode("latin-1", "replace")[:512]
            findings.append(make_finding("HTTP-089", ev))
    return findings



# ---------------------------------------------------------------------------
# HTTP-091 / HTTP-092: the lookup-grammar walker
# ---------------------------------------------------------------------------
# Log4Shell and Text4Shell are both "a dangerous lookup reached the
# library", and in both the obfuscation is the victim library's OWN
# substitution grammar: ${${lower:j}ndi:...} is not a string to match, it is
# an expression to evaluate. So this walks the grammar instead of matching
# bytes, the same move as React2Shell's Flight decode and Spring4Shell's
# property paths. No payload content is matched: not the JNDI target, not
# the script body, not a fetched URL.
#
# Two named libraries, two profiles, one engine. This is not a general
# payload-signature engine, and it runs on fixed carriers only (headers,
# cookies, the request target and Basic credentials), never on bodies -
# bodies are decoded in unbounded application-specific ways and are where
# legitimate text quoting these strings lives.
#
# Every rule below was measured against the real engines with the dangerous
# lookups replaced by recorders, so nothing resolved or executed:
# Log4j 2.19.0 (real StrSubstitutor + Interpolator) and Commons Text 1.11.0
# (real StringSubstitutor.createInterpolator()).
#
# On the oracle versions. Maven Central is unreachable from the build
# sandbox, so the vulnerable 2.14.1 and 1.9 could not be run. Rather than
# leave that as a caveat, the engines' own sources were diffed:
#   - Commons Text: createInterpolator() is byte-identical between 1.9 and
#     1.11.0, and enableSubstitutionInVariables is an uninitialised private
#     boolean - false - in both. 1.10.0 disabled script, url and dns in the
#     DEFAULT lookup set rather than changing the grammar, and the probe
#     reinstates them as recorders. So 1.11.0 is a faithful grammar oracle.
#   - Log4j: the only grammar-relevant change from 2.14.1 to 2.19.0 is the
#     CVE-2021-45105 cycle fix - checkCyclicSubstitution (which threw)
#     became isCyclicSubstitution (which returns a boolean and resolves to
#     null), and priorVariables was extended into nested-name substitution.
#     Both bite on CYCLIC input only. Every published obfuscation is
#     acyclic, so the two versions agree on everything in scope, and
#     CVE-2021-45105 is out of scope anyway.
#
# Measured to REACH a dangerous lookup (Log4j): the plain form; ${lower:j}
# and ${upper:j} nested in the name; ${::-j} per character; ${env:UNSET:-j}
# and ${sys:UNSET:-j}; ${date:'j'} and ${date:'J'}; ${JNDI: and ${jNdI:;
# double nesting; a default holding a nested lookup; literal text plus
# nesting; ${${lower:JNDI}:; a lookup inside a default; a nested lookup
# inside the JNDI name; the dns scheme; embedded mid-string; and
# ${jndi:ldap://h/a:-x}, where the default is stripped off the end.
# Measured NOT to: $${jndi: (escaped); a space, tab or newline inside or
# before the prefix; Turkish dotted I, dotless i, or fullwidth letters;
# percent-encoded %24%7Bjndi; ${jndi:-fallback} (a default, not a lookup);
# ${requestId}; and ${::-$}{jndi:...}, whose OUTPUT holds a literal
# ${jndi:...} that Log4j never re-scans.
#
# Measured for Commons Text: plain ${script:...}, ${SCRIPT: and ${ScRiPt:,
# a base64Decoder wrap, a urlDecoder wrap, two decoder layers,
# ${url:UTF-8:...}, ${dns:address|...}, and embedded mid-string all reach a
# lookup; a nested NAME (${${::-s}cript:) does not, because substitution in
# variable names is off; nor does $${script:, a leading space,
# ${env:UNSET:-${script:...}}, double URL-encoding, or ${url:-...}.
#
# The one model that explains every measurement: a resolved value - the
# default included, when the default becomes the value - IS substituted
# again, while text that merely ends up adjacent after substitution is NOT
# re-scanned. Together with the two different variable-end rules that
# accounts for ${env:UNSET:-${script:js:1}} being inert in Commons Text:
# the variable ends at the FIRST brace, so the default is the unbalanced
# "${script:js:1" and nothing completes.
LOOKUP_OPEN = b"${"
# A sentinel for a value the walker cannot know, such as an environment
# variable or an unquoted date pattern. It carries a NUL so that it can
# never be part of a dangerous prefix, which is the whole invariant: an
# OPAQUE result must never be able to COMPLETE one. Neither library has a
# substring function, so no amount of unknown text can be cut down into
# "jndi" or "script" either.
OPAQUE_MARK = b"\x00?\x00"
LOG4J_DANGEROUS = {b"jndi": "jndi"}
CTEXT_DANGEROUS = {b"script": "script", b"url": "url", b"dns": "dns"}
# Budget caps. Hitting one emits walker_budget_exceeded and a counter,
# never a silent pass - the lesson from ldapwatch's filter-depth cap.
LOOKUP_MAX_DEPTH = 24
LOOKUP_MAX_EXPANSIONS = 512
LOOKUP_MAX_OUTPUT = 16384
LOOKUP_MIN_INTEREST = LOOKUP_OPEN      # no '${', no walk, no cost


@dataclass
class LookupProfile:
    name: str
    dangerous: Dict[bytes, str]
    nested_names: bool          # is substitution in variable names on?
    evaluable: Tuple[bytes, ...]


LOG4J_PROFILE = LookupProfile(
    "log4j", LOG4J_DANGEROUS, True, (b"lower", b"upper", b"date"))
CTEXT_PROFILE = LookupProfile(
    "commons_text", CTEXT_DANGEROUS, False,
    (b"base64decoder", b"urldecoder", b"base64encoder", b"urlencoder"))


@dataclass
class LookupWalk:
    hits: List[Dict[str, Any]] = field(default_factory=list)
    features: Set[str] = field(default_factory=set)
    # The NAMES of other lookups seen in the carrier. Names only: they show
    # what the attacker tried to read (env, sys, java, ctx), which is the
    # exfiltration half of the published chains, and a name is not a value.
    lookups_seen: Set[str] = field(default_factory=set)
    decoder_chain: List[str] = field(default_factory=list)
    expansions: int = 0
    budget_exceeded: bool = False

    def spend(self) -> bool:
        self.expansions += 1
        if self.expansions > LOOKUP_MAX_EXPANSIONS:
            self.budget_exceeded = True
            return False
        return True


def _ascii_lower(data: bytes) -> bytes:
    """Lowercase ASCII only.

    Java's Locale.ROOT folding was measured NOT to fold Turkish dotted I,
    dotless i or fullwidth letters into ASCII, so folding them here would
    invent hits the library never produces.
    """
    return bytes(c + 32 if 65 <= c <= 90 else c for c in data)


def _var_end(text: bytes, start: int, prof: LookupProfile) -> int:
    """Where the variable that opened at `start` ends.

    Log4j honours nesting, so ${${lower:j}ndi:x} ends at the LAST brace.
    Commons Text does not, because substitution in variable names is off,
    so it ends at the FIRST. Both measured.
    """
    if not prof.nested_names:
        return text.find(b"}", start)
    depth = 1
    i = start
    n = len(text)
    while i < n:
        # $${ is an escaped literal, so its brace opens nothing. Missing
        # this let a self-referential ${${::-${::-$${::-j}}}ndi:...} close
        # one brace early and fabricate a jndi hit the engine never
        # produces - caught by the differential run against real Log4j.
        if text[i:i + 3] == b"$" + LOOKUP_OPEN:
            i += 3
            continue
        if text[i:i + 2] == LOOKUP_OPEN:
            depth += 1
            i += 2
            continue
        if text[i:i + 1] == b"}":
            depth -= 1
            if depth == 0:
                return i
            i += 1
            continue
        i += 1
    return -1


def _evaluate(prefix: bytes, arg: bytes, prof: LookupProfile,
              walk: LookupWalk) -> Optional[bytes]:
    """Evaluate a deterministic lookup, or None when the result is OPAQUE."""
    if prof.name == "log4j":
        if prefix == b"lower":
            return _ascii_lower(arg)
        if prefix == b"upper":
            return bytes(c - 32 if 97 <= c <= 122 else c for c in arg)
        if prefix == b"date":
            # Only a fully quoted pattern is a known literal. Any unquoted
            # pattern letter makes the result depend on the clock, so it is
            # OPAQUE - it must not be allowed to complete a prefix.
            body = arg.strip()
            if len(body) >= 2 and body[:1] == b"'" and body[-1:] == b"'":
                inner = body[1:-1]
                if b"'" not in inner:
                    walk.features.add("date_quoted_literal")
                    return inner
            return None
        return None
    if prefix == b"base64decoder":
        try:
            walk.features.add("base64Decoder")
            walk.decoder_chain.append("base64Decoder")
            return base64.b64decode(arg + b"=" * (-len(arg) % 4),
                                    validate=False)
        except (ValueError, binascii.Error):
            return None
    if prefix == b"urldecoder":
        walk.features.add("urlDecoder")
        walk.decoder_chain.append("urlDecoder")
        return urldecode(arg)
    if prefix == b"base64encoder":
        return base64.b64encode(arg)
    if prefix == b"urlencoder":
        return arg
    return None


def _expand(text: bytes, prof: LookupProfile, walk: LookupWalk,
            depth: int) -> bytes:
    """Substitute every ${...} in `text` once, left to right.

    The output is never re-scanned, which is what both libraries were
    measured to do and is why ${::-$}{jndi:...} is inert.
    """
    if depth > LOOKUP_MAX_DEPTH:
        walk.budget_exceeded = True
        return OPAQUE_MARK
    out = bytearray()
    i = 0
    n = len(text)
    while i < n:
        if len(out) > LOOKUP_MAX_OUTPUT:
            walk.budget_exceeded = True
            break
        # the escape: $${ is a literal ${ and is not a variable
        if text[i:i + 3] == b"$" + LOOKUP_OPEN:
            walk.features.add("escaped_dollar")
            out += LOOKUP_OPEN
            i += 3
            continue
        if text[i:i + 2] != LOOKUP_OPEN:
            out += text[i:i + 1]
            i += 1
            continue
        end = _var_end(text, i + 2, prof)
        if end < 0:
            out += text[i:]
            break
        inner = text[i + 2:end]
        i = end + 1
        if not walk.spend():
            out += OPAQUE_MARK
            continue
        out += _resolve(inner, prof, walk, depth + 1)
    return bytes(out)


def _resolve(inner: bytes, prof: LookupProfile, walk: LookupWalk,
             depth: int) -> bytes:
    """Resolve one variable's contents to the bytes it contributes."""
    # Whether the ARGUMENT carried nesting has to be read off the raw text:
    # by the time the name has been resolved the nesting is gone, so
    # checking afterwards reports False for ${jndi:ldap://h/${sys:x}} and
    # loses the exfiltration half of the published chains.
    _raw_colon = inner.find(b":")
    raw_arg_nested = (_raw_colon >= 0
                      and LOOKUP_OPEN in inner[_raw_colon + 1:])
    if prof.nested_names and LOOKUP_OPEN in inner:
        walk.features.add("nested_name")
        inner = _expand(inner, prof, walk, depth)
    # Split the name from its default value exactly as the engines do. This
    # is one positional scan with two guards, both read from source after
    # the differential run against the real engines disagreed with a
    # simpler reading:
    #
    #   - the scan stops at the first '${' when substitution in variable
    #     names is off, so Commons Text hands ${dns:${::-a}ddress|h} the
    #     argument "${::-a" rather than splitting a default off it
    #     (StringSubstitutor 1.11.0 line 1491, StrSubstitutor 2.19.0 1057);
    #   - Log4j also honours a ':\-' escape, which unescapes to ':-' inside
    #     the NAME instead of starting a default, and then looks for a real
    #     ':-' after it. Commons Text has no such matcher in 1.9 or 1.11.0;
    #     Log4j has it in BOTH 2.14.1 and 2.19.0, so it is part of the
    #     vulnerable grammar and not a post-patch addition.
    name = inner
    default: Optional[bytes] = None
    n_in = len(inner)
    i = 0
    while i < n_in:
        if not prof.nested_names and inner[i:i + 2] == LOOKUP_OPEN:
            break
        if prof.nested_names and inner[i:i + 3] == b":\\-":
            walk.features.add("escaped_value_delimiter")
            head = inner[:i] + b":"
            name = head + inner[i + 2:]
            for j in range(i + 3, n_in):
                if inner[j:j + 2] == b":-":
                    name = head + inner[i + 3:j]
                    default = inner[j + 2:]
                    walk.features.add("default_value")
                    break
            break
        if inner[i:i + 2] == b":-":
            name, default = inner[:i], inner[i + 2:]
            walk.features.add("default_value")
            break
        i += 1
    colon = name.find(b":")
    if colon < 0:
        # No prefix separator at all, so this is a lookup in the default
        # map, never jndi or script. ${jndi:-fallback} lands here, which is
        # why it was measured inert.
        return _expand(default, prof, walk, depth) if default is not None \
            else OPAQUE_MARK
    prefix_raw, arg = name[:colon], name[colon + 1:]
    prefix = _ascii_lower(prefix_raw)
    if prefix != prefix_raw:
        walk.features.add("case_folded_prefix")
    if prefix not in prof.dangerous and prefix:
        walk.lookups_seen.add(prefix.decode("latin-1")[:32])
    if prefix in prof.dangerous:
        # The argument may itself hold nested lookups (measured:
        # ${jndi:${lower:L}DAP://h/a} reaches jndi with lDAP://h/a), and it
        # may be OPAQUE without suppressing the hit - the prefix is what
        # makes this dangerous, not the target.
        target = _expand(arg, prof, walk, depth) if LOOKUP_OPEN in arg else arg
        walk.hits.append({
            "lookup": prof.dangerous[prefix],
            "target_opaque": OPAQUE_MARK in target,
            "target": target.replace(OPAQUE_MARK, b"?")
                            .decode("latin-1")[:200],
            "nested_in_argument": raw_arg_nested or LOOKUP_OPEN in arg,
        })
        return OPAQUE_MARK
    if prefix in prof.evaluable:
        value = _evaluate(prefix, arg, prof, walk)
        if value is not None:
            # a resolved value IS substituted again (measured on both)
            return _expand(value, prof, walk, depth) \
                if LOOKUP_OPEN in value else value
        return default if default is not None else OPAQUE_MARK
    # Any other lookup: an unset variable falls back to its default, which
    # is what the published obfuscation relies on. Otherwise OPAQUE.
    if default is not None:
        walk.features.add("unset_lookup_default")
        return _expand(default, prof, walk, depth)
    return OPAQUE_MARK


def walk_lookups(carrier: bytes, prof: LookupProfile) -> LookupWalk:
    """Walk one carrier string under one profile."""
    walk = LookupWalk()
    if LOOKUP_MIN_INTEREST not in carrier:
        return walk                 # the cheap gate: no '${', no work
    _expand(carrier, prof, walk, 0)
    return walk



# --- the carriers (fixed decoding only) -----------------------------------
# Header values, cookies, the request target and Basic credentials. Their
# decoding is fixed, and they are where mass exploitation sprayed. Bodies
# are excluded on purpose: applications decode them in unbounded ways, and
# they are where legitimate text quoting these strings lives.
LOOKUP_CARRIER_CAP = 8192
LOOKUP_MAX_CARRIERS = 256


def lookup_carriers(msg: ParsedMessage) -> List[Tuple[str, bytes]]:
    """Every fixed-decoding carrier of one request, labelled."""
    out: List[Tuple[str, bytes]] = []

    def add(label: str, value: Optional[bytes]) -> None:
        if not value or len(out) >= LOOKUP_MAX_CARRIERS:
            return
        if LOOKUP_OPEN not in value:
            return          # the cheap gate, applied before anything else
        out.append((label, value[:LOOKUP_CARRIER_CAP]))

    for name, value in msg.headers:
        low = name.lower()
        if low == b"cookie":
            # the whole header, then each cookie value, raw and decoded
            add("header:cookie", value)
            for cname, cval in parse_cookie(value):
                tag = "cookie:" + cname.decode("latin-1")[:48]
                add(tag, cval)
                dec = urldecode(cval)
                if dec != cval:
                    add(tag + ":decoded", dec)
            continue
        if low == b"authorization":
            continue        # handled below, and never logged
        add("header:" + low.decode("latin-1")[:48], value.strip(b" \t"))

    target = msg.target or b""
    if target:
        add("target_raw", target)
        q = target.find(b"?")
        path = target[:q] if q >= 0 else target
        dec_path = urldecode(path)
        if dec_path != path:
            add("path_decoded", dec_path)
        if q >= 0:
            for pair in re.split(rb"[&;]", target[q + 1:]):
                if not pair:
                    continue
                eq = pair.find(b"=")
                pname = urldecode(pair[:eq] if eq >= 0 else pair)
                tag = "query:" + pname.decode("latin-1")[:48]
                if eq >= 0:
                    add(tag, urldecode(pair[eq + 1:]))
                else:
                    add(tag, pname)

    # Basic credentials are scanned and never logged: the carrier label
    # says only that it was the credentials, and the payload knob cannot
    # widen to them.
    auth = msg.get(b"authorization")
    if auth and auth[:6].lower() == b"basic ":
        try:
            raw = base64.b64decode(auth[6:].strip(), validate=False)
        except (ValueError, binascii.Error):
            raw = b""
        if raw and LOOKUP_OPEN in raw:
            out.append(("basic_credentials", raw[:LOOKUP_CARRIER_CAP]))
    return out


def _jndi_ioc(target: str) -> Dict[str, Any]:
    """Pull the scheme and host:port out of a JNDI target, as an IOC."""
    scheme = None
    host = None
    i = target.find("://")
    if i > 0:
        scheme = target[:i].lower()[:16]
        rest = target[i + 3:]
        cut = len(rest)
        for ch in "/?#":
            k = rest.find(ch)
            if 0 <= k < cut:
                cut = k
        host = rest[:cut][:120] or None
    elif ":" in target:
        scheme = target.split(":", 1)[0].lower()[:16]
    return {"scheme": scheme, "endpoint": host}


def _lookup_findings(code: str, prof: LookupProfile, carrier: str,
                     value: bytes, walk: LookupWalk,
                     cfg: WatchConfig, flow_id: Optional[str]
                     ) -> List[Finding]:
    low = value.lower()
    literal = any((b"${" + d) in low for d in prof.dangerous)
    out: List[Finding] = []
    for hit in walk.hits:
        ev: Dict[str, Any] = {
            "attack": "Log4Shell" if prof.name == "log4j" else "Text4Shell",
            "profile": prof.name,
            "carrier": carrier,
            "lookup": hit["lookup"],
            "obfuscated": not literal,
            "features": sorted(walk.features),
            "lookups_seen": sorted(walk.lookups_seen),
            "target_opaque": hit["target_opaque"],
            "nested_in_argument": hit["nested_in_argument"],
            "carrier_length": len(value),
            "carrier_digest": redact(value),
            "walker_budget_exceeded": walk.budget_exceeded,
            "walker_expansions": walk.expansions,
        }
        if prof.name == "log4j":
            ev.update(_jndi_ioc(hit["target"]))
            ev["severity_class"] = "high" if ev.get("scheme") == "dns" \
                else "critical"
        else:
            ev["decoder_layers"] = ">".join(walk.decoder_chain) or None
            ev["severity_class"] = {"script": "critical", "url": "high",
                                    "dns": "medium"}[hit["lookup"]]
            if hit["lookup"] == "url":
                ev.update(_jndi_ioc(hit["target"]))
            elif hit["lookup"] == "script":
                # the engine name only; a script body is never logged
                eng = hit["target"].split(":", 1)[0]
                ev["script_engine"] = eng[:32] or None
            else:
                ev["dns_query"] = hit["target"][:120]
        ev["note"] = (
            "A dangerous lookup was delivered in a field these libraries "
            "commonly interpolate. The obfuscation is the library's own "
            "lookup grammar, so this is walked rather than string-matched, "
            "and the walker is held against the real engine over a 24,000-"
            "case differential corpus. Whether THIS server logs or "
            "interpolates this field with a vulnerable library is not "
            "visible, so the finding is a delivery attempt and nothing "
            "more. No payload content is matched or logged: not the JNDI "
            "target's contents, not a script body, not a fetched URL. "
            "Log4Shell scanning has run continuously for years, so an "
            "internet-facing tap will ring on background noise.")
        # the carrier text only on the operator's explicit say-so, and
        # never for Basic credentials whatever the knob says
        if cfg.log_attack_payload and carrier != "basic_credentials":
            ev["payload"] = value.decode("latin-1", "replace")[:512]
        out.append(make_finding(code, ev, flow=flow_id))
    return out


def check_lookup_grammar_fields(carriers: Sequence[Tuple[str, bytes]],
                                cfg: WatchConfig = WATCH_DEFAULTS,
                                stats: Optional[Dict[str, int]] = None,
                                flow_id: Optional[str] = None
                                ) -> List[Finding]:
    """HTTP-091 and HTTP-092 over already-extracted carriers."""
    out: List[Finding] = []
    for carrier, value in carriers:
        for code, prof in (("HTTP-091", LOG4J_PROFILE),
                           ("HTTP-092", CTEXT_PROFILE)):
            walk = walk_lookups(value, prof)
            if walk.budget_exceeded and stats is not None:
                stats["walker_budget_exceeded"] = (
                    stats.get("walker_budget_exceeded", 0) + 1)
            if not walk.hits:
                continue
            out.extend(_lookup_findings(code, prof, carrier, value, walk,
                                        cfg, flow_id))
    return out


def check_lookup_grammar(msg: ParsedMessage,
                         cfg: WatchConfig = WATCH_DEFAULTS,
                         stats: Optional[Dict[str, int]] = None
                         ) -> List[Finding]:
    """HTTP-091 and HTTP-092 over an HTTP/1.x request."""
    return check_lookup_grammar_fields(lookup_carriers(msg), cfg, stats)


# ---------------------------------------------------------------------------
# Struts parameter-name rules: HTTP-093, HTTP-094, HTTP-095
# ---------------------------------------------------------------------------
# All three test a parameter NAME against Struts' own grammar. None of them
# looks at a value for detection, and none reintroduces a payload-signature
# engine: the question each one asks is "would Struts itself have treated
# this name as an instruction", which is answerable from the name alone.
#
# The shared carrier set is query-string names, urlencoded body names and
# multipart field names, over HTTP/1.x and h2c. Values are reported only
# where the preflight asks for them as evidence, never to decide.
#
# Servlet parameter decoding, measured against the JDK's own URLDecoder in
# both UTF-8 and ISO-8859-1:
#   - a single percent-decode, with '+' meaning space
#   - %2524%7B decodes to "%24{", NOT "${", so a double-encoded payload is
#     not an attack Struts would see, and must not fire
#   - a MALFORMED escape (%ZZ, or a trailing %) makes URLDecoder throw
#     IllegalArgumentException. The container then never hands Struts a
#     parameter at all, so there is nothing to fire on. That is a real
#     narrowing and it is enforced below rather than assumed.
#   - the two charsets differ only for non-ASCII bytes, and every token
#     these rules key on is ASCII, so the charset cannot change a verdict
STRUTS_PCT = re.compile(rb"%([0-9A-Fa-f]{2})")


def servlet_decode(name: bytes) -> Optional[bytes]:
    """Decode a parameter name the way a servlet container does.

    Returns None when the container would have thrown instead, which is
    what the JDK's URLDecoder was measured to do on a malformed escape.
    None means "there is no such parameter", not "no match".
    """
    out = bytearray()
    i = 0
    n = len(name)
    while i < n:
        c = name[i:i + 1]
        if c == b"+":
            out += b" "
            i += 1
            continue
        if c == b"%":
            m = STRUTS_PCT.match(name, i)
            if not m:
                return None          # URLDecoder raises here
            out.append(int(m.group(1), 16))
            i = m.end()
            continue
        out += c
        i += 1
    return bytes(out)


# --- Commons FileUpload's Content-Disposition reading ---------------------
# Measured against the real jar (commons-fileupload 1.5 with commons-io,
# parsed offline through RequestContext, no server and no network). This is
# NOT the same as php_disposition_params, and reusing that one would be
# wrong in both directions. Where they differ:
#
#   - a single quote does NOT quote. name='Upload' yields the six-character
#     value 'Upload' with the quotes still on it; PHP strips them.
#   - OWS before '=' IS accepted. name ="Upload" yields Upload; PHP does
#     not see the parameter at all.
#   - name*= with no plain name drops the PART ENTIRELY: the jar returns no
#     item for it, rather than an item with a decoded name.
#
# Where they agree: the last duplicate wins, obs-folded headers are joined,
# parameter names fold case, filename* is ignored, a quoted ';' stays in
# the value, and a backslash escapes the next character.
_FU_PCT_UNUSED = None


def fileupload_disposition_params(value: bytes
                                  ) -> Optional[Dict[bytes, bytes]]:
    """Content-Disposition parameters as Commons FileUpload reads them.

    Returns None when the jar would drop the part, which it was measured to
    do when the only name parameter is an RFC 2231 name*= form.
    """
    out: Dict[bytes, bytes] = {}
    if not value:
        return out
    i = value.find(b";")
    rest = value[i + 1:] if i >= 0 else b""
    pos = 0
    n = len(rest)
    saw_name_star = False
    while pos < n:
        while pos < n and rest[pos:pos + 1] in (b" ", b"\t"):
            pos += 1
        eq = rest.find(b"=", pos)
        if eq < 0:
            break
        # OWS before '=' is accepted, so the name is simply trimmed
        name = rest[pos:eq].strip(b" \t").lower()
        pos = eq + 1
        while pos < n and rest[pos:pos + 1] in (b" ", b"\t"):
            pos += 1
        if rest[pos:pos + 1] == b'"':
            # Measured against the jar, and it is NOT an unescaping parser.
            # It captures the raw token WITH its quotes, honouring a
            # backslash only so that the next character cannot close the
            # string, and then strips one leading and one trailing quote.
            # That single model explains both measurements that a simple
            # unescaper gets wrong:
            #     name="Up\"load"   ->  Up\"load     (backslash retained)
            #     name="Upload\"    ->  Upload\      (quote consumed by
            #                                          the trailing strip)
            # PHP's parser unescapes instead, so reusing it would change the
            # base name a file part contributes, and with it the property
            # comparison this rule turns on.
            tok = bytearray(b'"')
            pos += 1
            while pos < n:
                ch = rest[pos:pos + 1]
                if ch == b"\\" and pos + 1 < n:
                    tok += rest[pos:pos + 2]
                    pos += 2
                    continue
                tok += ch
                pos += 1
                if ch == b'"':
                    break
            raw_tok = bytes(tok)
            if raw_tok[:1] == b'"':
                raw_tok = raw_tok[1:]
            if raw_tok[-1:] == b'"':
                raw_tok = raw_tok[:-1]
            val = raw_tok
        else:
            # a bare value ends at the next ';'. A single quote is NOT a
            # quoting character here, unlike PHP's parser.
            end = rest.find(b";", pos)
            if end < 0:
                end = n
            val = rest[pos:end].strip(b" \t")
            pos = end
        if name.endswith(b"*"):
            saw_name_star = saw_name_star or name == b"name*"
        elif name:
            out[name] = val          # the LAST duplicate wins
        semi = rest.find(b";", pos)
        pos = n if semi < 0 else semi + 1
    if b"name" not in out and saw_name_star:
        return None                  # the jar drops the part
    return out


def fileupload_part_names(parts: Sequence[MultipartPart]
                          ) -> Tuple[List[bytes], List[Tuple[int, bytes]]]:
    """Split parts the way FileUpload does, into file parts and fields.

    A part counts as a FILE part when a filename parameter is present, even
    when it is empty: filename="" was measured to still yield
    isFormField()==false. A part with no filename parameter is a form
    field, so it can only ever be an overriding parameter.
    """
    files: List[bytes] = []
    fields: List[Tuple[int, bytes]] = []
    for p in parts:
        disp = None
        for hname, hval in p.headers:
            if hname == b"content-disposition":
                disp = hval
                break
        if disp is None:
            continue
        params = fileupload_disposition_params(disp)
        if params is None:
            continue                 # the jar dropped this part
        name = params.get(b"name")
        if name is None:
            continue
        if b"filename" in params:
            files.append(name)
        else:
            fields.append((p.index, name))
    return files, fields


# ---------------------------------------------------------------------------
# HTTP-093: Struts file-upload parameter override (S2-066 / S2-067)
# ---------------------------------------------------------------------------
# FileUploadInterceptor turns a file part named F into three properties - F,
# F+"ContentType" and F+"FileName" - and sets them on the action. The
# exploit has to send a SECOND parameter that overwrites one of them, and a
# legitimate client never sends those properties at all, because the server
# is what sets them. That is the whole rule, and it is why no payload
# signature is needed.
#
# The attacker can vary exactly two things, and both are covered:
#   - casing, which is S2-066: uploadFileName against a part named Upload
#   - an OGNL path prefix, which is S2-067: top.UploadFileName, or any
#     x.y. or [n]. prefix
STRUTS_UPLOAD_SUFFIXES = (b"filename", b"contenttype")
_STRUTS_INDEX = re.compile(rb"\[[0-9]{1,9}\]$")
STRUTS_JSP_SUFFIXES = (b".jsp", b".jspx", b".jspf")


def struts_param_leaf(name: bytes) -> bytes:
    """The leaf OGNL segment of a parameter name.

    Strips a trailing [n] index and takes the segment after the last dot,
    which is what makes top.UploadFileName and [0].UploadFileName the same
    property as UploadFileName.
    """
    leaf = _STRUTS_INDEX.sub(b"", name)
    dot = leaf.rfind(b".")
    if dot >= 0:
        leaf = leaf[dot + 1:]
    return _STRUTS_INDEX.sub(b"", leaf)


def struts_upload_override(file_names: Sequence[bytes],
                           param: bytes) -> Optional[Dict[str, Any]]:
    """Does `param` overwrite a property Struts sets for a file part?"""
    leaf = struts_param_leaf(param).lower()
    if not leaf:
        return None
    for f in file_names:
        base = struts_param_leaf(f).lower()
        if not base:
            continue
        for suffix in STRUTS_UPLOAD_SUFFIXES:
            if leaf == base + suffix:
                return {
                    "file_field": f.decode("latin-1")[:120],
                    "overridden_property": (base + suffix).decode("latin-1")[:160],
                    "property_kind": ("FileName" if suffix == b"filename"
                                      else "ContentType"),
                    # an OGNL path prefix (S2-067) versus a plain case
                    # variant (S2-066): the two things an attacker can vary
                    "prefixed": param != struts_param_leaf(param),
                    "case_variant": (struts_param_leaf(param)[:len(base)]
                                     != struts_param_leaf(f)),
                }
    return None


def struts_override_escalation(value: Optional[bytes]) -> Dict[str, Any]:
    """Traversal or a JSP target raises severity. Detection never depends
    on it: the override alone is the attack."""
    v = value or b""
    low = v.lower()
    absolute = bool(v[:1] == b"/" or re.match(rb"^[A-Za-z]:[\\/]", v))
    return {
        "traversal": b"../" in v or b"..\\" in v,
        "absolute_path": absolute,
        "jsp_target": low.endswith(STRUTS_JSP_SUFFIXES),
    }



# ---------------------------------------------------------------------------
# HTTP-094: Struts navigation-prefix OGNL (S2-016)
# ---------------------------------------------------------------------------
# DefaultActionMapper treats a parameter name beginning action:, redirect:
# or redirectAction: as a navigation instruction, matching those prefixes as
# CASE-SENSITIVE text, and puts the remainder through variable translation,
# which evaluates ${...} and %{...}.
#
# Legitimate traffic really does use these prefixes: Struts submit tags
# generate action:foo, and older applications used redirect:/path. Neither
# ever contains ${ or %{, which is what makes this separable.
STRUTS_NAV_PREFIXES = (b"redirectAction:", b"redirect:", b"action:")
STRUTS_OGNL_OPENERS = (b"${", b"%{")
# These show an attempt to run code rather than to probe for the flaw.
STRUTS_CODE_MARKERS = (b"#", b"@", b"(")


def struts_nav_verdict(name: bytes) -> Optional[Dict[str, Any]]:
    """One decoded parameter name, judged as DefaultActionMapper would."""
    for prefix in STRUTS_NAV_PREFIXES:
        if not name.startswith(prefix):
            continue                 # case-sensitive, as Struts matches it
        rest = name[len(prefix):]
        opener = next((o for o in STRUTS_OGNL_OPENERS if o in rest), None)
        if opener is None:
            return None              # action:foo and redirect:/path are real
        markers = sorted({bytes([c]).decode("latin-1")
                          for c in rest if c in b"#@("})
        return {
            "prefix": prefix.decode("ascii"),
            "opener": opener.decode("ascii"),
            "code_markers": markers,
            "severity_class": "critical" if markers else "high",
        }
    return None


# ---------------------------------------------------------------------------
# HTTP-095: Struts DMI method: OGNL (S2-032)
# ---------------------------------------------------------------------------
# With Dynamic Method Invocation enabled, a parameter name beginning
# method: names the method to call, and vulnerable versions evaluated the
# remainder as OGNL. A legitimate DMI button always puts a Java method name
# there. Running code needs #, @ or ( - and none of those can appear in a
# Java identifier. So the grammar does the work: a remainder that is not a
# valid Java identifier is either an attack or a broken client.
#
# The predicate has to be JAVA's, not Python's. Python's str.isidentifier()
# disagrees in both directions: Java accepts '$' as a start where Python
# does not, and accepts U+200B ZERO WIDTH SPACE as a PART where Python does
# not. So Java's documented rules are implemented here and held against the
# JDK's own Character methods in the cross-check tier.
#
# Measured over all 1,112,064 scalar code points against JDK 21: agreement
# everywhere except 622 points in CJK Extension I (U+2EBF0-U+2EE5D), which
# Unicode 15.1 added and Java 21's tables do not carry. Every one of those
# is Python-MORE-permissive, so it yields FEWER findings, and none of them
# is a character an OGNL payload needs. The skew is therefore in the
# false-positive-safe direction by construction, and the cross-check tier
# asserts that rather than asserting an exact match that a Unicode bump
# would break.
STRUTS_DMI_PREFIX = b"method:"
_JAVA_ID_LETTER = frozenset({"Lu", "Ll", "Lt", "Lm", "Lo"})


def _java_ignorable(cp: int) -> bool:
    """Character.isIdentifierIgnorable: ISO control characters that are not
    whitespace, plus the FORMAT category."""
    if 0x00 <= cp <= 0x08 or 0x0E <= cp <= 0x1B or 0x7F <= cp <= 0x9F:
        return True
    return unicodedata.category(chr(cp)) == "Cf"


def java_identifier_start(cp: int) -> bool:
    cat = unicodedata.category(chr(cp))
    return cat in _JAVA_ID_LETTER or cat in ("Nl", "Sc", "Pc")


def java_identifier_part(cp: int) -> bool:
    cat = unicodedata.category(chr(cp))
    return (cat in _JAVA_ID_LETTER
            or cat in ("Nl", "Nd", "Mc", "Mn", "Sc", "Pc")
            or _java_ignorable(cp))


def is_java_identifier(text: str) -> bool:
    """Java's own identifier test, over CODE POINTS.

    Code points, not UTF-16 units: an astral letter such as U+1D49C is a
    valid Java identifier start, and iterating UTF-16 surrogates would
    reject it.
    """
    if not text:
        return False
    if not java_identifier_start(ord(text[0])):
        return False
    return all(java_identifier_part(ord(ch)) for ch in text[1:])


def struts_dmi_verdict(name: bytes) -> Optional[Dict[str, Any]]:
    """One decoded parameter name, judged against Java's grammar."""
    if not name.startswith(STRUTS_DMI_PREFIX):
        return None                  # case-sensitive, as Struts matches it
    rest = name[len(STRUTS_DMI_PREFIX):]
    try:
        text = rest.decode("utf-8")
    except UnicodeDecodeError:
        # Not decodable as UTF-8, so it cannot be a Java identifier either.
        # Reported as undecodable rather than silently treated as an attack.
        return {"remainder_length": len(rest), "undecodable": True,
                "code_markers": sorted({bytes([c]).decode("latin-1")
                                        for c in rest if c in b"#@("}),
                "member_access": b"#_memberAccess" in rest,
                "severity_class": "high"}
    if is_java_identifier(text):
        return None                  # method:save, method:$init, method:déjà
    markers = sorted({ch for ch in text if ch in "#@("})
    return {
        "remainder_length": len(rest),
        "undecodable": False,
        "code_markers": markers,
        "member_access": "#_memberAccess" in text,
        "empty_remainder": not text,
        "severity_class": "critical" if (markers or "#_memberAccess" in text)
                          else "high",
    }


# --- the shared carrier set for all three Struts rules -------------------
STRUTS_MAX_PARAMS = 512


def struts_param_names(target: bytes, body: bytes, body_ctype: bytes,
                       parts: Sequence[MultipartPart]
                       ) -> List[Tuple[str, bytes, Optional[bytes]]]:
    """Every parameter NAME Struts could see, with its carrier and value.

    The value rides along only as evidence for HTTP-093's escalation; no
    rule uses it to decide. Bodies are read for names only.
    """
    out: List[Tuple[str, bytes, Optional[bytes]]] = []

    def add_pairs(label: str, blob: bytes) -> None:
        for pair in re.split(rb"[&;]", blob):
            if not pair or len(out) >= STRUTS_MAX_PARAMS:
                continue
            eq = pair.find(b"=")
            raw_name = pair[:eq] if eq >= 0 else pair
            name = servlet_decode(raw_name)
            if name is None:
                continue        # the container would have thrown
            value = servlet_decode(pair[eq + 1:]) if eq >= 0 else None
            out.append((label, name, value))

    q = target.find(b"?")
    if q >= 0:
        add_pairs("query", target[q + 1:])
    if body and body_ctype == b"application/x-www-form-urlencoded":
        add_pairs("body_urlencoded", body)
    for _, name in parts:
        if len(out) >= STRUTS_MAX_PARAMS:
            break
        out.append(("multipart_field", name, None))
    return out


def check_struts_param_rules(msg: ParsedMessage, body: bytes,
                             cfg: WatchConfig = WATCH_DEFAULTS,
                             stats: Optional[Dict[str, int]] = None,
                             flow_id: Optional[str] = None,
                             parts: Optional[Sequence[MultipartPart]] = None,
                             body_ctype: bytes = b"") -> List[Finding]:
    """HTTP-093, HTTP-094 and HTTP-095 over one request."""
    findings: List[Finding] = []
    file_names: List[bytes] = []
    fields: List[Tuple[int, bytes]] = []
    if parts:
        file_names, fields = fileupload_part_names(parts)
    # multipart field values, for HTTP-093's escalation evidence only
    field_values: Dict[bytes, bytes] = {}
    if parts:
        for p in parts:
            for _, nm in fields:
                pass
        by_index = {p.index: p for p in parts}
        for idx, nm in fields:
            part = by_index.get(idx)
            if part is not None:
                field_values[nm] = part.content[:512]

    names = struts_param_names(msg.target or b"", body, body_ctype, fields)
    method = (msg.method or b"").decode("latin-1")
    target_path = (msg.target or b"").split(b"?")[0].decode("latin-1")[:200]

    for carrier, name, value in names:
        if carrier == "multipart_field" and value is None:
            value = field_values.get(name)
        # --- HTTP-093 ------------------------------------------------
        if file_names:
            hit = struts_upload_override(file_names, name)
            if hit is not None:
                esc = struts_override_escalation(value)
                ev = dict(hit)
                ev.update(esc)
                ev.update({
                    "attack": "Struts S2-066/S2-067",
                    "carrier": carrier,
                    "param": name.decode("latin-1")[:200],
                    "method": method,
                    "target": target_path,
                    "file_fields": [f.decode("latin-1")[:120]
                                    for f in file_names[:8]],
                    "value_length": len(value) if value is not None else None,
                    "value_digest": redact(value) if value else None,
                    "severity_class": (
                        "critical" if (esc["traversal"] or esc["jsp_target"]
                                       or esc["absolute_path"]) else "high"),
                    "note": "FileUploadInterceptor sets the properties F, "
                            "F+ContentType and F+FileName itself from a file "
                            "part named F, so a client has no reason to send "
                            "one of them. This parameter overwrites one, "
                            "which is the whole of S2-066 and S2-067; the "
                            "comparison folds case and strips an OGNL path "
                            "prefix or [n] index, which are the only two "
                            "things the attacker can vary. Traversal or a "
                            "JSP target only raises severity - detection "
                            "does not depend on either. Whether this server "
                            "still uses the old interceptor is not on the "
                            "wire, and 6.4.0 alone does not settle it, so "
                            "this records an attempt.",
                })
                if cfg.log_attack_payload and value:
                    ev["payload"] = value.decode("latin-1", "replace")[:512]
                findings.append(make_finding("HTTP-093", ev, flow=flow_id))
        # --- HTTP-094 ------------------------------------------------
        nav = struts_nav_verdict(name)
        if nav is not None:
            ev = dict(nav)
            ev.update({
                "attack": "Struts S2-016",
                "carrier": carrier,
                "param": name.decode("latin-1")[:200],
                "method": method,
                "target": target_path,
                "param_length": len(name),
                "param_digest": redact(name),
                "note": "DefaultActionMapper reads a parameter name "
                        "beginning action:, redirect: or redirectAction: as "
                        "a navigation instruction and puts the remainder "
                        "through variable translation, which evaluates "
                        "${...} and %{...}. Struts matches those prefixes "
                        "case-sensitively, so this does too. The legitimate "
                        "forms this rule has to live beside - action:foo "
                        "from a Struts submit tag, redirect:/path from an "
                        "older application - never contain an OGNL opener. "
                        "The name is the attack, so no value is inspected. "
                        "An attempt: whether this server is vulnerable is "
                        "not visible.",
            })
            if cfg.log_attack_payload:
                ev["payload"] = name.decode("latin-1", "replace")[:512]
            findings.append(make_finding("HTTP-094", ev, flow=flow_id))
        # --- HTTP-095 ------------------------------------------------
        dmi = struts_dmi_verdict(name)
        if dmi is not None:
            ev = dict(dmi)
            ev.update({
                "attack": "Struts S2-032",
                "carrier": carrier,
                "param": name.decode("latin-1")[:200],
                "method": method,
                "target": target_path,
                "param_length": len(name),
                "param_digest": redact(name),
                "note": "With Dynamic Method Invocation enabled a parameter "
                        "name beginning method: names the method to call, "
                        "and the remainder was evaluated as OGNL. The "
                        "remainder here is not a valid Java identifier, so "
                        "it is not a method name: running code needs #, @ "
                        "or (, and none of those can appear in an "
                        "identifier. The predicate is Java's own, held "
                        "against the JDK's Character methods rather than "
                        "Python's str.isidentifier(), which disagrees in "
                        "both directions. Whether DMI is enabled is not on "
                        "the wire, so this is attack detection only.",
            })
            if cfg.log_attack_payload:
                ev["payload"] = name.decode("latin-1", "replace")[:512]
            findings.append(make_finding("HTTP-095", ev, flow=flow_id))
    return findings


# ---------------------------------------------------------------------------
# HTTP-096: Rack::MethodOverride _method grammar (Ruby2Shell, CVE-2026-132825)
# ---------------------------------------------------------------------------
# Ruby before 3.3.14 / 3.4.13 / 4.0.10 writes one byte past a buffer when it
# upcases a string tagged with a single-byte legacy encoding in which the
# case conversion GROWS. In a stock Rails or classic Sinatra app the only
# pre-auth route to that conversion is Rack::MethodOverride, whose source
# (measured, rack 2.2.7) settles the rule's gates rather than leaving them
# to inference:
#
#     ALLOWED_METHODS = %w[POST]          -> POST only
#     METHOD_OVERRIDE_PARAM_KEY = "_method"
#     method_override_param(req) -> req.POST[...]   -> body only, never the
#                                                      query string
#     method.to_s.upcase  THEN  HTTP_METHODS.include?(method)
#
# The conversion runs BEFORE the allowlist check, so the allowlist is no
# protection and the rule must not expect the value to resemble a method.
#
# The rule is a grammar test, not a payload hunt: a legitimate _method is an
# RFC 9110 5.6.2 method token and nothing else, so any byte outside tchar
# means the field cannot be a method name.

RACK_METHOD_OVERRIDE_FIELD = b"_method"

# RFC 9110 5.6.2 tchar. Deliberately the full token set and not just ASCII
# letters: real method names outside Rack's own nine-entry list exist
# (M-SEARCH, PROPFIND, X-MS-ENUMATTS), and narrowing this to letters would
# make a legitimate extension method fire.
METHOD_TCHAR = frozenset(
    b"!#$%&'*+-.^_|~`"
    b"0123456789"
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    b"abcdefghijklmnopqrstuvwxyz"
)

# The byte whose case conversion grows. Measured over all 64 encodings ruby
# 3.3.6 offers: in every one of the 14 encodings below 0xDF is the ONLY byte
# whose upcase grows, so keying escalation on it is complete rather than a
# signature that a different byte could evade.
RUBY_GROWING_BYTE = 0xDF

# The encodings in which upcase(0xDF) grows, measured rather than taken from
# the advisory's "ISO-8859-x and Windows-125x". That generic reading is
# over-broad: in ISO-8859-5/6/7/8/11 and Windows-1251/1253/1255/1256/1258
# the byte 0xDF is not sharp s and the conversion is flat, so escalating on
# them would be a false positive. Labels are every alias Ruby's
# Encoding.find accepts for these 14, matched case-insensitively.
RUBY_GROWING_ENCODINGS: Dict[bytes, bytes] = {}
for _n in (1, 2, 3, 4, 9, 10, 13, 14, 15, 16):
    _canon = b"ISO-8859-%d" % _n
    RUBY_GROWING_ENCODINGS[b"iso-8859-%d" % _n] = _canon
    RUBY_GROWING_ENCODINGS[b"iso8859-%d" % _n] = _canon
for _n in (1250, 1252, 1254, 1257):
    _canon = b"Windows-%d" % _n
    RUBY_GROWING_ENCODINGS[b"windows-%d" % _n] = _canon
    RUBY_GROWING_ENCODINGS[b"cp%d" % _n] = _canon
del _n, _canon

# Rack tags a part's body with a declared charset only when the part's media
# type is EXACTLY this, compared case-sensitively (rack 2.2.7
# tag_multipart_encoding: `if TEXT_PLAIN == type_subtype`). Measured:
# "TEXT/PLAIN" and "Text/Plain" are NOT tagged and fall back to UTF-8, so
# folding case here would escalate where Rack does not.
RACK_TAGGED_MEDIA_TYPE = b"text/plain"


def rack_part_encoding(part: MultipartPart) -> Optional[bytes]:
    """The legacy encoding Rack would tag this part's body with, or None.

    Mirrors rack 2.2.7 Multipart::Parser#tag_multipart_encoding, which was
    measured rather than inferred. Each condition below is one Rack
    behaviour that the module's own generic Content-Type parser would have
    got wrong, and every one of them is a false-positive route:

      * a part carrying a filename is never tagged - Rack returns before the
        charset branch, and req.POST then yields a Hash whose inspect gets
        upcased, so no legacy conversion can happen;
      * the media type must be exactly "text/plain", compared
        CASE-SENSITIVELY. "TEXT/PLAIN" and "Text/Plain" measured as UTF-8;
      * the parameter name must be exactly "charset", also CASE-SENSITIVE.
        "CHARSET=" and "Charset=" measured as UTF-8;
      * the value may be quoted and may carry OWS, both stripped, and the
        last charset parameter wins;
      * a label Ruby cannot resolve ("ISO-8859-1extra", an empty value)
        raises out of the parser, so the request 500s and never reaches the
        application. Treating it as untagged is therefore right as well as
        safe.

    The raw part header is re-read here on purpose: parse_content_type folds
    the media type to lower case, which would escalate a "TEXT/PLAIN" part
    that Rack leaves as UTF-8.

    Returns a canonical name only for the 14 encodings whose upcase of 0xDF
    grows; everything else cannot reach the overflow.
    """
    if part.filename is not None:
        return None
    raw: Optional[bytes] = None
    for hname, hval in part.headers:
        if hname == b"content-type":
            raw = hval
    if raw is None:
        return None
    pieces = raw.split(b";")
    if pieces[0].strip(b" \t") != RACK_TAGGED_MEDIA_TYPE:
        return None
    found: Optional[bytes] = None
    for param in pieces[1:]:
        eq = param.find(b"=")
        if eq < 0:
            # Rack calls strip! on a nil value here and raises, so the
            # request never reaches the application.
            return None
        key = param[:eq].strip(b" \t")
        if key != b"charset":
            continue
        val = param[eq + 1:].strip(b" \t")
        if len(val) >= 2 and val.startswith(b'"') and val.endswith(b'"'):
            val = val[1:-1]
        found = val
    if not found:
        return None
    return RUBY_GROWING_ENCODINGS.get(found.lower())


def method_token_violations(value: bytes) -> List[int]:
    """Byte values in `value` that no RFC 9110 method token may contain."""
    return sorted({b for b in value if b not in METHOD_TCHAR})


def rack_method_override_values(
        body: bytes, body_ctype: bytes,
        parts: Optional[Sequence[MultipartPart]],
) -> List[Tuple[str, bytes, Optional[bytes], Optional[bytes]]]:
    """Every _method value Rack::MethodOverride would read, last-wins.

    Returns (carrier, value, declared_charset, growing_encoding) tuples. The
    query string is absent by construction: method_override_param reads
    req.POST, which measured as body-only. The X-HTTP-Method-Override header
    is absent too - it is a real fallback carrier in Rack's source, but
    header strings were measured to arrive as ASCII-8BIT, where upcase is
    flat (4->4 bytes), so the conversion cannot grow. Forcing that same
    header to ISO-8859-1 made it grow 4->5, which is what proves the binary
    tagging is the whole of the protection.
    """
    out: List[Tuple[str, bytes, Optional[bytes], Optional[bytes]]] = []
    ctype, cparams = parse_content_type(body_ctype)
    ctype = ctype.strip(b" \t").lower()
    if parts:
        chosen: Optional[MultipartPart] = None
        for part in parts:
            if part.name == RACK_METHOD_OVERRIDE_FIELD:
                chosen = part          # duplicates: measured last-wins
        if chosen is not None and chosen.filename is None:
            out.append(("multipart_field", chosen.content,
                        chosen.charset, rack_part_encoding(chosen)))
    elif ctype == b"application/x-www-form-urlencoded" and body:
        value: Optional[bytes] = None
        for pair in body.split(b"&"):
            if not pair:
                continue
            eq = pair.find(b"=")
            name = urldecode(pair[:eq] if eq >= 0 else pair)
            if name == RACK_METHOD_OVERRIDE_FIELD:
                value = urldecode(pair[eq + 1:]) if eq >= 0 else b""
        if value is not None:
            # Never legacy-tagged: a charset on the request Content-Type was
            # measured NOT to reach a urlencoded value, which arrives UTF-8
            # either way. So this carrier can only ever reach the base tier.
            out.append(("urlencoded", value,
                        cparams.get(b"charset"), None))
    return out


def check_rack_method_override(
        msg: ParsedMessage, body: bytes,
        cfg: WatchConfig = WATCH_DEFAULTS,
        stats: Optional[Dict[str, int]] = None,
        flow_id: Optional[str] = None,
        parts: Optional[Sequence[MultipartPart]] = None,
        body_ctype: bytes = b"") -> List[Finding]:
    """HTTP-096 over one request."""
    findings: List[Finding] = []
    if (msg.method or b"") != b"POST":
        # ALLOWED_METHODS is %w[POST]; every other method skips the
        # middleware entirely, so a bad _method elsewhere is inert.
        return findings
    # The raw header, not the media type dispatch already split off: the
    # charset parameter is reported as evidence and would otherwise be lost.
    raw_ctype = msg.get(b"content-type") or body_ctype
    for carrier, value, declared, growing in rack_method_override_values(
            body, raw_ctype, parts):
        bad = method_token_violations(value)
        if not bad:
            continue
        df_count = value.count(bytes((RUBY_GROWING_BYTE,)))
        escalated = growing is not None and df_count > 0
        ev = {
            "attack": "Ruby2Shell",
            "carrier": carrier,
            "field": RACK_METHOD_OVERRIDE_FIELD.decode("ascii"),
            "method": (msg.method or b"").decode("latin-1"),
            "target": (msg.target or b"").split(b"?")[0]
                      .decode("latin-1")[:200],
            "declared_charset": (declared.decode("latin-1", "replace")[:40]
                                 if declared else None),
            "tagged_encoding": (growing.decode("ascii")
                                if growing else None),
            "growing_byte_count": df_count,
            "non_token_bytes": ["0x%02X" % b for b in bad[:8]],
            "value_length": len(value),
            "value_digest": redact(value),
            "severity_class": "critical" if escalated else "medium",
            "note": "Rack::MethodOverride upcases the _method form field "
                    "before testing it against its own nine-entry method "
                    "list, so the conversion runs whatever the value is. A "
                    "legitimate _method is an RFC 9110 method token; this "
                    "one is not, so it cannot be a method name. "
                    + ("The part is tagged with a legacy single-byte "
                       "encoding whose upcase of 0xDF grows by one byte "
                       "each time, which is the overflow. The published "
                       "overflow point is 21 of them, but the escalation "
                       "does not depend on that count."
                       if escalated else
                       "No growing legacy encoding is in play - the value "
                       "arrives UTF-8, where upcase of a lone 0xDF raises "
                       "ArgumentError and the conversion never runs - so "
                       "this is a malformed field, not a near miss of the "
                       "overflow.")
                    + " Whether this server runs an affected Ruby is not "
                      "on the wire: patched and unpatched builds answer "
                      "identically, so this is an attempt.",
        }
        if cfg.log_attack_payload:
            ev["payload"] = value.decode("latin-1", "replace")[:512]
        if stats is not None and escalated:
            stats["ruby2shell_growing_encoding"] = (
                stats.get("ruby2shell_growing_encoding", 0) + 1)
        findings.append(make_finding(
            "HTTP-096", ev,
            severity=CRITICAL if escalated else WARN, flow=flow_id))
    return findings


# ---------------------------------------------------------------------------
# HTTP-097 / HTTP-098: inbound SOAP Fault and DOCTYPE (Axis 1.x,
# CVE-2026-90436)
# ---------------------------------------------------------------------------
# Apache Axis 1.x deserializes an INBOUND SOAP Fault. The vendor's own fix
# commit (41f3b4e8, "Prevent arbitrary class instantiation from SOAP fault
# exceptionName") states the mechanism: a <Fault> whose <detail> carries an
# <exceptionName> made the fault deserializer load the named class and
# invoke its constructor "before any type check", and it is reachable
# pre-authentication "because the engine force-parses the request body
# during service dispatch". The fix gates the load on AxisFault
# assignability, so the rule is that patch check inverted: a Fault arriving
# in a REQUEST, carrying an exceptionName, in the position Axis reads.
#
# Faults travel server -> client. A Fault in a request is the protocol
# running backwards, which is what makes this detectable without a payload
# signature: the class name inside is the attacker's choice and is never
# keyed on.
#
# Every structural condition below was measured against the real Axis 1.4
# jar with a recording class loader (oracles/AxisFaultOracle.java), and
# several of them contradict the obvious reading:
#
#   exceptionName  local name only, ANY namespace, case-sensitive, and a
#                  DIRECT child of detail. Keying on a namespace or a prefix
#                  would be an evasion route; folding case would be a false
#                  positive. Nesting it deeper does not reach the loader.
#   detail         SOAP 1.1: local name "detail", any namespace, lower case.
#                  SOAP 1.2: the exact QName {SOAP12}Detail. Measured:
#                  "Detail" unqualified and "env:detail" both fail to reach.
#                  A direct child of Fault.
#   Fault          the exact QName {SOAP11}Fault or {SOAP12}Fault, a direct
#                  child of Body. A bare <Fault>, a foreign-namespace Fault
#                  and a lower-case <fault> were all measured not to reach.
#   multiRef/href  NOT followed. Axis was measured not to resolve an
#                  href="#id0" indirection on exceptionName, so the rule
#                  does not chase references either.
#   header Faults  NOT honoured, so only Body is considered.
#   CDATA and &#46; DO resolve into the class name, so the scanner resolves
#                  character references and CDATA - neither of which
#                  involves a DTD - while general entity expansion stays
#                  off entirely.
#
# The XML scanner below is hand-rolled rather than taken from a library.
# That is the whole of the passive guarantee: there is no entity resolver to
# misconfigure, no DTD fetch to disable and no parser flag whose default can
# change under the module. It never expands a general entity and never
# dereferences a SYSTEM or PUBLIC identifier.

SOAP11_NS = b"http://schemas.xmlsoap.org/soap/envelope/"
SOAP12_NS = b"http://www.w3.org/2003/05/soap-envelope"
SOAP_NAMESPACES = {SOAP11_NS: "1.1", SOAP12_NS: "1.2"}

# Content types that carry a SOAP envelope. Axis is mounted at different
# paths in different products, so neither rule gates on path or port.
SOAP_MEDIA_TYPES = frozenset((b"text/xml", b"application/soap+xml"))

XML_SCAN_MAX_BYTES = 4 * 1024 * 1024
XML_SCAN_MAX_DEPTH = 96
XML_SCAN_MAX_ELEMENTS = 50000


@dataclass
class XmlDoctype:
    """A document type declaration, recorded and never acted on."""
    name: bytes = b""
    external_kind: Optional[bytes] = None      # b"SYSTEM" or b"PUBLIC"
    public_id: Optional[bytes] = None
    system_id: Optional[bytes] = None
    declares_entity: bool = False
    declares_parameter_entity: bool = False
    declares_external_entity: bool = False
    declares_element_or_attlist: bool = False
    internal_subset_bytes: int = 0


def xml_detect_encoding(data: bytes,
                        declared: Optional[bytes] = None,
                        ) -> Tuple[str, Optional[bytes], int]:
    """Pick the codec an XML processor would, and report the BOM length.

    Order follows XML 1.0 appendix F, which is what Axis was measured to
    follow: a BOM wins, then a BOM-less UTF-16/32 byte pattern, then the XML
    declaration's own encoding, then the transport's charset, then UTF-8.
    Ignoring the BOM makes a UTF-16 body invisible, which is why the bite
    tier mutates exactly this function.
    """
    boms = (
        (b"\x00\x00\xfe\xff", "utf-32-be"), (b"\xff\xfe\x00\x00", "utf-32-le"),
        (b"\xef\xbb\xbf", "utf-8"),
        (b"\xfe\xff", "utf-16-be"), (b"\xff\xfe", "utf-16-le"),
    )
    for marker, codec in boms:
        if data.startswith(marker):
            return codec, marker, len(marker)
    head = data[:4]
    if head.startswith(b"\x00\x00\x00<"):
        return "utf-32-be", None, 0
    if head.startswith(b"<\x00\x00\x00"):
        return "utf-32-le", None, 0
    if head.startswith(b"\x00<\x00"):
        return "utf-16-be", None, 0
    if head.startswith(b"<\x00?") or head.startswith(b"<\x00"):
        return "utf-16-le", None, 0
    decl = data[:256]
    m = re.search(rb"""<\?xml[^>]*?encoding\s*=\s*["']([A-Za-z0-9._\-]+)["']""",
                  decl)
    label = m.group(1) if m else (declared or b"")
    codec = _xml_codec_for(label)
    return codec, None, 0


def _xml_codec_for(label: bytes) -> str:
    """Map a charset label to a Python codec, defaulting to UTF-8.

    Unknown labels fall back to UTF-8 rather than raising: a passive
    observer that refused to look at a body it could not name would be
    giving an evasion route away for free.
    """
    text = label.strip(b' \t"\'').lower().decode("ascii", "replace")
    if not text:
        return "utf-8"
    aliases = {
        "utf8": "utf-8", "utf-8": "utf-8",
        "utf16": "utf-16", "utf-16": "utf-16",
        "utf-16le": "utf-16-le", "utf-16be": "utf-16-be",
        "utf32": "utf-32", "utf-32": "utf-32",
        "utf-32le": "utf-32-le", "utf-32be": "utf-32-be",
        "us-ascii": "ascii", "ascii": "ascii",
    }
    if text in aliases:
        return aliases[text]
    try:
        import codecs as _codecs
        return _codecs.lookup(text).name
    except Exception:
        return "utf-8"


def xml_decode_body(data: bytes, declared: Optional[bytes] = None
                    ) -> Tuple[str, str]:
    """Decode an XML body to text for scanning. Returns (text, codec)."""
    if len(data) > XML_SCAN_MAX_BYTES:
        data = data[:XML_SCAN_MAX_BYTES]
    codec, _, skip = xml_detect_encoding(data, declared)
    try:
        text = data[skip:].decode(codec, "replace")
    except (LookupError, UnicodeDecodeError):
        text = data[skip:].decode("utf-8", "replace")
        codec = "utf-8"
    # A BOM that survived the codec (utf-16 without endianness, say).
    if text[:1] == "﻿":
        text = text[1:]
    return text, codec


_XML_NAME_CHARS = re.compile(r"[^\s/>]+")


def _xml_attrs(chunk: str) -> List[Tuple[str, str]]:
    """Attributes of a start tag, quoted either way. No entity expansion."""
    out: List[Tuple[str, str]] = []
    for m in re.finditer(r"""([^\s=/>]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""",
                         chunk):
        out.append((m.group(1),
                    m.group(2) if m.group(2) is not None else m.group(3)))
    return out


def xml_scan_doctype(text: str) -> Tuple[Optional[XmlDoctype], bool]:
    """Find a document type declaration in the prolog.

    Returns (doctype, saw_root). Comments, processing instructions and CDATA
    are skipped properly, so a "<!DOCTYPE" inside any of them is not one -
    and text content is never examined at all, which is what makes an
    escaped "&lt;!DOCTYPE" in a string parameter content rather than markup.
    """
    i, n = 0, len(text)
    while i < n:
        lt = text.find("<", i)
        if lt < 0:
            return None, False
        if text.startswith("<!--", lt):
            end = text.find("-->", lt + 4)
            i = n if end < 0 else end + 3
            continue
        if text.startswith("<?", lt):
            end = text.find("?>", lt + 2)
            i = n if end < 0 else end + 2
            continue
        if text.startswith("<![CDATA[", lt):
            end = text.find("]]>", lt + 9)
            i = n if end < 0 else end + 3
            continue
        if text.startswith("<!DOCTYPE", lt):
            return _xml_parse_doctype(text, lt), False
        if text.startswith("<!", lt):
            end = text.find(">", lt + 2)
            i = n if end < 0 else end + 1
            continue
        return None, True            # the root element
    return None, False


def _xml_parse_doctype(text: str, start: int) -> XmlDoctype:
    """Record a DOCTYPE's shape. Nothing here is ever dereferenced."""
    dt = XmlDoctype()
    i = start + len("<!DOCTYPE")
    n = len(text)
    while i < n and text[i].isspace():
        i += 1
    m = _XML_NAME_CHARS.match(text, i)
    if m:
        dt.name = m.group(0)[:120].encode("utf-8", "replace")
        i = m.end()
    # external identifier, then an optional internal subset
    head_end = i
    depth_subset = ""
    bracket = text.find("[", i)
    gt = text.find(">", i)
    if bracket >= 0 and (gt < 0 or bracket < gt):
        head = text[i:bracket]
        close = text.find("]", bracket)
        depth_subset = text[bracket + 1:close if close >= 0 else n]
    else:
        head = text[i:gt if gt >= 0 else n]
    del head_end
    hm = re.search(r"""\b(SYSTEM|PUBLIC)\b\s*((?:"[^"]*"|'[^']*')"""
                   r"""(?:\s*(?:"[^"]*"|'[^']*'))?)?""", head)
    if hm:
        dt.external_kind = hm.group(1).encode("ascii")
        literals = re.findall(r"""(?:"([^"]*)"|'([^']*)')""", hm.group(2) or "")
        vals = [a or b for a, b in literals]
        if dt.external_kind == b"PUBLIC":
            if vals:
                dt.public_id = vals[0][:200].encode("utf-8", "replace")
            if len(vals) > 1:
                dt.system_id = vals[1][:200].encode("utf-8", "replace")
        elif vals:
            dt.system_id = vals[0][:200].encode("utf-8", "replace")
    if depth_subset:
        dt.internal_subset_bytes = len(depth_subset)
        if re.search(r"<!ENTITY\s", depth_subset):
            dt.declares_entity = True
        if re.search(r"<!ENTITY\s+%\s", depth_subset):
            dt.declares_parameter_entity = True
        if re.search(r"<!ENTITY\s[^>]*\b(SYSTEM|PUBLIC)\b", depth_subset):
            dt.declares_external_entity = True
        if re.search(r"<!(ELEMENT|ATTLIST)\s", depth_subset):
            dt.declares_element_or_attlist = True
    return dt


_XML_CHARREF = re.compile(r"&#(?:[xX]([0-9A-Fa-f]{1,6})|([0-9]{1,7}));")
_XML_NAMED = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}


def xml_text_value(raw: str) -> str:
    """Resolve the references a SOAP processor resolves without a DTD.

    Character references and the five predefined entities only. A general
    entity reference is left EXACTLY as written: expanding one is the whole
    of the XXE mechanism, and this module never does it. Axis was measured
    to resolve "&#46;" into the class name, which is why character
    references are handled rather than ignored.
    """
    def _cr(m: "re.Match[str]") -> str:
        try:
            cp = int(m.group(1), 16) if m.group(1) else int(m.group(2), 10)
        except ValueError:
            return m.group(0)
        if cp in (0x9, 0xA, 0xD) or 0x20 <= cp <= 0x10FFFF:
            try:
                return chr(cp)
            except ValueError:
                return m.group(0)
        return m.group(0)
    out = _XML_CHARREF.sub(_cr, raw)
    for name, ch in _XML_NAMED.items():
        out = out.replace("&" + name + ";", ch)
    return out


@dataclass
class SoapFaultHit:
    soap_version: str
    class_name: str
    detail_local: str
    exception_prefix: str
    exception_namespace: str


def soap_envelope_version(text: str) -> Tuple[Optional[str], Optional[str]]:
    """The SOAP version of the root element, and its namespace.

    Returns (version, namespace) or (None, None) when the root is not a SOAP
    Envelope. The root element's own namespace decides the version: Axis was
    measured to honour the envelope's namespace over the MessageContext it
    was handed, so this is both what Axis does and all a passive observer
    can see.
    """
    for ev, qname, attrs, _depth in xml_walk(text, limit=1):
        if ev != "start":
            continue
        prefix, local = _split_qname(qname)
        if local != "Envelope":
            return None, None
        ns = _ns_of(prefix, attrs)
        if ns is None:
            return None, None
        key = ns.encode("utf-8", "replace")
        version = SOAP_NAMESPACES.get(key)
        return version, ns
    return None, None


def _split_qname(qname: str) -> Tuple[str, str]:
    idx = qname.find(":")
    if idx < 0:
        return "", qname
    return qname[:idx], qname[idx + 1:]


def _ns_of(prefix: str, attrs: Sequence[Tuple[str, str]]) -> Optional[str]:
    want = ("xmlns:" + prefix) if prefix else "xmlns"
    for name, value in attrs:
        if name == want:
            return value
    return None


def xml_walk(text: str, limit: int = XML_SCAN_MAX_ELEMENTS):
    """Walk elements non-validatingly, yielding (event, qname, attrs, depth).

    Events are "start", "end" and "text". Namespace bindings are NOT
    resolved here; callers that need them track their own scope, which keeps
    this walk allocation-light on bodies that are mostly text.
    """
    i, n, depth, count = 0, len(text), 0, 0
    while i < n and count < limit and depth <= XML_SCAN_MAX_DEPTH:
        lt = text.find("<", i)
        if lt < 0:
            tail = text[i:]
            if tail.strip():
                yield "text", "", (), depth
            return
        if lt > i:
            chunk = text[i:lt]
            if chunk.strip():
                yield "text", chunk, (), depth
        if text.startswith("<!--", lt):
            end = text.find("-->", lt + 4)
            i = n if end < 0 else end + 3
            continue
        if text.startswith("<?", lt):
            end = text.find("?>", lt + 2)
            i = n if end < 0 else end + 2
            continue
        if text.startswith("<![CDATA[", lt):
            end = text.find("]]>", lt + 9)
            body = text[lt + 9:end if end >= 0 else n]
            if body:
                yield "cdata", body, (), depth
            i = n if end < 0 else end + 3
            continue
        if text.startswith("<!", lt):
            # A DOCTYPE's internal subset may contain '>', so step over the
            # bracketed section before looking for the close.
            br = text.find("[", lt)
            gt = text.find(">", lt + 2)
            if br >= 0 and (gt < 0 or br < gt):
                close = text.find("]", br)
                gt = text.find(">", close if close >= 0 else br)
            i = n if gt < 0 else gt + 1
            continue
        if text.startswith("</", lt):
            gt = text.find(">", lt + 2)
            if gt < 0:
                return
            depth -= 1
            yield "end", text[lt + 2:gt].strip(), (), depth
            i = gt + 1
            continue
        gt = _xml_tag_end(text, lt)
        if gt < 0:
            return
        inner = text[lt + 1:gt]
        self_closing = inner.rstrip().endswith("/")
        if self_closing:
            inner = inner.rstrip()[:-1]
        m = _XML_NAME_CHARS.match(inner)
        if not m:
            i = gt + 1
            continue
        qname = m.group(0)
        attrs = tuple(_xml_attrs(inner[m.end():]))
        count += 1
        yield "start", qname, attrs, depth
        if self_closing:
            yield "end", qname, (), depth
        else:
            depth += 1
        i = gt + 1


def _xml_tag_end(text: str, lt: int) -> int:
    """The '>' closing a start tag, honouring quoted attribute values."""
    i, n = lt + 1, len(text)
    quote = ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
        elif ch in ('"', "'"):
            quote = ch
        elif ch == ">":
            return i
        i += 1
    return -1


def soap_fault_exception_names(text: str) -> List[SoapFaultHit]:
    """Every exceptionName Axis would read, in the position Axis reads it.

    The containment chain is Axis's own, measured: Envelope > Body > Fault >
    detail > exceptionName, each a DIRECT child of the one before it.
    """
    version, env_ns = soap_envelope_version(text)
    if version is None or env_ns is None:
        return []
    hits: List[SoapFaultHit] = []
    # prefix scopes, innermost last
    scopes: List[Dict[str, str]] = [{}]
    # the chain of (local, namespace) we are inside, root first
    chain: List[Tuple[str, str]] = []
    pending: Optional[Dict[str, Any]] = None

    def resolve(prefix: str) -> str:
        for scope in reversed(scopes):
            if prefix in scope:
                return scope[prefix]
        return ""

    for ev, qname, attrs, _depth in xml_walk(text):
        if ev == "start":
            bindings: Dict[str, str] = {}
            for name, value in attrs:
                if name == "xmlns":
                    bindings[""] = value
                elif name.startswith("xmlns:"):
                    bindings[name[6:]] = value
            scopes.append(bindings)
            prefix, local = _split_qname(qname)
            ns = resolve(prefix)
            chain.append((local, ns))
            if pending is not None:
                # exceptionName's content must be text, not an element
                pending = None
            if _soap_fault_position(chain, version, env_ns):
                pending = {"local": local, "prefix": prefix, "ns": ns,
                           "text": []}
        elif ev == "end":
            if pending is not None and chain and chain[-1][0] == pending["local"]:
                raw = "".join(pending["text"])
                if not raw:
                    # An exceptionName with no text content carries no class
                    # name. Axis was measured NOT to resolve a SOAP-encoding
                    # href="#id0" indirection here, so an empty element -
                    # which is the only shape that indirection takes - asks
                    # for nothing and must not fire.
                    pending = None
                    if chain:
                        chain.pop()
                    if len(scopes) > 1:
                        scopes.pop()
                    continue
                hits.append(SoapFaultHit(
                    soap_version=version,
                    class_name=xml_text_value(raw)[:200],
                    detail_local=chain[-2][0] if len(chain) >= 2 else "",
                    exception_prefix=pending["prefix"],
                    exception_namespace=pending["ns"],
                ))
                pending = None
            if chain:
                chain.pop()
            if len(scopes) > 1:
                scopes.pop()
        elif ev in ("text", "cdata") and pending is not None:
            pending["text"].append(qname)
    return hits


def _soap_fault_position(chain: Sequence[Tuple[str, str]],
                         version: str, env_ns: str) -> bool:
    """True when `chain` is exactly the path Axis reads exceptionName from.

    Envelope > Body > Fault > detail > exceptionName, five deep, each a
    direct child. The namespace rules differ per element and per SOAP
    version, and each one of them was measured:
      Body, Fault  the envelope's own namespace, exact casing
      detail       1.1: local name "detail", ANY namespace
                   1.2: the exact QName {SOAP12}Detail
      exceptionName  local name only, ANY namespace
    """
    if len(chain) != 5:
        return False
    (env_l, env_n), (body_l, body_n), (fault_l, fault_n), \
        (detail_l, detail_n), (exc_l, _exc_n) = chain
    if env_l != "Envelope" or env_n != env_ns:
        return False
    if body_l != "Body" or body_n != env_ns:
        return False
    if fault_l != "Fault" or fault_n != env_ns:
        return False
    if version == "1.2":
        if detail_l != "Detail" or detail_n != env_ns:
            return False
    else:
        if detail_l != "detail":
            return False
    return exc_l == "exceptionName"


def _external_id_scheme_host(system_id: Optional[bytes]
                             ) -> Tuple[Optional[str], Optional[str]]:
    """Scheme and host of an external identifier. NEVER dereferenced.

    Split with a regex over bytes already in hand. The module resolves
    nothing and opens nothing: there is no DTD fetch to disable because
    there is no fetch.
    """
    if not system_id:
        return None, None
    m = re.match(rb"\s*([A-Za-z][A-Za-z0-9+.\-]*):(?://([^/?#]*))?",
                 system_id)
    if not m:
        return None, None
    scheme = m.group(1).decode("ascii", "replace").lower()[:16]
    authority = (m.group(2) or b"").decode("utf-8", "replace")
    host = authority.split("@")[-1]
    return scheme, (host[:120] or None)


def check_soap_axis(msg: "ParsedMessage", body: bytes,
                    body_info: Optional[Dict[str, Any]] = None,
                    cfg: WatchConfig = WATCH_DEFAULTS,
                    stats: Optional[Dict[str, int]] = None,
                    flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-097 and HTTP-098 over one request body."""
    findings: List[Finding] = []
    if msg.kind != "request" or not body:
        return findings
    ctype, cparams = parse_content_type(msg.get(b"content-type"))
    if ctype not in SOAP_MEDIA_TYPES:
        return findings
    text, codec = xml_decode_body(body, cparams.get(b"charset"))
    version, env_ns = soap_envelope_version(text)
    if version is None:
        return findings
    target_path = (msg.target or b"").split(b"?")[0].decode("latin-1")[:200]
    complete = bool((body_info or {}).get("complete", True))
    base = {
        "soap_version": version,
        "endpoint_path": target_path,
        "method": (msg.method or b"").decode("latin-1"),
        "content_type": ctype.decode("latin-1")[:60],
        "body_encoding": codec,
        "body_complete": complete,
    }

    # --- HTTP-097: an inbound Fault carrying an Axis exceptionName -------
    for hit in soap_fault_exception_names(text)[:8]:
        ev = dict(base)
        ev.update({
            "attack": "Axis 1.x inbound SOAP Fault",
            "detail_element": hit.detail_local,
            "exception_prefix": hit.exception_prefix or None,
            "exception_namespace": hit.exception_namespace or None,
            "class_name": hit.class_name,
            "class_name_length": len(hit.class_name),
            "note": "A SOAP Fault is a server-to-client message; this one "
                    "arrived in a request, which is the protocol running "
                    "backwards. Axis 1.x reads <exceptionName> out of the "
                    "Fault's detail and loads that class before any type "
                    "check, pre-authentication, because the engine "
                    "force-parses the request body during dispatch - the "
                    "vendor's own fix commit says so and gates the load on "
                    "AxisFault assignability. The class name is the "
                    "attacker's choice and is reported as evidence only, "
                    "never matched against a gadget list. The containment "
                    "chain tested here is Axis's own, measured against the "
                    "1.4 jar: Envelope > Body > Fault > detail > "
                    "exceptionName, each a direct child, with "
                    "exceptionName matched by local name in any namespace "
                    "and case-sensitively. Axis 1.x is end of life and "
                    "Apache does not expect to ship a 1.x fix, so an "
                    "affected endpoint stays affected. Whether a usable "
                    "gadget is on this server's classpath is not on the "
                    "wire: this is an attempt.",
        })
        if cfg.log_attack_payload:
            ev["payload"] = hit.class_name[:512]
        if stats is not None:
            stats["axis_inbound_fault"] = stats.get("axis_inbound_fault", 0) + 1
        findings.append(make_finding("HTTP-097", ev, flow=flow_id))

    # --- HTTP-098: a DOCTYPE in a SOAP envelope ---------------------------
    doctype, _root = xml_scan_doctype(text)
    if doctype is not None:
        scheme, host = _external_id_scheme_host(doctype.system_id)
        external = doctype.external_kind is not None
        escalate = (external or doctype.declares_external_entity
                    or doctype.declares_parameter_entity)
        ev = dict(base)
        ev.update({
            "attack": "DOCTYPE in a SOAP request",
            "doctype_name": doctype.name.decode("latin-1")[:120] or None,
            "external_kind": (doctype.external_kind.decode("ascii")
                              if doctype.external_kind else None),
            "external_scheme": scheme,
            "external_host": host,
            "public_id": (doctype.public_id.decode("latin-1")[:200]
                          if doctype.public_id else None),
            "declares_entity": doctype.declares_entity,
            "declares_parameter_entity": doctype.declares_parameter_entity,
            "declares_external_entity": doctype.declares_external_entity,
            "declares_element_or_attlist":
                doctype.declares_element_or_attlist,
            "internal_subset_bytes": doctype.internal_subset_bytes,
            "severity_class": "critical" if escalate else "high",
            "note": "SOAP 1.1 and SOAP 1.2 both forbid a document type "
                    "declaration in a SOAP message, so any DOCTYPE in a "
                    "request envelope breaks the protocol grammar whatever "
                    "the product is. "
                    + ("It carries an external identifier or declares "
                       "external or parameter entities, which is the shape "
                       "an XXE takes."
                       if escalate else
                       "It declares no external or parameter entities, so "
                       "it is a grammar violation without a retrieval in "
                       "it.")
                    + " The external identifier is reported by scheme and "
                      "host and is never dereferenced: this module's XML "
                      "scanner is hand-written, expands no general entity "
                      "and has no DTD retrieval to disable. Axis 1.4 "
                      "itself was measured to REJECT a DOCTYPE outright, "
                      "so against an Axis endpoint this is a failed "
                      "attempt rather than a successful retrieval; it is "
                      "reported because other XML stacks behind the same "
                      "content type do not all reject it, and because the "
                      "attempt itself is worth seeing.",
        })
        if cfg.log_attack_payload and doctype.system_id:
            ev["payload"] = doctype.system_id.decode("latin-1",
                                                     "replace")[:512]
        if stats is not None:
            stats["soap_doctype"] = stats.get("soap_doctype", 0) + 1
        findings.append(make_finding(
            "HTTP-098", ev,
            severity=CRITICAL if escalate else HIGH, flow=flow_id))
    return findings


# ---------------------------------------------------------------------------
# HTTP-099: N-central semicolon + Forwarded access-control bypass
# (CVE-2026-86206)
# ---------------------------------------------------------------------------
# Two parser disagreements have to land in the same request, and the
# published analysis says neither half works alone:
#
#   the path    a ';' path parameter on the first segment, so Envoy's
#               /dms/services prefix rule does not match. Jetty then strips
#               the parameter and routes the request to the protected SOAP
#               servlet anyway.
#   the header  a Forwarded header whose for= value is a quoted string
#               containing a backslash escape. Jetty unescapes it to a
#               loopback address; N-central's own check keeps the backslash
#               and fails open.
#
# Both halves were measured against Jetty 9.4.53 through an in-process
# LocalConnector (oracles/JettyForwardedOracle.java), and three of the
# measurements changed the rule:
#
#   %3B does NOT work.  "/dms%3Bx=1/services/ServerUI" decodes to the path
#       "/dms;x=1/services/ServerUI", which no longer matches
#       "/dms/services/..." at all, so the request never reaches the
#       protected servlet. Matching %3B here would be a false positive, so
#       only a raw ';' counts. The Envoy half rests on RFC 3986, whose
#       grammar makes ';' an ordinary sub-delims pchar with no special
#       meaning (section 3.3), so the normalization Envoy documents -
#       normalize_path_rfc_3986 and merge_slashes - cannot strip it.
#   Jetty honours the FIRST Forwarded element, not the last: with
#       "for=1.2.3.4" ahead of the escaped value, remoteAddr stayed
#       1.2.3.4. The rule still scans every instance and every element,
#       because scanning only the first would be an evasion route, and it
#       reports which position carried the escape so a non-first hit can be
#       read as the attempt it is.
#   X-Forwarded-For does NOT produce the disagreement: Jetty handed back
#       the literal '"12\\7.0.0.1"' with quotes and backslash intact, so it
#       is not unescaped and stays out of the rule.
#
# Quoted-pair unescaping was measured to happen ANYWHERE in the value:
# leading, embedded and mid-value escapes all resolved to 127.0.0.1.
#
# Each half has a legitimate look-alike on its own - ;jsessionid= path
# parameters are ordinary Java, and proxies quote for= values for IPv6 - so
# the rule requires both. No real proxy backslash-escapes a character inside
# a for node, which is what keeps the combination clean.

NCENTRAL_GUARDED_SEGMENT = b"dms"


def target_first_segment_param(target: bytes
                               ) -> Optional[Tuple[bytes, bytes]]:
    """First path segment and its raw path parameter, or None.

    Only a raw ';' counts, measured: Jetty strips a raw parameter and routes
    to the mapped servlet, while a %3B stays a literal character in the
    segment and the prefix no longer matches anything.
    """
    path = target.split(b"?", 1)[0].split(b"#", 1)[0]
    if path.startswith(b"/"):
        path = path[1:]
    if not path:
        return None
    first = path.split(b"/", 1)[0]
    semi = first.find(b";")
    if semi < 0:
        return None
    return first[:semi], first[semi + 1:]


def split_quoted_csv(value: bytes) -> List[bytes]:
    """Split a header value on commas that are not inside a quoted string.

    A quoted for= node can legitimately contain a comma, so a naive split
    would cut an element in half and lose the escape inside it.
    """
    out: List[bytes] = []
    buf = bytearray()
    in_quotes = False
    i, n = 0, len(value)
    while i < n:
        ch = value[i:i + 1]
        if in_quotes:
            if ch == b"\\" and i + 1 < n:
                buf += value[i:i + 2]
                i += 2
                continue
            if ch == b'"':
                in_quotes = False
            buf += ch
        elif ch == b'"':
            in_quotes = True
            buf += ch
        elif ch == b",":
            out.append(bytes(buf))
            buf = bytearray()
        else:
            buf += ch
        i += 1
    out.append(bytes(buf))
    return [e.strip(b" \t") for e in out if e.strip(b" \t")]


def forwarded_for_nodes(values: Sequence[bytes]
                        ) -> List[Tuple[int, int, bytes]]:
    """Every for= node across all header instances and all elements.

    Returns (instance_index, element_index, raw_value) with the raw value
    exactly as it appeared, quotes and backslashes intact, because the
    escape is the thing being detected and unescaping first would destroy
    the evidence.
    """
    out: List[Tuple[int, int, bytes]] = []
    for hi, value in enumerate(values):
        for ei, element in enumerate(split_quoted_csv(value)):
            for param in split_quoted_csv_semicolons(element):
                eq = param.find(b"=")
                if eq < 0:
                    continue
                if param[:eq].strip(b" \t").lower() != b"for":
                    continue
                out.append((hi, ei, param[eq + 1:].strip(b" \t")))
    return out


def split_quoted_csv_semicolons(element: bytes) -> List[bytes]:
    """Split one Forwarded element into parameters on unquoted ';'."""
    out: List[bytes] = []
    buf = bytearray()
    in_quotes = False
    i, n = 0, len(element)
    while i < n:
        ch = element[i:i + 1]
        if in_quotes:
            if ch == b"\\" and i + 1 < n:
                buf += element[i:i + 2]
                i += 2
                continue
            if ch == b'"':
                in_quotes = False
            buf += ch
        elif ch == b'"':
            in_quotes = True
            buf += ch
        elif ch == b";":
            out.append(bytes(buf))
            buf = bytearray()
        else:
            buf += ch
        i += 1
    out.append(bytes(buf))
    return [p for p in (x.strip(b" \t") for x in out) if p]


def forwarded_escaped_quoted(raw: bytes) -> Optional[bytes]:
    """Resolve a quoted for= node that contains a backslash escape.

    Returns the unescaped value, or None when the node is not a quoted
    string or carries no escape. Quoted-pair handling matches Jetty, which
    was measured to unescape anywhere in the value rather than only in
    certain positions, so a legitimate quoted IPv6 node such as
    for="[2001:db8::1]:4711" returns None and cannot fire.
    """
    if len(raw) < 2 or not raw.startswith(b'"') or not raw.endswith(b'"'):
        return None
    inner = raw[1:-1]
    if b"\\" not in inner:
        return None
    out = bytearray()
    i, n = 0, len(inner)
    saw_escape = False
    while i < n:
        ch = inner[i:i + 1]
        if ch == b"\\" and i + 1 < n:
            out += inner[i + 1:i + 2]
            saw_escape = True
            i += 2
            continue
        out += ch
        i += 1
    if not saw_escape:
        return None
    return bytes(out)


def _is_loopback_node(resolved: bytes) -> bool:
    """Does an unescaped for node name a loopback address?

    Reported, never required: requiring it would be an evasion route,
    because which addresses N-central's own check treats as internal is not
    published. A bare host:port and a bracketed IPv6 node are both handled.
    The literal tests are the module's own hand-written ones, so this adds
    no network import to a module that must not have one.
    """
    text = resolved.strip().decode("latin-1", "replace")
    if text.startswith("["):
        close = text.find("]")
        if close > 0:
            host = text[1:close]
            return _is_ipv6_literal(host) and _ipv6_is_loopback(host)
        return False
    host = text.rsplit(":", 1)[0] if text.count(":") == 1 else text
    if _is_ipv4_literal(host):
        return host.startswith("127.")
    if _is_ipv6_literal(host):
        return _ipv6_is_loopback(host)
    return False


def _ipv6_is_loopback(host: str) -> bool:
    """::1 in any of its spellings, without importing a network library."""
    text = host.lower()
    if "%" in text:
        text = text.split("%", 1)[0]
    if "::" not in text:
        groups = text.split(":")
    else:
        head, _, tail = text.partition("::")
        hg = [g for g in head.split(":") if g]
        tg = [g for g in tail.split(":") if g]
        if len(hg) + len(tg) > 8:
            return False
        groups = hg + ["0"] * (8 - len(hg) - len(tg)) + tg
    if len(groups) != 8:
        return False
    try:
        vals = [int(g or "0", 16) for g in groups]
    except ValueError:
        return False
    if any(v < 0 or v > 0xFFFF for v in vals):
        return False
    return vals == [0, 0, 0, 0, 0, 0, 0, 1]


def check_ncentral_forwarded_bypass(
        msg: "ParsedMessage",
        cfg: WatchConfig = WATCH_DEFAULTS,
        stats: Optional[Dict[str, int]] = None,
        flow_id: Optional[str] = None,
        target_override: Optional[bytes] = None,
        forwarded_override: Optional[Sequence[bytes]] = None,
        transport: str = "http/1.1") -> List[Finding]:
    """HTTP-099 over one request's target and headers."""
    findings: List[Finding] = []
    if msg is not None and msg.kind != "request" and target_override is None:
        return findings
    target = target_override if target_override is not None else (
        msg.target or b"")
    seg = target_first_segment_param(target)
    if seg is None:
        return findings
    segment, param = seg
    if segment != NCENTRAL_GUARDED_SEGMENT:
        return findings
    values = (list(forwarded_override) if forwarded_override is not None
              else list(msg.get_all(b"forwarded")))
    if not values:
        return findings
    for hi, ei, raw in forwarded_for_nodes(values):
        resolved = forwarded_escaped_quoted(raw)
        if resolved is None:
            continue
        if stats is not None:
            stats["ncentral_forwarded_escape"] = (
                stats.get("ncentral_forwarded_escape", 0) + 1)
        ev = {
            "attack": "N-central access-control bypass",
            "transport": transport,
            "path_segment": segment.decode("latin-1")[:40],
            "path_parameter": param.decode("latin-1")[:120],
            "target": target.split(b"?")[0].decode("latin-1")[:200],
            "forwarded_instance": hi,
            "forwarded_element": ei,
            "honoured_by_jetty": hi == 0 and ei == 0,
            "for_raw": raw.decode("latin-1", "replace")[:120],
            "for_resolved": resolved.decode("latin-1", "replace")[:120],
            "resolves_to_loopback": _is_loopback_node(resolved),
            "note": "Two parser disagreements in one request. The ';' on "
                    "the first path segment means the proxy's "
                    "/dms/services prefix rule does not match, while Jetty "
                    "strips the parameter and routes to the protected SOAP "
                    "servlet - measured, and only for a raw ';': a %3B "
                    "stays a literal character in the segment and reaches "
                    "nothing. The Forwarded for= node is a quoted string "
                    "carrying a backslash escape, which Jetty unescapes "
                    "anywhere in the value while N-central's own check "
                    "keeps the backslash and fails open. Each half has a "
                    "legitimate look-alike - ;jsessionid= path parameters, "
                    "and quoted for= nodes for IPv6 - but no real proxy "
                    "backslash-escapes a character inside a for node, so "
                    "the combination is the detection. Jetty was measured "
                    "to honour only the FIRST element, so a hit in a later "
                    "position is an attempt this Jetty would not have "
                    "acted on; every position is still scanned, because "
                    "reading only the first would be an evasion route and "
                    "which element N-central's own check reads is not "
                    "published. X-Forwarded-For is deliberately absent: it "
                    "was measured NOT to be unescaped, so it cannot "
                    "produce this disagreement. This is the entry point "
                    "CVE-2026-86207 needs.",
        }
        if cfg.log_attack_payload:
            ev["payload"] = raw.decode("latin-1", "replace")[:512]
        findings.append(make_finding("HTTP-099", ev, flow=flow_id))
    return findings


# ---------------------------------------------------------------------------
# HTTP-100 / HTTP-101 / HTTP-102: AD CS Web Enrollment over NTLM (ESC8)
# ---------------------------------------------------------------------------
# ESC8 relays a coerced NTLM authentication to the AD CS Web Enrollment
# application and enrolls a certificate as the relayed account. rpcwatch
# already detects the coercion half (RPC-COERCION-CALL,
# RPC-LSA-ANONYMOUS-COERCION) and the RPC sibling ESC11; httpwatch sees
# where that coerced authentication LANDS. Neither module claims the whole
# chain. An operator correlating the two by timestamp gets a picture that
# neither finding asserts on its own, and that split is deliberate.
#
# WHAT MAKES IT WORK IS WHAT MAKES IT VISIBLE. Web Enrollment accepts NTLM
# over HTTP with no Extended Protection for Authentication by default. On
# tcp/80 the headers and body are cleartext and readable. On tcp/443 the
# whole exchange is inside TLS and this tier is blind without termination.
# Most production deployments are 443, so the honest claim is: useful on
# port 80 or where the operator terminates TLS, silent otherwise. That is
# smaller than "we detect ESC8" and it is the true one.
#
# EPA state is server configuration and is NOT on the wire at all. No rule
# here reports whether EPA is on; they report that NTLM was used where
# Kerberos should have been. Nor is relay itself detectable: a relayed
# Type 3 is byte-identical to a legitimate one, and the MIC and
# channel-binding story does not separate them from the HTTP side. So
# nothing here says "relay detected" - HTTP-100 says NTLM reached the CA's
# web endpoint, which in a healthy domain enrolling over
# Negotiate-with-Kerberos should not happen.
#
# MEASURED, not transcribed. The submission body was read out of Certipy
# 5.1.0 (certipy/lib/req.py web_request, certipy/lib/certificate.py:1019)
# rather than assumed:
#
#   POST /certsrv/certfnsh.asp
#   Content-Type: application/x-www-form-urlencoded
#   Mode=newreq&CertAttrib=CertificateTemplate%3A<name>&CertRequest=<PEM>
#   &TargetStoreFlags=0&SaveCert=yes&ThumbPrint=
#
# Two corrections to the preflight fall out of that reading. The template
# does NOT arrive as a "CertificateTemplate=" form field: it is one
# NEWLINE-separated attribute inside the CertAttrib field, and the
# name/value separator is a COLON, not '='. Multiple attributes are joined
# with "\n" (Certipy: "\n".join(attributes_list)), so SAN and
# CertificateTemplate can share the field.
#
# Certipy relays to certfnsh.asp (submission) and certrqxt.asp (template
# enumeration) only - confirmed in certipy/commands/relay.py - so no rule
# here is built for the CES/CEP service.svc endpoints on its account.
#
# MS-WCCE does not state whether enrollment attribute NAMES are compared
# case-insensitively (szENROLLMENT_NAME_VALUE_PAIR documents the pairs and
# is silent on name case), so that is unresolved rather than assumed. Both
# directions are unsafe in different ways: matching case-sensitively is an
# evasion route, matching case-insensitively could flag a request a
# case-sensitive CA would refuse. HTTP-101 matches case-insensitively and
# is worded as a CLAIM - the request named a privileged template - which is
# true whichever way the CA compares, and leaves "was it issued" to the
# response and to the operator. IIS paths genuinely are case-insensitive
# and percent-decoded before routing, so the path matching below
# over-approximates nothing the real server does not.

ADCS_ENROLL_PREFIX = b"/certsrv"
ADCS_SUBMIT_PATH = b"/certsrv/certfnsh.asp"
ADCS_TEMPLATE_PAGE = b"/certsrv/certrqxt.asp"

# MS-NLMP 2.2.1. Signature is 7 ASCII bytes and a NUL.
NTLMSSP_SIGNATURE = b"NTLMSSP\x00"
NTLM_TYPE_NEGOTIATE, NTLM_TYPE_CHALLENGE, NTLM_TYPE_AUTHENTICATE = 1, 2, 3
# MS-NLMP 2.2.2.5. Bit 0: strings are UTF-16LE rather than OEM.
NTLMSSP_NEGOTIATE_UNICODE = 0x00000001
# The HTTP auth schemes that can carry an NTLMSSP blob (RFC 4559 Negotiate
# wraps it in SPNEGO; bare NTLM carries it raw). Compared lowercase.
ADCS_NTLM_SCHEMES = (b"ntlm", b"negotiate")
# Certipy's own field names, read from the source above.
ADCS_FIELD_ATTRIB = b"certattrib"
ADCS_FIELD_REQUEST = b"certrequest"
ADCS_FIELD_MODE = b"mode"
ADCS_ATTR_TEMPLATE = b"certificatetemplate"
ADCS_PEM_CSR_ARMOR = b"-----BEGIN CERTIFICATE REQUEST-----"
ADCS_PEM_NEW_ARMOR = b"-----BEGIN NEW CERTIFICATE REQUEST-----"

# ADCS_PRIVILEGED_TEMPLATES is defined above WatchConfig, which takes it as
# a default; the rules that read it live here.


def _ntlm_security_buffer(blob: bytes, off: int) -> Optional[Tuple[int, int]]:
    """One MS-NLMP 2.2.2.x security buffer: Len, MaxLen, BufferOffset.

    Returns (offset, length) only when the described range is wholly inside
    the blob. Every field here is attacker-authored, so a declared length is
    never trusted and never used to size anything - it is range-checked
    against the bytes actually present and dropped if it does not fit.
    """
    if off + 8 > len(blob):
        return None
    length = int.from_bytes(blob[off:off + 2], "little")
    buf_off = int.from_bytes(blob[off + 4:off + 8], "little")
    if length == 0:
        return (buf_off, 0)
    if buf_off > len(blob) or length > len(blob) - buf_off:
        return None
    return (buf_off, length)


def _ntlm_string(blob: bytes, span: Optional[Tuple[int, int]],
                 unicode_flag: bool) -> Optional[str]:
    """Decode one NTLMSSP string field.

    The UNICODE negotiate flag decides UTF-16LE against OEM; a blob that
    lies about its own encoding yields replacement characters rather than an
    exception, because a malformed field is evidence and must not be able to
    stop the rule that found it.
    """
    if span is None:
        return None
    off, length = span
    if length == 0:
        return ""
    raw = blob[off:off + length]
    if unicode_flag:
        return raw.decode("utf-16-le", "replace")
    return raw.decode("latin-1", "replace")


def parse_ntlmssp(blob: bytes) -> Optional[Dict[str, Any]]:
    """Dissect an NTLMSSP message (MS-NLMP 2.2.1.1 - 2.2.1.3).

    Written from the specification: rpcwatch's parse_ntlmssp is the sibling
    implementation but is not importable from here, so this is an
    independent reading rather than a copy, and the conformance tier pins it
    to MS-NLMP known-answer vectors for that reason.

    Returns None for anything that is not an NTLMSSP message. A truncated or
    self-contradictory message still returns a dict with whatever fields
    survived range checking: the message type alone carries the finding, and
    discarding a malformed Type 3 would discard exactly the evidence an
    attacker has most reason to malform.
    """
    if len(blob) < 12 or not blob.startswith(NTLMSSP_SIGNATURE):
        return None
    msg_type = int.from_bytes(blob[8:12], "little")
    if msg_type not in (NTLM_TYPE_NEGOTIATE, NTLM_TYPE_CHALLENGE,
                        NTLM_TYPE_AUTHENTICATE):
        return None
    out: Dict[str, Any] = {"message_type": msg_type, "length": len(blob)}

    if msg_type == NTLM_TYPE_NEGOTIATE:
        # 2.2.1.1: flags at 12, then DomainName and Workstation buffers.
        #
        # These two fields are ALWAYS OEM. The spec is explicit - both
        # "MUST be encoded using the OEM character set" - and says nothing
        # about NTLMSSP_NEGOTIATE_UNICODE, which for a NEGOTIATE_MESSAGE
        # advertises what the client can do rather than describing what
        # this message carries. The two flags that do apply here,
        # NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED and
        # ..._OEM_WORKSTATION_SUPPLIED, govern presence, not encoding.
        #
        # Consulting the UNICODE flag here was a real defect, caught by the
        # impacket xcheck oracle: a normal Windows client sets UNICODE and
        # still sends OEM bytes, so the flag-driven decode turned "Domain"
        # into mojibake in HTTP-100's Type 1 evidence. The Challenge and
        # Authenticate messages DO follow the negotiated character set,
        # which is why only this branch is pinned to OEM.
        if len(blob) >= 16:
            flags = int.from_bytes(blob[12:16], "little")
            out["negotiate_flags"] = flags
            out["domain"] = _ntlm_string(
                blob, _ntlm_security_buffer(blob, 16), False)
            out["workstation"] = _ntlm_string(
                blob, _ntlm_security_buffer(blob, 24), False)
        return out

    if msg_type == NTLM_TYPE_CHALLENGE:
        # 2.2.1.2: TargetName at 12, flags at 20, ServerChallenge at 24.
        if len(blob) >= 24:
            flags = int.from_bytes(blob[20:24], "little")
            out["negotiate_flags"] = flags
            out["target_name"] = _ntlm_string(
                blob, _ntlm_security_buffer(blob, 12),
                bool(flags & NTLMSSP_NEGOTIATE_UNICODE))
        return out

    # 2.2.1.3 AUTHENTICATE_MESSAGE. Flags live at 60, after six security
    # buffers, so the encoding of the name fields is not known until the
    # fixed part is complete - a short Type 3 therefore yields the type and
    # nothing else rather than a guessed decode.
    if len(blob) >= 64:
        flags = int.from_bytes(blob[60:64], "little")
        out["negotiate_flags"] = flags
        uni = bool(flags & NTLMSSP_NEGOTIATE_UNICODE)
        lm_span = _ntlm_security_buffer(blob, 12)
        nt_span = _ntlm_security_buffer(blob, 20)
        out["domain"] = _ntlm_string(
            blob, _ntlm_security_buffer(blob, 28), uni)
        out["username"] = _ntlm_string(
            blob, _ntlm_security_buffer(blob, 36), uni)
        out["workstation"] = _ntlm_string(
            blob, _ntlm_security_buffer(blob, 44), uni)
        # The NT and LM responses are the challenge-response material. They
        # are never reported: a finding that carried them would hand a
        # reader something crackable offline. Lengths and a digest are
        # enough to correlate two sightings of the same authentication.
        out["nt_response_length"] = nt_span[1] if nt_span else None
        out["lm_response_length"] = lm_span[1] if lm_span else None
        if nt_span and nt_span[1]:
            out["nt_response_digest"] = redact(
                blob[nt_span[0]:nt_span[0] + nt_span[1]])
        # Anonymous: a Type 3 with no NT and no LM response. Worth marking
        # because it is NOT an ESC8 landing, and separating it keeps the
        # rule from grading a null session as a relayed account.
        out["anonymous"] = bool(
            (not nt_span or not nt_span[1]) and (not lm_span or not lm_span[1]))
    return out


def adcs_ntlm_from_headers(
        values: Sequence[bytes]) -> List[Tuple[bytes, Dict[str, Any]]]:
    """Every NTLMSSP message carried by one header's values.

    The SPNEGO case is handled by searching the decoded bytes for the
    signature rather than walking the GSS-API DER: RFC 4559 Negotiate wraps
    the same NTLMSSP message in a token whose framing varies by client, and
    the signature plus a message type is the invariant all of them share.
    Scanning for it over-approximates the wrapper and cannot miss a message
    a real server would accept.
    """
    out: List[Tuple[bytes, Dict[str, Any]]] = []
    for raw in values:
        parts = raw.split(None, 1)
        if len(parts) != 2:
            continue
        scheme = parts[0].lower()
        if scheme not in ADCS_NTLM_SCHEMES:
            continue
        token = parts[1].strip(b" \t")
        if not token:
            continue
        try:
            blob = base64.b64decode(token + b"=" * (-len(token) % 4),
                                    validate=False)
        except Exception:
            continue
        idx = blob.find(NTLMSSP_SIGNATURE)
        if idx < 0:
            continue
        info = parse_ntlmssp(blob[idx:])
        if info is not None:
            info["scheme"] = scheme.decode("ascii")
            info["spnego_wrapped"] = idx > 0
            out.append((scheme, info))
    return out


def adcs_request_path(target: Optional[bytes]) -> bytes:
    """The routed path of a request target, lowercased.

    IIS percent-decodes and compares case-insensitively before routing, so
    both are done here. The query string is cut first: '?' cannot appear in
    a routed path, and leaving it on would let a query parameter spelling
    '/certsrv/certfnsh.asp' decide the rule.
    """
    if not target:
        return b""
    path = target
    if path[:1] not in (b"/", b""):
        # An absolute-form target (RFC 9112 3.2.2). Cut the authority.
        scheme_end = path.find(b"://")
        if scheme_end >= 0:
            slash = path.find(b"/", scheme_end + 3)
            path = path[slash:] if slash >= 0 else b"/"
    q = path.find(b"?")
    if q >= 0:
        path = path[:q]
    frag = path.find(b"#")
    if frag >= 0:
        path = path[:frag]
    return urldecode(path).lower()


def adcs_submission_fields(body: bytes) -> Dict[str, Any]:
    """The Web Enrollment submission fields, from a urlencoded body.

    Only the three fields the rules need are read, and CertRequest's value
    is reduced to a length and an armor verdict rather than kept: a CSR is
    the attacker's own bytes but it carries a public key and subject an
    operator may not want copied into syslog, and nothing here needs it.

    Duplicates resolve last-wins, matching the ASP's Request.Form
    behaviour for a repeated field.

    The separator is '&' ALONE, deliberately unlike urlencoded_names()
    above, which also splits on ';'. A ';' is an ordinary query-string
    convention and the module treats it as a separator when reading
    parameter NAMES, where over-approximating only widens a name set. Here
    it would create a false positive with a critical severity attached: a
    body of "Mode=newreq;CertAttrib=CertificateTemplate:DomainController"
    is ONE field to a form-urlencoded parser - the WHATWG
    application/x-www-form-urlencoded parsing rule splits on 0x26 and
    nothing else - so the CA never sees a CertAttrib field at all, and
    HTTP-101 would report a privileged-template claim that was never
    parsed as one. Splitting on '&' only is also safe in the other
    direction: a template value that swallows ";x=1" is not a template the
    CA can resolve either, so there is nothing to miss.
    """
    out: Dict[str, Any] = {
        "mode": None, "attrib": None,
        "csr_present": False, "csr_length": 0, "csr_armor": None,
    }
    for pair in body.split(b"&"):
        if not pair:
            continue
        eq = pair.find(b"=")
        name = urldecode(pair[:eq] if eq >= 0 else pair).lower()
        value = urldecode(pair[eq + 1:]) if eq >= 0 else b""
        if name == ADCS_FIELD_MODE:
            out["mode"] = value.decode("latin-1", "replace")[:32]
        elif name == ADCS_FIELD_ATTRIB:
            out["attrib"] = value
        elif name == ADCS_FIELD_REQUEST:
            out["csr_present"] = bool(value)
            out["csr_length"] = len(value)
            if ADCS_PEM_NEW_ARMOR in value:
                out["csr_armor"] = "pem_new_certificate_request"
            elif ADCS_PEM_CSR_ARMOR in value:
                out["csr_armor"] = "pem_certificate_request"
            elif value:
                # certreq and the ASP both accept a bare base64 PKCS#10 or
                # PKCS#7 with no armor, so an unarmored value is still a
                # submission and is recorded as one rather than dropped.
                out["csr_armor"] = "unarmored"
    return out


def adcs_attributes(attrib: Optional[bytes]) -> List[Tuple[bytes, bytes]]:
    """Split a CertAttrib value into (name, value) pairs.

    Certipy joins attributes with "\\n" and separates name from value with a
    COLON. Both CR and LF are accepted as separators here because the field
    survives a round trip through form encoding and a client that sends
    CRLF is indistinguishable to the CA. The name is lowercased for
    comparison; the value keeps its case, since a template cn is what gets
    reported.
    """
    pairs: List[Tuple[bytes, bytes]] = []
    if not attrib:
        return pairs
    for line in re.split(rb"[\r\n]+", attrib):
        line = line.strip(b" \t")
        if not line:
            continue
        colon = line.find(b":")
        if colon < 0:
            continue
        pairs.append((line[:colon].strip().lower(),
                      line[colon + 1:].strip()))
    return pairs


def _adcs_account(
        info: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """The reported account and domain for one NTLMSSP message.

    An NTLM account name is an IDENTIFIER, not a credential, and httpwatch
    already reports one in cleartext for HTTP-040 Basic while digesting the
    token beside it. The same split applies here: the account and domain go
    out readable, because knowing WHICH machine account was authenticated is
    the whole triage value of this finding and a digest of "DC01$" tells an
    operator nothing, while the challenge-response bytes never leave
    parse_ntlmssp. The preflight asked for an rpcwatch-style
    --no-identities; httpwatch has no such flag and does not need one, since
    its redact()/log_attack_payload split already draws this line, and
    adding a second mechanism for the same question would leave an operator
    guessing which one governs. That is why this takes no cfg: there is
    nothing here for an operator to turn.
    """
    return (info.get("username"), info.get("domain"))


def adcs_account_allowed(info: Dict[str, Any], cfg: WatchConfig) -> bool:
    """Is this account one the operator has declared legitimate here?

    Some environments really do enroll over HTTP with NTLM - a legacy
    appliance, a non-Windows client using certsrv deliberately. Where that
    is true, HTTP-100 would fire on it every time, and a rule an operator
    silences wholesale is worse than one that takes an allowlist. The
    comparison is case-insensitive on both DOMAIN\\user and the bare user,
    because an operator writing the list should not have to guess which
    form the client sends.
    """
    allow = cfg.adcs_enroll_allow
    if not allow:
        return False
    user = (info.get("username") or "").lower()
    domain = (info.get("domain") or "").lower()
    if not user:
        return False
    return (user in allow) or (f"{domain}\\{user}" in allow)


def check_adcs_esc8_fields(
        path: bytes, method: bytes, auth_values: Sequence[bytes],
        body: bytes = b"", body_ctype: bytes = b"",
        body_visible: bool = True,
        host: Optional[bytes] = None,
        cfg: WatchConfig = WATCH_DEFAULTS,
        stats: Optional[Dict[str, int]] = None,
        flow_id: Optional[str] = None,
        transport: str = "http/1.1") -> List[Finding]:
    """HTTP-100, HTTP-101 and HTTP-102 over one request's fields."""
    findings: List[Finding] = []
    routed = adcs_request_path(path)
    if not routed.startswith(ADCS_ENROLL_PREFIX):
        return findings
    # A path that merely begins with the prefix is not enough: /certsrvfoo
    # is a different application. Require the prefix to end at a boundary.
    if len(routed) > len(ADCS_ENROLL_PREFIX) \
            and routed[len(ADCS_ENROLL_PREFIX):len(ADCS_ENROLL_PREFIX) + 1] != b"/":
        return findings
    if stats is not None:
        stats["adcs_enroll_paths_seen"] = \
            stats.get("adcs_enroll_paths_seen", 0) + 1

    messages = adcs_ntlm_from_headers(auth_values)
    # Parsed once, not per message: a request can carry both Authorization
    # and Proxy-Authorization, and re-splitting a body that may be a
    # megabyte for each is the kind of cost that gets a rule disabled.
    fields = (adcs_submission_fields(body)
              if (body and body_visible
                  and body_ctype == b"application/x-www-form-urlencoded")
              else None)
    is_submit = routed == ADCS_SUBMIT_PATH
    is_template_page = routed == ADCS_TEMPLATE_PAGE
    path_label = routed.decode("latin-1", "replace")[:128]
    host_label = host.decode("latin-1", "replace")[:128] if host else None

    # ---- HTTP-102: posture. The precondition for everything above it ----
    # No port gate and no TLS test: httpwatch only ever parses cleartext,
    # so a parsed /certsrv/ request IS cleartext by construction - the same
    # reasoning HTTP-040 already runs on. The one case that breaks it is an
    # operator feeding TLS-terminated traffic, where the exchange was
    # protected on the wire and this finding would overstate it. That is
    # recorded in the README as the tier's standing caveat rather than
    # guessed at here, and the transport is reported so a reader can tell.
    posture_ev: Dict[str, Any] = {
        "path": path_label,
        "host": host_label,
        "transport": transport,
        "ntlm_observed": bool(messages),
        "ntlm_message_types": sorted({m["message_type"] for _, m in messages}),
        "note": "AD CS Web Enrollment reached over cleartext HTTP. This is "
                "the precondition ESC8 needs: Web Enrollment accepts NTLM "
                "over HTTP with no Extended Protection for Authentication "
                "by default. EPA state is server configuration and is not "
                "on the wire, so it is not reported either way. If this "
                "sensor is fed TLS-terminated traffic the exchange was "
                "encrypted on the wire and only the NTLM-rather-than-"
                "Kerberos part of this finding stands.",
    }
    findings.append(make_finding("HTTP-102", posture_ev, flow=flow_id))

    for _scheme, info in messages:
        mtype = info["message_type"]
        if mtype == NTLM_TYPE_AUTHENTICATE and info.get("anonymous"):
            # A null session is not a relayed account. Counter, not alert.
            if stats is not None:
                stats["adcs_anonymous_type3"] = \
                    stats.get("adcs_anonymous_type3", 0) + 1
            continue
        if mtype == NTLM_TYPE_CHALLENGE:
            # A Type 2 is a server challenge and cannot appear in a request
            # direction; if one does, it is not an enrollment attempt.
            continue
        if mtype == NTLM_TYPE_AUTHENTICATE \
                and adcs_account_allowed(info, cfg):
            if stats is not None:
                stats["adcs_allowlisted_account"] = \
                    stats.get("adcs_allowlisted_account", 0) + 1
            continue

        submitted = bool(fields and fields["csr_present"])
        user, domain = _adcs_account(info)

        if mtype == NTLM_TYPE_AUTHENTICATE and is_submit \
                and method.upper() == b"POST" and submitted:
            severity = CRITICAL
            grade = "type3_submission"
            note = ("NTLM Type 3 on a POST to the Web Enrollment submission "
                    "endpoint carrying a certificate request. This is where "
                    "an ESC8 relay lands. Whether the authentication was "
                    "relayed is NOT decidable here - a relayed Type 3 is "
                    "byte-identical to a legitimate one - so the claim is "
                    "that NTLM reached the CA's web endpoint where a healthy "
                    "domain enrolls over Negotiate-with-Kerberos. rpcwatch's "
                    "coercion findings are the other half; correlate by "
                    "timestamp.")
        elif mtype == NTLM_TYPE_AUTHENTICATE:
            severity = HIGH
            grade = ("type3_submission_endpoint_no_body" if is_submit
                     else "type3_other_certsrv_path")
            note = ("NTLM Type 3 to AD CS Web Enrollment. "
                    + ("The submission endpoint was reached but no "
                       "certificate request was observed in the body: the "
                       "relay may have failed, or the capture may have "
                       "missed or truncated the body."
                       if is_submit else
                       "This is not the submission endpoint, so it is "
                       "enrollment-adjacent activity rather than an "
                       "observed submission.")
                    + " Relay is not decidable from the HTTP side.")
        else:
            severity = HIGH
            grade = "type1_negotiation"
            note = ("NTLM negotiation begun against AD CS Web Enrollment "
                    "with no submission observed. A Type 1 proves the "
                    "client offered NTLM where Kerberos was expected; it "
                    "does not prove an account authenticated.")

        ev: Dict[str, Any] = {
            "grade": grade,
            "path": path_label,
            "host": host_label,
            "method": method.decode("latin-1", "replace")[:16],
            "transport": transport,
            "scheme": info.get("scheme"),
            "spnego_wrapped": info.get("spnego_wrapped"),
            "ntlm_message_type": mtype,
            "account": user,
            "account_domain": domain,
            "workstation": info.get("workstation"),
            "nt_response_length": info.get("nt_response_length"),
            "lm_response_length": info.get("lm_response_length"),
            "nt_response_digest": info.get("nt_response_digest"),
            "submission_observed": submitted,
            "submission_mode": fields["mode"] if fields else None,
            "csr_length": fields["csr_length"] if fields else None,
            "csr_armor": fields["csr_armor"] if fields else None,
            "template_page": is_template_page,
            "note": note,
        }
        findings.append(make_finding("HTTP-100", ev, severity=severity,
                                     flow=flow_id))

        # ---- HTTP-101: the privileged-template claim ----
        if fields and fields["attrib"]:
            for aname, avalue in adcs_attributes(fields["attrib"]):
                if aname != ADCS_ATTR_TEMPLATE or not avalue:
                    continue
                template = avalue.decode("latin-1", "replace")[:128]
                if avalue.lower() not in cfg.adcs_privileged_templates:
                    if stats is not None:
                        stats["adcs_template_claims"] = \
                            stats.get("adcs_template_claims", 0) + 1
                    continue
                findings.append(make_finding("HTTP-101", {
                    "path": path_label,
                    "host": host_label,
                    "transport": transport,
                    "template": template,
                    "account": user,
                    "account_domain": domain,
                    "ntlm_message_type": mtype,
                    "submission_observed": submitted,
                    "csr_armor": fields["csr_armor"],
                    "note": "The submitted request names a privileged "
                            "certificate template. A relayed machine "
                            "account asking for a domain-controller "
                            "template is the full ESC8 outcome rather than "
                            "the attempt. The template arrives as one "
                            "newline-separated CertificateTemplate:<name> "
                            "attribute inside the CertAttrib field - "
                            "measured against Certipy 5.1.0, not assumed. "
                            "MS-WCCE does not state whether the CA compares "
                            "attribute names case-insensitively, so this is "
                            "the claim the request made, not proof the "
                            "certificate issued.",
                }, flow=flow_id))
    return findings


def check_adcs_esc8(msg: ParsedMessage, body: bytes,
                    body_info: Optional[Dict[str, Any]] = None,
                    cfg: WatchConfig = WATCH_DEFAULTS,
                    stats: Optional[Dict[str, int]] = None,
                    flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-100 / HTTP-101 / HTTP-102 over one HTTP/1 request."""
    if msg.kind != "request":
        return []
    ctype, _ = parse_content_type(msg.get(b"content-type"))
    visible = True
    if body_info is not None:
        visible = not body_info.get("inspect_truncated", False)
    return check_adcs_esc8_fields(
        msg.target or b"", msg.method or b"",
        msg.get_all(b"authorization") + msg.get_all(b"proxy-authorization"),
        body=body, body_ctype=ctype or b"", body_visible=visible,
        host=msg.get(b"host"), cfg=cfg, stats=stats, flow_id=flow_id)


# ---------------------------------------------------------------------------
# HTTP-103..107: Docker Engine API over cleartext HTTP
# ---------------------------------------------------------------------------
# An exposed Docker Engine API is unauthenticated root on the host, and it has
# been mass-exploited: the 2025 Dero-miner and the Akamai-tracked campaigns
# both walk straight in. It is an httpwatch TIER rather than a module because
# the API is plain HTTP/1.1 and this module already owns that parser, its
# dual-stack capture and its framing rules.
#
# Two CVEs ride it: CVE-2024-21626 (runc Leaky Vessels) and CVE-2024-41110
# (AuthZ plugin bypass). Neither is in the CISA KEV catalog; the tier gets in
# on the bar and on the active exploitation of the exposed API itself.
#
# EVERYTHING BELOW WAS MEASURED, and four of those measurements contradict or
# sharpen the preflight that commissioned the tier. They are recorded here
# because each one changes a rule:
#
# 1. THE FOLD SET IS CLOSED AT TWO RUNES. moby reads request bodies with a
#    plain json.NewDecoder into typed structs, so key matching follows Go's
#    rules: case-insensitive with Unicode simple folding. Rather than assume
#    which lookalikes fold, every rune in Unicode was run through Go's
#    foldRune: EXACTLY TWO non-ASCII runes fold to an ASCII letter, U+212A
#    KELVIN SIGN to K and U+017F LATIN SMALL LETTER LONG S to S. U+0131
#    DOTLESS I does NOT fold to i. So the fold here is provably complete
#    rather than a guess, and it does not over-fold - an over-wide fold set
#    would be a false-positive route, an under-wide one an evasion route.
#
# 2. D3's CLEANED-CONTAINMENT TEST WAS A FALSE NEGATIVE ON THE REAL PAYLOAD.
#    The preflight asks for "WorkingDir, after decode and path.Clean, is
#    /proc/self/fd/<n> or below". Measured against Go's path.Clean,
#    "/proc/self/fd/7/../../.." cleans to "/proc" - which is NOT at or below
#    /proc/self/fd/7, so the containment test DROPS the canonical Leaky
#    Vessels escape, where the ".." walk up from the leaked descriptor is the
#    whole exploit. This tier therefore tests whether the path REFERENCES
#    /proc/self/fd/<n>, normalising only the harmless syntax (duplicate
#    slashes, "." segments, a trailing slash) and leaving ".." unresolved.
#
# 3. D5 MUST NOT PERCENT-DECODE. Pre-fix moby ran
#    strings.HasSuffix(r.RequestURI, "/auth"), and Go never percent-decodes
#    RequestURI, so only a LITERAL "/auth" tail reaches that comparison.
#    Decoding first would match "%2Fauth" - which the real daemon would not -
#    and dockerode percent-encodes "/" as %2F in query values, so a decoding
#    rule would fire on a legitimate client. Measured below.
#
# 4. THE BODY IS AUTHORITATIVE; THE QUERY STRING IS NOT. dockerode 5.0.1 was
#    measured sending the container config in the query string AS WELL AS the
#    body - a real request from it carries
#    "?Image=alpine&WorkingDir=%2Fproc%2Fself%2Ffd%2F7". /containers/create
#    takes only name and platform as query parameters, so the daemon ignores
#    those; a rule reading them would fire on an ordinary dockerode call.
#    D2 and D3 read the decoded body and nothing else.
#
# A fifth measurement governs severity rather than matching: moby's
# httputils.ReadJSON returns WITHOUT DECODING when ContentLength == 0, 400s on
# any decode error, and 400s on trailing content after the first JSON value
# (dec.More()). A body the daemon would refuse created no container, so a
# finding that reported it at critical would overstate what happened. Such a
# request is still reported - an attempt is an attempt - but it is capped and
# carries daemon_verdict, see docker_body_verdict.

# The response triad. Set by moby's version middleware on EVERY response
# (api/server/middleware/version.go sets "Server", "API-Version", "OSType";
# Go canonicalises those to the Api-Version and Ostype seen on the wire).
# Matched case-insensitively, as HTTP header names are.
DOCKER_SERVER_PREFIX = b"docker/"
DOCKER_TRIAD_HEADERS = (b"api-version", b"ostype")

# Exactly the two runes that fold to an ASCII letter, measured across all of
# Unicode against Go's foldRune. ASCII folds to upper case, as Go's canonical
# form does.
DOCKER_FOLD_RUNES = {0x212A: "K", 0x017F: "S"}

# /containers/create takes the config in its BODY. These are the route tails
# whose bodies this tier reads; both the versioned and unversioned forms
# reach them, because moby registers every route twice -
# m.Path(versionMatcher + r.Path()) and m.Path(r.Path()) in CreateMux - and
# dockerode was measured using the unversioned form.
DOCKER_CREATE_TAIL = b"/containers/create"
DOCKER_EXEC_TAIL = b"/exec"
DOCKER_VERSION_SEG_RE = re.compile(rb"^v[0-9.]+$")
DOCKER_PROC_FD_ROOTS = ((b"proc", b"self", b"fd"),
                        # /proc/thread-self/fd/<n> is the same leaked
                        # descriptor by another kernel-provided name. The
                        # preflight scopes D3 to /proc/self/fd; this widens it
                        # by one path, which costs nothing in false positives
                        # because no legitimate workload sets its working
                        # directory under either.
                        (b"proc", b"thread-self", b"fd"))

# Host paths whose bind into a container is a host takeover rather than a
# mount. /run/docker.sock is included because /var/run is a symlink to /run on
# every current systemd distribution, so both spellings reach one socket.
DOCKER_HOST_ROOT = b"/"
DOCKER_SOCK_PATHS = (b"/var/run/docker.sock", b"/run/docker.sock")

# CVE-2024-41110 was fixed in 23.0.14, 25.0.6, 26.1.5 and 27.1.1. Expressed as
# half-open ranges over release series, because 24.0.x reached end of life
# without a fix and so is affected for its whole range.
DOCKER_AUTHZ_FIXED = ((None, (23, 0, 14)),
                      ((24, 0, 0), (25, 0, 6)),
                      ((26, 0, 0), (26, 1, 5)),
                      ((27, 0, 0), (27, 1, 1)))


def docker_fold(name: str) -> str:
    """Go's canonical fold of a field name, for ASCII target names.

    Go's encoding/json matches an object key to a struct field by exact
    comparison first and then by foldName, which maps each rune to the
    smallest member of its Unicode simple-fold orbit. Every rune in Unicode
    was tested against that function: only U+212A and U+017F fold into the
    ASCII range, so for the ASCII field names Docker uses this mapping is
    exactly equivalent to Go's and cannot over-fold.
    """
    out = []
    for ch in name:
        cp = ord(ch)
        if 0x61 <= cp <= 0x7A:          # a-z -> A-Z, Go's canonical form
            out.append(chr(cp - 32))
        elif cp in DOCKER_FOLD_RUNES:
            out.append(DOCKER_FOLD_RUNES[cp])
        else:
            out.append(ch)
    return "".join(out)


def docker_json_decode(body: bytes) -> Tuple[Any, Optional[str]]:
    """Decode a request body the way moby's httputils.ReadJSON does.

    Returns (value, reject_reason). A non-None reason is the daemon's answer,
    not this parser's opinion: moby would return 400 InvalidParameter and
    create nothing. The three refusals are measured from
    api/server/httputils/httputils.go at v27.1.1:

      * a decode error            -> 400 "invalid JSON"
      * content after the value   -> 400 "unexpected content after JSON"
                                     (its dec.More() check)
      * ContentLength == 0        -> returns nil WITHOUT decoding, so the
                                     body never reaches the handler at all;
                                     that case is handled by the caller,
                                     which passes no body.

    Python's json keeps the LAST of two identical keys, which is what Go does
    too, so duplicate handling needs no special code here - only the
    case-variant duplicate does, in docker_go_field.
    """
    text = body.decode("utf-8", "replace")
    # Go's decoder skips leading whitespace; Python's raw_decode requires the
    # value to begin at the index given, so a body indented by a client would
    # look like a decode error - a 400 the daemon would never return, and so
    # a severity cap the request did not earn.
    start = len(text) - len(text.lstrip(" \t\r\n"))
    try:
        value, end = json.JSONDecoder().raw_decode(text, start)
    except ValueError as exc:
        return None, f"decode_error: {str(exc)[:80]}"
    if text[end:].strip():
        # moby's dec.More(): anything but whitespace after the first value is
        # a 400, so a second JSON object smuggled after the first is refused
        # rather than merged.
        return value, "unexpected_content_after_json"
    return value, None


def docker_go_field(obj: Any, name: str) -> Tuple[Any, bool]:
    """One field of a decoded object, under Go's matching rules.

    Returns (value, present). The LAST key in document order whose fold
    matches wins, which is what Go does: it walks the object's keys in order
    and assigns each to the field it maps to, so a later case-variant key
    overwrites an earlier exact one. Measured:
    {"WorkingDir":"/app","workingdir":"/proc/self/fd/7"} decodes to the
    second value.
    """
    if not isinstance(obj, dict):
        return None, False
    want = docker_fold(name)
    found, present = None, False
    for key, value in obj.items():
        if not isinstance(key, str):
            continue
        if docker_fold(key) == want:
            found, present = value, True
    return found, present


def docker_go_typed(obj: Any, name: str,
                    kind: type) -> Tuple[Any, Optional[str]]:
    """A field plus the type error moby's decode would have raised.

    moby decodes into typed structs, so a field of the wrong JSON type is an
    UnmarshalTypeError, which ReadJSON turns into a 400. Reporting the
    dangerous VALUE of a body the daemon refused would overstate it, so the
    type mismatch is returned and the caller records it.
    """
    value, present = docker_go_field(obj, name)
    if not present or value is None:
        return None, None
    if kind is bool:
        if not isinstance(value, bool):
            return None, f"{name}: want bool"
        return value, None
    if kind is str:
        if not isinstance(value, str):
            return None, f"{name}: want string"
        return value, None
    if kind is list:
        if not isinstance(value, list):
            return None, f"{name}: want array"
        return value, None
    if kind is dict:
        if not isinstance(value, dict):
            return None, f"{name}: want object"
        return value, None
    return value, None


def docker_path_segments(raw: str) -> Optional[List[bytes]]:
    """Segment a decoded filesystem path, normalising only what is harmless.

    Duplicate slashes, "." segments and a trailing slash carry no meaning and
    are dropped. ".." IS KEPT, which is the whole point: Go's path.Clean
    resolves it, and resolving it turns the Leaky Vessels payload
    "/proc/self/fd/7/../../.." into "/proc" and loses the finding. The
    exploit IS the walk upward from the leaked descriptor, so the test is
    whether the path reaches /proc/self/fd/<n> at all, not where it ends up.

    Returns None for a relative path: WorkingDir must be absolute for the
    daemon to accept it, and a relative path cannot name the host's /proc.
    """
    if not raw.startswith("/"):
        return None
    segs: List[bytes] = []
    for part in raw.split("/"):
        if part == "" or part == ".":
            continue
        segs.append(part.encode("utf-8", "replace"))
    return segs


def docker_proc_fd_reference(raw: Optional[str]) -> Optional[str]:
    """Does this working directory reference a leaked runc descriptor?

    Returns the normalised /proc/.../fd/<n> prefix it references, or None.
    Case-sensitive, because Linux paths are: "/PROC/SELF/FD/7" names nothing
    and must not match.
    """
    if not raw:
        return None
    segs = docker_path_segments(raw)
    if segs is None or len(segs) < 4:
        return None
    for root in DOCKER_PROC_FD_ROOTS:
        if tuple(segs[:3]) != root:
            continue
        fd = segs[3]
        if fd and fd.isdigit() and fd.isascii():
            return "/" + "/".join(
                s.decode("utf-8", "replace") for s in segs[:4])
    return None


def docker_bind_host_side(entry: str) -> Optional[str]:
    """The host side of a HostConfig.Binds entry.

    A bind is "host:container[:opts]", so the host path is the text before
    the first colon. An entry with no colon is a named volume, not a host
    path, and names nothing on the host.
    """
    if ":" not in entry:
        return None
    return entry.split(":", 1)[0]


def docker_dangerous_host_path(raw: Optional[str]) -> Optional[str]:
    """Is this host path a takeover of the host rather than a mount?

    The host root gives the whole filesystem; the daemon socket gives the API
    that is being watched, which is a container-to-root escape in one step.
    Normalised through the same segmenter, so "//" and "/." reach the same
    verdict, and ".." is left unresolved for the same reason as above.
    """
    if not raw:
        return None
    segs = docker_path_segments(raw)
    if segs is None:
        return None
    if not segs:
        return "host_root"
    joined = b"/" + b"/".join(segs)
    if joined in DOCKER_SOCK_PATHS:
        return "docker_socket"
    return None


def docker_canonical_host(addr: str) -> str:
    """RFC 5952 canonical form of a server address, for the arming key.

    Arming is remembered per server, so two spellings of one address must
    not arm two servers: 2001:db8::1 and 2001:0db8:0:0::1 are the same node.
    This is the lesson the juniperwatch VXLAN work recorded, applied to the
    key rather than to a finding. IPv4 and hostnames pass through unchanged
    (a hostname is lowercased, since DNS is case-insensitive).
    """
    text = addr.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not _is_ipv6_literal(text):
        return text.lower()
    zone = ""
    if "%" in text:
        text, _, zone = text.partition("%")
        zone = "%" + zone
    # Expand to eight 16-bit groups, taking an embedded IPv4 tail as two.
    head, _, tail = text.rpartition(":")
    groups: List[int] = []
    body = text
    if "." in tail and _is_ipv4_literal(tail):
        octets = [int(o) for o in tail.split(".")]
        body = head + ":0:0"
        suffix = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]]
    else:
        suffix = []
    left, sep, right = body.partition("::")
    lparts = [p for p in left.split(":") if p != ""]
    rparts = [p for p in right.split(":") if p != ""]
    if suffix:
        rparts = rparts[:-2] if len(rparts) >= 2 else []
    try:
        lv = [int(p, 16) for p in lparts]
        rv = [int(p, 16) for p in rparts]
    except ValueError:
        return text.lower() + zone
    fill = 8 - len(lv) - len(rv) - len(suffix)
    if sep:
        groups = lv + [0] * max(0, fill) + rv + suffix
    else:
        groups = lv + rv + suffix
    if len(groups) != 8:
        return text.lower() + zone
    # Longest run of two or more zero groups becomes "::", leftmost on a tie.
    best_start, best_len, run_start = -1, 0, -1
    for i, g in enumerate(groups + [1]):
        if i < 8 and g == 0:
            if run_start < 0:
                run_start = i
        else:
            if run_start >= 0:
                run = i - run_start
                if run > best_len:
                    best_start, best_len = run_start, run
                run_start = -1
    parts = [format(g, "x") for g in groups]
    if best_len >= 2:
        out = (":".join(parts[:best_start]) + "::"
               + ":".join(parts[best_start + best_len:]))
    else:
        out = ":".join(parts)
    return out + zone


def docker_server_key(addr: Optional[str], port: int) -> str:
    """The identity a Docker API server is armed under."""
    return f"{docker_canonical_host(addr or '')}:{int(port or 0)}"


def docker_parse_engine_version(
        server_value: bytes) -> Optional[Tuple[int, int, int]]:
    """The engine version out of a Server: Docker/<ver> (<os>) header."""
    if not server_value:
        return None
    text = server_value.decode("latin-1", "replace").strip()
    if not text.lower().startswith("docker/"):
        return None
    ver = text[len("docker/"):].split(" ", 1)[0].strip()
    bits = ver.split("+", 1)[0].split("-", 1)[0].split(".")
    nums: List[int] = []
    for b in bits[:3]:
        if not b.isdigit() or not b.isascii():
            break
        nums.append(int(b))
    if not nums:
        return None
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def docker_authz_version_screen(
        version: Optional[Tuple[int, int, int]]) -> Optional[bool]:
    """Is this engine in the CVE-2024-41110 range?

    A SCREEN, never a verdict. It says "verify this engine", because whether
    an AuthZ plugin is loaded at all cannot be seen on the wire, and without
    one there is nothing for the bypass to bypass. None means the version
    could not be read.
    """
    if version is None:
        return None
    for low, high in DOCKER_AUTHZ_FIXED:
        if (low is None or version >= low) and version < high:
            return True
    return False


class DockerArmory:
    """Which (address, port) pairs have been seen speaking the Docker API.

    Arming is per server and outlives the flow that proved it: a response
    triad on one connection arms the server for requests seen on later ones,
    which is what makes a one-sided or sampled capture usable. Rules D2-D5
    evaluate only against armed servers, so an unrelated application exposing
    a /containers/create path cannot trip them.
    """

    def __init__(self) -> None:
        self.armed: Dict[str, Dict[str, Any]] = {}

    def arm(self, key: str, how: str,
            version: Optional[Tuple[int, int, int]] = None) -> bool:
        """Record a server as Docker. True the first time it is armed."""
        entry = self.armed.get(key)
        if entry is None:
            self.armed[key] = {"how": how, "version": version}
            return True
        if version is not None and entry.get("version") is None:
            entry["version"] = version
        if how == "response_triad" and entry.get("how") != "response_triad":
            # A triad is the stronger proof; let it replace a schema arm.
            entry["how"] = "response_triad"
        return False

    def is_armed(self, key: str) -> bool:
        return key in self.armed

    def version(self, key: str) -> Optional[Tuple[int, int, int]]:
        entry = self.armed.get(key)
        return entry.get("version") if entry else None


def docker_response_triad(
        msg: ParsedMessage) -> Optional[Tuple[int, int, int]]:
    """Is this response from a Docker daemon?

    All three headers, and a Server value beginning "Docker/". Set by the
    version middleware on every response, so a daemon cannot answer without
    them, and a non-Docker server would have to forge all three. Returns the
    engine version, which may be (0,0,0) if the value is unparseable but the
    triad is present.
    """
    server = msg.get(b"server")
    if not server or not server.lower().startswith(DOCKER_SERVER_PREFIX):
        return None
    for name in DOCKER_TRIAD_HEADERS:
        if msg.get(name) is None:
            return None
    return docker_parse_engine_version(server) or (0, 0, 0)


def docker_route(target: bytes) -> Dict[str, Any]:
    """Classify a request target as a Docker API route.

    Both route forms are recognised because moby registers each route twice,
    versioned and bare, and dockerode 5.0.1 was measured using the bare form.
    The RAW target is kept beside the path: D5 compares against the raw form,
    since Go never percent-decodes r.RequestURI.
    """
    raw = target or b""
    q = raw.find(b"?")
    path = raw[:q] if q >= 0 else raw
    query = raw[q + 1:] if q >= 0 else b""
    segs = [s for s in path.split(b"/") if s]
    versioned = bool(segs and DOCKER_VERSION_SEG_RE.match(segs[0]))
    route = b"/" + b"/".join(segs[1:] if versioned else segs)
    low = route.lower()
    return {
        "raw": raw, "path": path, "query": query, "route": route,
        "versioned": versioned,
        "is_create": low == DOCKER_CREATE_TAIL,
        "is_exec_create": low.startswith(b"/containers/")
                          and low.endswith(DOCKER_EXEC_TAIL),
        # The auth endpoint itself. Pre-fix moby withheld the body for any
        # target ENDING in /auth; post-fix it anchors the match to the front
        # with ^[^\/]*\/(v\d[\d\.]*\/)?auth.* - so a route that genuinely IS
        # the auth endpoint is the one case D5 must not report.
        "is_auth_route": low == b"/auth" or low.startswith(b"/auth/"),
        "looks_docker": low.startswith((
            b"/containers/", b"/images/", b"/networks/", b"/volumes/",
            b"/exec/", b"/swarm", b"/services/", b"/tasks", b"/secrets",
            b"/configs", b"/nodes", b"/plugins", b"/build", b"/auth",
            b"/info", b"/version", b"/_ping", b"/events", b"/system/")),
    }


def docker_body_verdict(body: bytes, content_length: Optional[int],
                        chunked: bool) -> Dict[str, Any]:
    """Decode a body and say whether the daemon would have acted on it.

    The three refusals are moby's, measured from ReadJSON, and each one means
    the request created nothing:

      * ContentLength == 0: ReadJSON returns before decoding, so the handler
        receives an empty config no matter what bytes followed. Go's server
        treats those bytes as the next pipelined request, and so does
        httpwatch, which is why this is a verdict rather than a parse.
      * a decode error, or content after the first JSON value: 400.

    A refused body is still REPORTED, because sending it was an attempt, but
    the caller caps the severity and puts daemon_verdict in the evidence. The
    alternative - staying silent - would hide a real attempt; claiming
    critical would describe a container that was never created.
    """
    if content_length == 0 and not chunked:
        return {"decoded": None, "verdict": "not_decoded_content_length_zero",
                "acted": False}
    if not body:
        return {"decoded": None, "verdict": "empty_body", "acted": False}
    value, reason = docker_json_decode(body)
    if reason is not None:
        return {"decoded": value, "verdict": reason, "acted": False}
    if not isinstance(value, dict):
        return {"decoded": value, "verdict": "not_a_json_object",
                "acted": False}
    return {"decoded": value, "verdict": None, "acted": True}


def check_docker_api_response(
        msg: ParsedMessage, armory: Optional[DockerArmory] = None,
        server_key: str = "", cfg: WatchConfig = WATCH_DEFAULTS,
        stats: Optional[Dict[str, int]] = None,
        flow_id: Optional[str] = None,
        transport: str = "http/1.1") -> List[Finding]:
    """HTTP-103: a Docker Engine API answering over cleartext.

    Arming happens here, and the finding is the posture claim: this server is
    an unauthenticated root API in the clear. httpwatch only ever parses
    cleartext, so a parsed Docker response IS cleartext by construction - the
    same reasoning HTTP-040 and HTTP-102 run on, with the same standing
    caveat for a TLS-terminating tap, recorded in the README.
    """
    findings: List[Finding] = []
    if msg.kind != "response":
        return findings
    version = docker_response_triad(msg)
    if version is None:
        return findings
    if armory is not None:
        armory.arm(server_key, "response_triad", version)
    if stats is not None:
        stats["docker_servers_armed"] = stats.get(
            "docker_servers_armed", 0) + 1
    screen = docker_authz_version_screen(version)
    ev: Dict[str, Any] = {
        "server": (msg.get(b"server") or b"").decode("latin-1", "replace")[:80],
        "api_version": (msg.get(b"api-version") or b"").decode(
            "latin-1", "replace")[:32],
        "ostype": (msg.get(b"ostype") or b"").decode("latin-1", "replace")[:32],
        "engine_version": ".".join(str(n) for n in version) if version else None,
        "server_key": server_key,
        "transport": transport,
        "authz_version_screen": screen,
        "note": "Docker Engine API reachable over cleartext HTTP. An exposed "
                "daemon API is unauthenticated root on the host and is "
                "actively mass-exploited. The three headers are set by the "
                "daemon's version middleware on every response, so this is "
                "the daemon identifying itself, not an inference.",
    }
    if screen:
        ev["authz_note"] = (
            "This engine version falls in the CVE-2024-41110 range (fixed in "
            "23.0.14, 25.0.6, 26.1.5, 27.1.1). That is a version SCREEN "
            "saying verify this engine, not a vulnerable verdict: whether an "
            "AuthZ plugin is loaded cannot be seen on the wire, and without "
            "one there is nothing for the bypass to bypass.")
    findings.append(make_finding("HTTP-103", ev, flow=flow_id))
    return findings


def _docker_cap(severity: str, acted: bool) -> str:
    """Hold a finding below critical when the daemon refused the body."""
    if acted:
        return severity
    return HIGH if severity == CRITICAL else severity


def check_docker_api_request(
        target: bytes, method: bytes, ctype: bytes, body: bytes,
        content_length: Optional[int] = None, chunked: bool = False,
        armory: Optional[DockerArmory] = None, server_key: str = "",
        cfg: WatchConfig = WATCH_DEFAULTS,
        stats: Optional[Dict[str, int]] = None,
        flow_id: Optional[str] = None, body_visible: bool = True,
        transport: str = "http/1.1") -> List[Finding]:
    """HTTP-104..107 over one request to an armed Docker API server."""
    findings: List[Finding] = []
    rt = docker_route(target or b"")
    if not rt["looks_docker"]:
        return findings

    armed = armory.is_armed(server_key) if armory is not None else False
    verdict: Dict[str, Any] = {"decoded": None, "verdict": None,
                               "acted": False}
    is_json = ctype == b"application/json"

    # Request-schema arming, for a one-way tap that never sees a response.
    # Deliberately narrow: a create body carrying both an Image string and a
    # HostConfig object. Nothing else arms on a request.
    if (not armed and cfg.docker_arm_on_request_schema
            and method.upper() == b"POST" and rt["is_create"] and is_json
            and body and body_visible):
        verdict = docker_body_verdict(body, content_length, chunked)
        decoded = verdict["decoded"]
        image, _ = docker_go_typed(decoded, "Image", str)
        hostcfg, _ = docker_go_typed(decoded, "HostConfig", dict)
        if image is not None and hostcfg is not None:
            armed = True
            if armory is not None:
                armory.arm(server_key, "request_schema")
            if stats is not None:
                stats["docker_armed_on_schema"] = stats.get(
                    "docker_armed_on_schema", 0) + 1
    if not armed:
        if stats is not None:
            stats["docker_unarmed_route_seen"] = stats.get(
                "docker_unarmed_route_seen", 0) + 1
        return findings

    reads_body = (rt["is_create"] or rt["is_exec_create"]) and is_json
    if reads_body and verdict["decoded"] is None and body and body_visible:
        verdict = docker_body_verdict(body, content_length, chunked)
    decoded = verdict["decoded"] if isinstance(verdict["decoded"], dict) else None
    acted = bool(verdict["acted"])

    # Everything the body says is read FIRST, because a type error anywhere
    # in it is a 400 from the daemon and therefore caps every finding below:
    # moby decodes into typed structs, so {"Privileged":"yes"} is an
    # UnmarshalTypeError, ReadJSON wraps it as InvalidParameter and the
    # container is never created. Emitting a critical before knowing that
    # would describe a container that does not exist.
    fd_refs: List[Tuple[str, str]] = []
    escapes: List[Dict[str, Any]] = []
    type_errors: List[str] = []
    if decoded is not None:
        wd, terr = docker_go_typed(decoded, "WorkingDir", str)
        if terr:
            type_errors.append(terr)
        ref = docker_proc_fd_reference(wd)
        if ref:
            fd_refs.append(("WorkingDir", ref))
        if rt["is_exec_create"]:
            priv, terr = docker_go_typed(decoded, "Privileged", bool)
            if terr:
                type_errors.append(terr)
            if priv:
                escapes.append({"kind": "exec_privileged", "critical": False})
        hostcfg, terr = docker_go_typed(decoded, "HostConfig", dict)
        if terr:
            type_errors.append(terr)
        if isinstance(hostcfg, dict):
            priv, terr = docker_go_typed(hostcfg, "Privileged", bool)
            if terr:
                type_errors.append(terr)
            if priv:
                escapes.append({"kind": "privileged", "critical": False})
            pid, terr = docker_go_typed(hostcfg, "PidMode", str)
            if terr:
                type_errors.append(terr)
            if isinstance(pid, str) and pid.strip().lower() == "host":
                escapes.append({"kind": "pid_mode_host", "critical": False})
            binds, terr = docker_go_typed(hostcfg, "Binds", list)
            if terr:
                type_errors.append(terr)
            for entry in (binds or []):
                if not isinstance(entry, str):
                    continue
                danger = docker_dangerous_host_path(
                    docker_bind_host_side(entry))
                if danger:
                    escapes.append({"kind": f"bind_{danger}",
                                    "host_path": entry[:160],
                                    "critical": True})
            mounts, terr = docker_go_typed(hostcfg, "Mounts", list)
            if terr:
                type_errors.append(terr)
            for entry in (mounts or []):
                if not isinstance(entry, dict):
                    continue
                mtype, _m = docker_go_typed(entry, "Type", str)
                if not isinstance(mtype, str) or mtype.lower() != "bind":
                    continue
                src, _m = docker_go_typed(entry, "Source", str)
                danger = docker_dangerous_host_path(src)
                if danger:
                    escapes.append({"kind": f"mount_{danger}",
                                    "host_path": (src or "")[:160],
                                    "critical": True})
    if type_errors:
        # The daemon refuses the whole body, so nothing in it was applied.
        acted = False
        if stats is not None:
            stats["docker_body_type_errors"] = stats.get(
                "docker_body_type_errors", 0) + 1

    base: Dict[str, Any] = {
        "route": rt["route"].decode("latin-1", "replace")[:160],
        "versioned": rt["versioned"],
        "method": (method or b"").decode("latin-1", "replace")[:16],
        "server_key": server_key,
        "transport": transport,
        "engine_version": (".".join(str(n) for n in armory.version(server_key))
                           if armory is not None
                           and armory.version(server_key) else None),
    }
    if verdict["verdict"]:
        base["daemon_verdict"] = verdict["verdict"]
    if type_errors:
        base["daemon_verdict"] = "decode_type_error_400"
        base["body_type_errors"] = type_errors[:6]

    # ---- HTTP-105 (D3): the runc Leaky Vessels working directory ----
    # Read from the DECODED body only. dockerode was measured putting
    # WorkingDir in the query string too, where the daemon ignores it, so a
    # rule reading the query would fire on an ordinary dockerode call.
    for field, ref in fd_refs:
        findings.append(make_finding("HTTP-105", dict(
            base, field=field, references=ref,
            working_dir=(docker_go_field(decoded, "WorkingDir")[0]
                         if decoded else None),
            exec_create=rt["is_exec_create"],
            note="The working directory references a leaked runc file "
                 "descriptor under /proc/self/fd. No legitimate workload "
                 "sets one there. Matched on a REFERENCE rather than on a "
                 "cleaned containment: Go's path.Clean turns the canonical "
                 "escape payload /proc/self/fd/7/../../.. into /proc, so a "
                 "containment test would drop the exploit shape it exists "
                 "to catch. This is the literal-path variant; the "
                 "malicious-image variant, where an innocuous WORKDIR is a "
                 "symlink into /proc/self/fd, never crosses the wire."),
            severity=_docker_cap(CRITICAL, acted), flow=flow_id))

    # ---- HTTP-104 (D2): a host-escape container request ----
    if escapes:
        critical = any(e["critical"] for e in escapes)
        findings.append(make_finding("HTTP-104", dict(
            base, escapes=escapes, exec_create=rt["is_exec_create"],
            note="A host-escape configuration was requested over an "
                 "unauthenticated cleartext Docker API. This states a fact "
                 "about the request, not an intent: legitimate "
                 "Docker-in-Docker CI also asks for Privileged, which is "
                 "why only a bind of the host root or of the daemon socket "
                 "reaches critical - those two hand over the host in one "
                 "step."),
            severity=_docker_cap(CRITICAL if critical else HIGH, acted),
            flow=flow_id))
    # D4 and D5 escalate when the same request also carries an escape, which
    # is the actual attack: get past the AuthZ plugin in order to create a
    # privileged or escaping container.
    chain = bool(escapes or fd_refs)

    # ---- HTTP-106 (D4): chunked JSON past a pre-fix AuthZ plugin ----
    # The application/json gate is load-bearing, not decoration: docker-java
    # streams build contexts and image loads chunked, and those carry a tar
    # media type or none at all. Without this gate they would be reported.
    if (method.upper() == b"POST" and chunked and is_json
            and not rt["is_auth_route"]):
        findings.append(make_finding("HTTP-106", dict(
            base, content_length_present=content_length is not None,
            chained_with_escape=chain,
            note="A chunked JSON body to a Docker API route. Pre-fix moby "
                 "gated the body it handed its AuthZ plugin on "
                 "r.ContentLength > 0; chunked framing makes Go report -1, "
                 "so the plugin was asked to authorize a request whose body "
                 "it never saw. Measured against moby v26.1.4 and v27.1.1. "
                 "No mainstream client sends chunked JSON: the official Go "
                 "client, docker-py 7.2.0 and dockerode 5.0.1 all frame JSON "
                 "with Content-Length. Whether an AuthZ plugin is loaded "
                 "cannot be seen on the wire, so this stays high on its own."),
            severity=CRITICAL if chain else HIGH, flow=flow_id))

    # ---- HTTP-107 (D5): an /auth-suffixed target past the same plugin ----
    # Compared against the RAW target. Go never percent-decodes
    # r.RequestURI, so only a literal tail reached pre-fix moby's HasSuffix;
    # decoding first would match %2Fauth, which the daemon would not, and
    # dockerode percent-encodes "/" in query values.
    if rt["raw"].endswith(b"/auth") and not rt["is_auth_route"]:
        findings.append(make_finding("HTTP-107", dict(
            base, raw_target=rt["raw"].decode("latin-1", "replace")[:200],
            in_query=bool(rt["query"]), chained_with_escape=chain,
            note="The raw request target ends in /auth on a route that is "
                 "not the auth endpoint. Pre-fix moby decided whether to "
                 "hand the body to its AuthZ plugin with "
                 "strings.HasSuffix(r.RequestURI, \"/auth\"), so appending "
                 "that tail - in the path or the query string - made the "
                 "daemon treat any route as the auth endpoint and withhold "
                 "the body. The post-fix regex is anchored at the front. "
                 "The official client and dockerode both percent-encode "
                 "\"/\" in queries, so a literal tail has no client source."),
            severity=CRITICAL if chain else HIGH, flow=flow_id))
    return findings


# ---------------------------------------------------------------------------
# Tier G: content-coding validation
# ---------------------------------------------------------------------------
# HTTP-090 Node2Shell / HTTP2Shell / Brotli2Shell (CVE-2026-111497).
#
# One bug under four names: an out-of-bounds write in Google's reference
# Brotli decoder. A block-switch command for a block category that declares
# only one block type has nothing to switch to; the vulnerable decoder
# returned the same status for that case as for "needs more input", kept
# buffering, and overran (CWE-252). The fixing commit, 0ed4268a, makes
# DecodeBlockTypeAndLength return BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH
# when the block type count is one or less.
#
# That error code IS the detection. We never need the trigger's internals,
# so nothing here goes near the disclosure ceiling: a patched decoder tells
# us what a vulnerable one would have done, and the stream is simply handed
# to it with the output thrown away.
#
# ARMING. A vulnerable decoder inside the sensor would make Ragnar
# exploitable by the traffic it watches, so HTTP-090 refuses to arm unless
# the decoder it is about to use is demonstrably patched. The obvious test -
# a version floor - is WRONG IN BOTH DIRECTIONS, measured here on
# 2026-11-22 against three real compiled libraries:
#
#   upstream 1.1.0, unpatched      version 1.1.0   errstr(-17) = "INVALID"
#   upstream 1.2.1, patched        version 1.2.1   errstr(-17) = BLOCK_SWITCH
#   Ubuntu 1.1.0-2ubuntu0.1        version 1.1.0   errstr(-17) = BLOCK_SWITCH
#
# The third is a distro security update dated 2026-10-25 that backports the
# fix and keeps the old version string. A floor of 1.0.10/1.1.1/1.2.1 would
# refuse to arm on a perfectly safe sensor and run blind, and "1.1.0" on its
# own says nothing either way - the same backport trap this module already
# records for X-Powered-By version posture.
#
# So the gate is a direct probe of the COMPILED library: upstream introduced
# the -17 code in the fixing commit, replacing a reserved slot, so a library
# that names it has the fix and one that answers "INVALID" does not. The
# version is recorded as an attribute and never gates. It also means a host
# whose distro has patched libbrotli needs no vendored build at all; a
# vendored one is the remedy when the probe fails, not the default.
BROTLI_BLOCK_SWITCH_CODE = -17
BROTLI_BLOCK_SWITCH_NAME = "BLOCK_SWITCH"
BROTLI_RESULT_ERROR, BROTLI_RESULT_SUCCESS = 0, 1
BROTLI_RESULT_NEEDS_MORE_INPUT, BROTLI_RESULT_NEEDS_MORE_OUTPUT = 2, 3
BROTLI_PARAM_LARGE_WINDOW = 1
BROTLI_OUT_CHUNK = 64 * 1024          # output is discarded; this never grows
BROTLI_TIME_BUDGET = 2.0              # seconds per stream, then abandoned
BROTLI_SONAMES = ("libbrotlidec.so.1", "libbrotlidec.so", "libbrotlidec.dylib")


def brotli_patched(error_string_for_minus_17: str) -> bool:
    """Does this library carry the CVE-2026-111497 fix?

    The whole arming decision, as one pure function, because that is the
    only way to test it without an unpatched library to hand. Upstream
    introduced BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH for code -17 in the
    fixing commit, replacing a reserved slot, so naming it is the evidence
    and the version is not.
    """
    return BROTLI_BLOCK_SWITCH_NAME in (error_string_for_minus_17 or "")


class BrotliArmingError(RuntimeError):
    """The decoder available is not demonstrably patched, so HTTP-090 stays
    disarmed. Raised rather than returning a flag, because a silent pass
    here is the one outcome that must not be possible."""


class BrotliProbe:
    """A libbrotli that has passed the arming probe."""

    def __init__(self, lib: Any, path: str, version: Tuple[int, int, int]):
        self.lib = lib
        self.path = path
        self.version = version
        self.decodes = 0
        self.abandoned = 0

    @property
    def version_string(self) -> str:
        return "%d.%d.%d" % self.version

    def decode_status(self, data: bytes,
                      budget: float = BROTLI_TIME_BUDGET) -> Dict[str, Any]:
        """Stream `data` through the decoder and report only how it ended.

        The output is written into one fixed buffer that is reused every
        iteration and never read, so a 23 MB body costs 64 KiB of output
        memory. The large-window extension is refused, which holds the
        window at the RFC 7932 maximum.
        """
        lib = self.lib
        state = lib.BrotliDecoderCreateInstance(None, None, None)
        if not state:
            return {"status": "no_instance"}
        self.decodes += 1
        started = time.monotonic()
        try:
            lib.BrotliDecoderSetParameter(state, BROTLI_PARAM_LARGE_WINDOW, 0)
            inbuf = (ctypes.c_ubyte * max(len(data), 1)).from_buffer_copy(
                data or b"\x00")
            next_in = ctypes.cast(inbuf, ctypes.POINTER(ctypes.c_ubyte))
            avail_in = ctypes.c_size_t(len(data))
            outbuf = (ctypes.c_ubyte * BROTLI_OUT_CHUNK)()
            total_out = ctypes.c_size_t(0)
            while True:
                if time.monotonic() - started > budget:
                    self.abandoned += 1
                    return {"status": "abandoned_time_budget",
                            "seconds": round(time.monotonic() - started, 3),
                            "bytes_consumed": len(data) - avail_in.value}
                next_out = ctypes.cast(outbuf, ctypes.POINTER(ctypes.c_ubyte))
                avail_out = ctypes.c_size_t(BROTLI_OUT_CHUNK)
                res = lib.BrotliDecoderDecompressStream(
                    state, ctypes.byref(avail_in), ctypes.byref(next_in),
                    ctypes.byref(avail_out), ctypes.byref(next_out),
                    ctypes.byref(total_out))
                consumed = len(data) - avail_in.value
                if res == BROTLI_RESULT_ERROR:
                    code = int(lib.BrotliDecoderGetErrorCode(state))
                    name = lib.BrotliDecoderErrorString(code)
                    return {"status": "error", "error_code": code,
                            "error_name": (name or b"").decode("latin-1"),
                            "bytes_consumed": consumed,
                            "bytes_out": total_out.value}
                if res == BROTLI_RESULT_SUCCESS:
                    return {"status": "success", "bytes_consumed": consumed,
                            "bytes_out": total_out.value}
                if res == BROTLI_RESULT_NEEDS_MORE_INPUT:
                    # The captured body ended mid-stream. Truncation is
                    # ordinary on a tap and is never a finding.
                    return {"status": "needs_more_input",
                            "bytes_consumed": consumed,
                            "bytes_out": total_out.value}
                # NEEDS_MORE_OUTPUT: loop, reusing the same buffer.
        finally:
            lib.BrotliDecoderDestroyInstance(state)


def arm_brotli(path: Optional[str] = None) -> BrotliProbe:
    """Load a libbrotli and prove it is patched, or refuse.

    `path` pins an explicit library; without it the host's own is tried,
    which is the right default now that distros have backported the fix.
    """
    candidates = [path] if path else list(BROTLI_SONAMES)
    errors: List[str] = []
    for cand in candidates:
        if not cand:
            continue
        try:
            lib = ctypes.CDLL(cand)
        except OSError as exc:
            errors.append(f"{cand}: {exc}")
            continue
        try:
            lib.BrotliDecoderVersion.restype = ctypes.c_uint32
            lib.BrotliDecoderErrorString.restype = ctypes.c_char_p
            lib.BrotliDecoderErrorString.argtypes = [ctypes.c_int]
            lib.BrotliDecoderGetErrorCode.restype = ctypes.c_int
            lib.BrotliDecoderGetErrorCode.argtypes = [ctypes.c_void_p]
            lib.BrotliDecoderCreateInstance.restype = ctypes.c_void_p
            lib.BrotliDecoderDestroyInstance.argtypes = [ctypes.c_void_p]
            lib.BrotliDecoderSetParameter.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
            lib.BrotliDecoderDecompressStream.restype = ctypes.c_int
            raw = int(lib.BrotliDecoderVersion())
            version = (raw >> 24, (raw >> 12) & 0xFFF, raw & 0xFFF)
            name = (lib.BrotliDecoderErrorString(
                BROTLI_BLOCK_SWITCH_CODE) or b"").decode("latin-1")
        except (AttributeError, OSError) as exc:
            errors.append(f"{cand}: missing symbol ({exc})")
            continue
        if not brotli_patched(name):
            errors.append(
                f"{cand}: version %d.%d.%d does not name the block-switch "
                f"error code (errstr(-17) = {name!r}); this decoder has not "
                f"been patched for CVE-2026-111497" % version)
            continue
        return BrotliProbe(lib, cand, version)
    raise BrotliArmingError(
        "HTTP-090 not armed: no patched libbrotli found. "
        + "; ".join(errors[:4])
        + ". A patched decoder names BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH "
          "for code -17; note a distro backport keeps its old version "
          "string, so the version is not the test.")


def has_brotli_coding(msg: ParsedMessage) -> Optional[str]:
    """Is `br` anywhere in this message's Content-Encoding coding list?"""
    for raw in msg.get_all(b"content-encoding"):
        for token in raw.split(b","):
            if token.strip().lower() == b"br":
                return raw.decode("latin-1")[:80]
    return None


def check_brotli(msg: ParsedMessage, body: bytes, body_info: Dict[str, Any],
                 probe: Optional[BrotliProbe],
                 stats: Optional[Dict[str, int]] = None) -> List[Finding]:
    """HTTP-090. Nothing happens unless a patched decoder is armed."""
    if probe is None:
        return []
    coding = has_brotli_coding(msg)
    if coding is None or not body:
        return []
    if stats is not None:
        stats["brotli_bodies"] = stats.get("brotli_bodies", 0) + 1
    result = probe.decode_status(body)
    status = result.get("status")
    if status != "error":
        # Truncation, success and a time-budget abandon are all ordinary.
        if stats is not None:
            stats["brotli_" + str(status)] = (
                stats.get("brotli_" + str(status), 0) + 1)
        return []
    if result.get("error_code") != BROTLI_BLOCK_SWITCH_CODE:
        # Every other format error is legitimate traffic or recon. The
        # published checker sends valid streams and padded malformed bodies
        # that produce other codes, and neither is pathognomonic.
        if stats is not None:
            stats["brotli_other_format_error"] = (
                stats.get("brotli_other_format_error", 0) + 1)
        return []
    ev = {
        "direction": "request" if msg.kind == "request" else "response",
        "method": (msg.method or b"").decode("latin-1") or None,
        "target": (msg.target or b"").decode("latin-1")[:200] or None,
        "status": msg.status,
        "content_encoding": coding,
        "bytes_consumed_at_error": result.get("bytes_consumed"),
        "body_length_observed": len(body),
        "body_complete": bool(body_info.get("complete")),
        "body_truncated_at_cap": bool(body_info.get("truncated")),
        "framing": body_info.get("framing"),
        "decoder_error": result.get("error_name"),
        "decoder_version": probe.version_string,
        "decoder_path": probe.path,
        "body_digest": redact(body),
        "note": "A patched decoder rejected this stream as a block switch "
                "for a category declaring one block type - the exact "
                "condition an unpatched decoder mistook for 'needs more "
                "input' before overrunning. No encoder produces it. The "
                "decompressed output is discarded and never logged. This "
                "records an attack on the wire, not a compromised host.",
    }
    return [make_finding("HTTP-090", ev)]


# ---------------------------------------------------------------------------
# Tier A + B + C: rules over one HTTP/1 message
# ---------------------------------------------------------------------------

CRED_USER_KEYS = frozenset(
    b"username user userid user_id login loginname uname email".split())
CRED_PASS_KEYS = frozenset(
    b"password passwd pwd pass passwort userpassword".split())

RANGE_OVERFLOW_THRESHOLD = 1 << 63
MS15_034_EXACT = (1 << 64) - 1

GNMI_PATH_MARKERS = (b"/gnmi.gNMI/", b"/gnoi.")


def _parse_range_values(value: bytes) -> List[Tuple[Optional[int], Optional[int]]]:
    """Parse a Range field value into (first, last) pairs.

    Deliberately tolerant: whitespace inside the value and a missing unit are
    known evasions of the naive content-match signatures published in 2015.
    The rule reads the parsed integer, never the string.
    """
    out: List[Tuple[Optional[int], Optional[int]]] = []
    v = value.strip()
    eq = v.find(b"=")
    if eq >= 0:
        v = v[eq + 1:]
    for part in v.split(b","):
        p = part.strip(b" \t")
        if not p:
            continue
        dash = p.find(b"-")
        if dash < 0:
            continue
        a = p[:dash].strip(b" \t")
        b = p[dash + 1:].strip(b" \t")
        first = int(a) if a.isdigit() else None
        last = int(b) if b.isdigit() else None
        out.append((first, last))
    return out


def check_range_overflow(msg: ParsedMessage) -> List[Finding]:
    findings = []
    for raw in msg.get_all(b"range"):
        for first, last in _parse_range_values(raw):
            if last is not None and last >= RANGE_OVERFLOW_THRESHOLD:
                findings.append(make_finding(
                    "HTTP-020",
                    {
                        "range_last": last,
                        "range_first": first,
                        "exact_ms15_034": last == MS15_034_EXACT,
                        "target": msg.target.decode("latin-1") if msg.target else None,
                        "note": "No resource is 2**63 bytes long; the value has "
                                "no benign reading. Reported whether or not the "
                                "target is patched - the attempt is the event.",
                    }))
    return findings


def check_accept_encoding(msg: ParsedMessage) -> List[Finding]:
    """CVE-2021-31166: empty list element after an unknown content-coding.

    Honest edge, carried in the finding: RFC 9110 list syntax lets a
    recipient ignore empty elements, so ',,' is legal and this is not a
    grammar violation on its own. Requiring at least one unknown coding
    before it removes the remaining benign cases. A trigger built from some
    other invalid token would be missed; the miss is the safe direction.
    """
    findings = []
    for raw in msg.get_all(b"accept-encoding"):
        parts = [p.strip(b" \t") for p in raw.split(b",")]
        if not any(p == b"" for p in parts):
            continue
        unknown = [p.split(b";")[0].lower() for p in parts if p]
        unknown = [u for u in unknown if u and u not in KNOWN_CODINGS]
        if not unknown:
            continue
        findings.append(make_finding(
            "HTTP-021",
            {
                "accept_encoding": raw.decode("latin-1")[:200],
                "unknown_codings": [u.decode("latin-1") for u in unknown],
                "empty_elements": sum(1 for p in parts if p == b""),
                "note": "Empty list element after unknown codings, the public "
                        "crash shape. Whether the host runs a vulnerable "
                        "http.sys is not observable.",
            }))
    return findings


def check_host(msg: ParsedMessage) -> List[Finding]:
    findings = []
    hosts = msg.get_all(b"host")
    if len(hosts) > 1:
        findings.append(make_finding("HTTP-011", {
            "reason": "multiple_host_headers",
            "hosts": [h.decode("latin-1")[:100] for h in hosts],
        }))
        return findings
    target = msg.target or b""
    if b"://" in target:
        rest = target.split(b"://", 1)[1]
        authority = rest.split(b"/", 1)[0]
        if b"@" in authority:
            authority = authority.split(b"@", 1)[1]
        if hosts and authority and authority.lower() != hosts[0].lower():
            findings.append(make_finding("HTTP-011", {
                "reason": "absolute_uri_host_mismatch",
                "target_authority": authority.decode("latin-1")[:100],
                "host_header": hosts[0].decode("latin-1")[:100],
            }))
    return findings


def _b64_or_hex(value: bytes) -> bool:
    if not value:
        return False
    return bool(re.match(rb"^[A-Za-z0-9+/=_\-]+$", value))


def parse_cookie(raw: bytes) -> List[Tuple[bytes, bytes]]:
    out = []
    for part in raw.split(b";"):
        p = part.strip(b" \t")
        if not p:
            continue
        eq = p.find(b"=")
        if eq < 0:
            continue
        out.append((p[:eq].strip(), p[eq + 1:].strip()))
    return out


def check_credentials(msg: ParsedMessage, body: bytes,
                      service: Optional[str]) -> List[Finding]:
    """Tier C credential rules. Nothing here ever logs a secret."""
    findings: List[Finding] = []
    suppressed = SERVICE_SUPPRESS.get(service or "", ())

    # HTTP-040 Basic auth
    for raw in msg.get_all(b"authorization") + msg.get_all(b"proxy-authorization"):
        if raw[:6].lower() == b"basic ":
            import base64
            token = raw[6:].strip()
            user = None
            try:
                decoded = base64.b64decode(token + b"=" * (-len(token) % 4),
                                           validate=False)
                if b":" in decoded:
                    user = decoded.split(b":", 1)[0].decode("latin-1")
            except Exception:
                pass
            if "HTTP-040" not in suppressed:
                findings.append(make_finding("HTTP-040", {
                    "username": user,
                    "credential": redact(token),
                    "service": service,
                }))

    # HTTP-043 / HTTP-042 cookie credentials. One observation, one finding:
    # when the FS triple matches exactly, the generic rule stands down.
    for raw in msg.get_all(b"cookie"):
        pairs = parse_cookie(raw)
        keys = {k.lower() for k, _ in pairs}
        vals = {k.lower(): v for k, v in pairs}
        fs_triple = {b"username", b"password", b"gsessionid"}
        if fs_triple <= keys and all(_b64_or_hex(vals[k]) for k in fs_triple):
            # NOT gated on POST. The advisory describes the cookie as sent
            # "with every POST", but the defect is the cookie itself and a
            # browser returns it on every request to the path - the
            # credentials cross on GETs too. Gating on method would narrow
            # detection for a reason the defect does not support; the method
            # is recorded as evidence instead.
            findings.append(make_finding("HTTP-043", {
                "method": (msg.method or b"").decode("latin-1"),
                "target": (msg.target or b"").decode("latin-1")[:120],
                "username_cookie": redact(vals[b"username"]),
                "password_cookie": redact(vals[b"password"]),
                "session_cookie": redact(vals[b"gsessionid"]),
                "device_hint": "FS S3150-8T2F web UI shape",
                "note": "Version is not readable from the wire: verify this "
                        "device against firmware 2.2.0D, do not assume "
                        "vulnerable.",
            }))
            continue
        has_user = keys & CRED_USER_KEYS
        has_pass = keys & CRED_PASS_KEYS
        if has_user and has_pass:
            findings.append(make_finding("HTTP-042", {
                "username_key": sorted(k.decode() for k in has_user),
                "password_key": sorted(k.decode() for k in has_pass),
                "credential": redact(vals[sorted(has_pass)[0]]),
            }))

    # HTTP-041 form password
    ctype = (msg.get(b"content-type") or b"").lower()
    if (msg.kind == "request" and body
            and b"application/x-www-form-urlencoded" in ctype
            and "HTTP-041" not in suppressed):
        for part in body.split(b"&"):
            eq = part.find(b"=")
            if eq < 0:
                continue
            k = part[:eq].strip().lower()
            v = part[eq + 1:]
            if k in CRED_PASS_KEYS and v:
                findings.append(make_finding("HTTP-041", {
                    "field": k.decode(),
                    "credential": redact(v),
                    "service": service,
                }))
                break

    # HTTP-044 credentials in the target
    target = msg.target or b""
    if b"://" in target:
        authority = target.split(b"://", 1)[1].split(b"/", 1)[0]
        if b"@" in authority:
            userinfo = authority.split(b"@", 1)[0]
            findings.append(make_finding("HTTP-044", {
                "reason": "userinfo_in_absolute_uri",
                "username": userinfo.split(b":")[0].decode("latin-1"),
                "credential": redact(userinfo),
            }))
    q = target.find(b"?")
    if q >= 0:
        for part in target[q + 1:].split(b"&"):
            eq = part.find(b"=")
            if eq < 0:
                continue
            if part[:eq].strip().lower() in CRED_PASS_KEYS and part[eq + 1:]:
                findings.append(make_finding("HTTP-044", {
                    "reason": "password_in_query_string",
                    "field": part[:eq].decode("latin-1"),
                    "credential": redact(part[eq + 1:]),
                }, confidence=HEURISTIC))
                break

    if msg.method == b"TRACE":
        findings.append(make_finding("HTTP-045", {
            "target": target.decode("latin-1")[:200]}))
    return findings


# ---------------------------------------------------------------------------
# Tier T detection
# ---------------------------------------------------------------------------
# The marker tables. Each value is the exact bytes a tool's own source sets,
# grepped on 2026-12-02; the comment names the file and fork read. Keys are
# lowercased because a product token differing only in case is still the
# tool and nothing legitimate uses these names - the FP risk runs the other
# way, toward missing a renamed tool, never toward a false hit.
TOOL_MARKER_AGENT_UAS: Dict[bytes, Tuple[str, str, str]] = {
    # first product name -> (tool, source read, marker as shown)
    b"artex-enrich": (
        "ARTEX", "enrich/enrich.go (jiwoochris/artex-global)",
        "artex-enrich/<ver>"),
    # AntiFox is an open-source ARTEX FORK used in real intrusions (Arctic
    # Wolf, Nov 10 and Dec 3 2026). It renamed the product token, which is
    # exactly the failure mode this register has: the parent's row does not
    # cover a fork, and HTTP-109 saw nothing. Sent by its web-asset probe.
    # Read from source; AntiFox was not run, and Arctic Wolf's reports do
    # not list this User-Agent, so it is not confirmed in an attack.
    b"antifox-enrich": (
        "AntiFox (ARTEX fork)",
        "enrich/enrich.go (AntiFox-AI/antifox)",
        "antifox-enrich/<ver>"),
    b"norma": (
        "norma (ARTEX agent library)",
        "tool/webfetch.go (Autumn-27/norma)", "norma/<ver>"),
    b"hexstrike-http-framework": (
        "HexStrike", "hexstrike_server.py (0x4m4/hexstrike-ai)",
        "HexStrike-HTTP-Framework/<ver>"),
    b"hexstrike-browseragent": (
        "HexStrike", "hexstrike_server.py (0x4m4/hexstrike-ai)",
        "HexStrike-BrowserAgent/<ver>"),
    # T01 + PentestCode. Both forms reduce to this one product name because
    # parse_user_agent takes the token up to the FIRST slash: the bare
    # 'pentestcode' (sent when a page fetch meets a 403 challenge and the
    # tool retries) and the versioned 'pentestcode/<channel>/<version>/cli'.
    # That versioned form has three slashes, so a strict RFC 9110 product
    # parser would reject it outright - splitting on the first slash is what
    # keeps it visible, and a bite mutation holds that behaviour down.
    b"pentestcode": (
        "PentestCode",
        "installation/index.ts, tool/webfetch.ts (s0ld13rr/pentestcode)",
        "pentestcode or pentestcode/<channel>/<version>/cli"),
    b"redamon-aisurfacerecon": (
        "RedAmon", "recon/project_settings.py (samugit83/redamon)",
        "RedAmon-AISurfaceRecon/<ver>"),
    b"redamon-cachepoison": (
        "RedAmon", "recon/cache_scan/scanner.py (samugit83/redamon)",
        "RedAmon-CachePoison/<ver>"),
    b"bugtraceai": (
        "BugTraceAI", "tools/discovery.py (BugTraceAI/BugTraceAI-API), "
        "go-xss-fuzzer (BugTraceAI/BugTraceAI-CLI)", "BugTraceAI/<ver>"),
    b"bugtraceai-api": (
        "BugTraceAI", "lib/openapi.py (BugTraceAI/BugTraceAI-API)",
        "BugTraceAI-API/<ver>"),
    b"bugtraceai-authprobe": (
        "BugTraceAI", "tools/auth_probe.py (BugTraceAI/BugTraceAI-API)",
        "BugTraceAI-AuthProbe/<ver>"),
    b"bugtraceai-authzprobe": (
        "BugTraceAI", "tools/authz_probe.py (BugTraceAI/BugTraceAI-API)",
        "BugTraceAI-AuthzProbe/<ver>"),
    b"cyberstrike": (
        "CyberStrike", "tool/webfetch.ts (CyberStrikeus/CyberStrike)",
        "cyberstrike"),
}
# Whole comment element: Mozilla/5.0 (compatible; RedAmon-JsRecon/1.0)
TOOL_MARKER_REDAMON_COMMENT = re.compile(
    rb"redamon(?:-jsrecon)?/[0-9][0-9.]{0,15}", re.I)
# HTTP-137: fixed canaries. Reserved .invalid / .test names never resolve.
TOOL_MARKER_CANARY_HOST = b"evil.pentestswarm.invalid"
TOOL_MARKER_CANARY_REDAMON = re.compile(
    rb"rdmn[0-9a-f]{10}\.redamon-poc\.invalid")
TOOL_MARKER_CANARY_REDAMON_FWD = re.compile(
    rb"host=rdmn[0-9a-f]{10}\.redamon-poc\.invalid;proto=https")
TOOL_MARKER_CANARY_HEADERS = frozenset({
    b"x-forwarded-host", b"x-host", b"x-forwarded-server",
    b"x-http-host-override", b"forwarded", b"x-original-host",
    b"x-host-override", b"x-forwarded-host-override"})
TOOL_MARKER_CANARY_QUERY = {
    b"https://evil.pentestswarm.invalid/pstest": "Pentest-Swarm-AI",
    b'pstest"><x-ps-reflect>': "Pentest-Swarm-AI",
    b"pstest\r\nX-Pentestswarm-CRLF: injected": "Pentest-Swarm-AI",
    b"https://evil.bugtraceai.test/redirect-probe": "BugTraceAI",
    b"pp_bugtrace_12345": "BugTraceAI",
}
TOOL_MARKER_XSS = b"<hexstrikeXSSTest123>"
TOOL_MARKER_WEBSHELL_UA_PREFIX = b"cyberstrikeai-webshell/"
TOOL_MARKER_IMPLANT_HEADER = b"x-implant-token"

# T05 (HTTP-135): PentestCode's injection-probe defaults, from the preflight's
# marker register (s0ld13rr/pentestcode at commit 6565a0c, Dec 1 2026, MIT;
# packages/opencode/src/tool/inject-probe.ts). The tool assembles these from
# two constants - a nonce prefix and a math marker - so they are rebuilt from
# those constants here rather than pasted as finished strings: that is what
# the source cross-check compares, and a release that changes a constant
# changes this register in one place.
#
# PentestCode itself was NOT cloned, downloaded or run for this build. Censys
# tied it to a live malware campaign on 2026-12-22, and every value the rule
# needs was already fixed by the preflight, so retaining the agent would buy
# the detector nothing. The register is therefore source-read via the
# preflight, not wire-confirmed by this module - stated in the README.
TOOL_MARKER_PCTST_NONCE = b"pctst"
TOOL_MARKER_PCTST_MATH_MARKER = b"7919*6841"
# Six command/tag payloads. The tag is the nonce in angle brackets; the five
# command forms each echo the nonce with a different shell separator.
TOOL_MARKER_PCTST_TAG: FrozenSet[bytes] = frozenset({
    b"<" + TOOL_MARKER_PCTST_NONCE + b"tag>",
    b"; echo " + TOOL_MARKER_PCTST_NONCE + b"cmd",
    b"| echo " + TOOL_MARKER_PCTST_NONCE + b"cmd",
    b"$(echo " + TOOL_MARKER_PCTST_NONCE + b"cmd)",
    b"& echo " + TOOL_MARKER_PCTST_NONCE + b"cmd &",
    b"|| echo " + TOOL_MARKER_PCTST_NONCE + b"cmd",
})
# Nine template-injection probes, one per engine syntax, all wrapping the
# same multiplication so a reflected product proves evaluation.
TOOL_MARKER_PCTST_MATH: FrozenSet[bytes] = frozenset({
    b"{{" + TOOL_MARKER_PCTST_MATH_MARKER + b"}}",
    b"${" + TOOL_MARKER_PCTST_MATH_MARKER + b"}",
    b"<%= " + TOOL_MARKER_PCTST_MATH_MARKER + b" %>",
    b"#{" + TOOL_MARKER_PCTST_MATH_MARKER + b"}",
    b"{{= " + TOOL_MARKER_PCTST_MATH_MARKER + b"}}",
    b"${{" + TOOL_MARKER_PCTST_MATH_MARKER + b"}}",
    b"{" + TOOL_MARKER_PCTST_MATH_MARKER + b"}",
    b"<#assign x=" + TOOL_MARKER_PCTST_MATH_MARKER + b">${x}",
    b"{%set x=" + TOOL_MARKER_PCTST_MATH_MARKER + b"%}{{x}}",
})
TOOL_MARKER_PCTST_ALL = TOOL_MARKER_PCTST_TAG | TOOL_MARKER_PCTST_MATH
# '; echo pctstcmd' in a Cookie breaks at its OWN semicolon, so the second
# half arrives as a nameless pair with no '='. Matched as a whole pair.
TOOL_MARKER_PCTST_SPLIT = b"echo " + TOOL_MARKER_PCTST_NONCE + b"cmd"
# Two numbers are weaker evidence than a nonce: another tool could pick the
# same multiplication, so a template hit does not get named as this tool.
TOOL_MARKER_PCTST_TEMPLATE_NOTE = (
    "A template probe carries only the multiplication, not the tool's "
    "nonce, so this names a PentestCode DEFAULT template probe rather than "
    "the tool itself - another scanner could choose the same two numbers.")
TOOL_MARKER_EDITABLE_NOTE = (
    "This marker is the tool's default and an operator edits it in one "
    "line; a quiet sensor is never proof of absence. Tool-agnostic rules "
    "(rpcwatch DCSync, the structural httpwatch rules) are the backstop.")

# ---------------------------------------------------------------------------
# T06: HTTP-136 Oktos agent beacon, default profile
# ---------------------------------------------------------------------------
# Oktos is a post-exploitation framework with an MCP server and built-in AI
# tasking, reported in intrusions against Indonesian payment gateways and in
# a campaign against 60+ e-commerce and gambling sites. The values below are
# read from SOCRadar's packet captures of a live agent in its lab, and the
# project's own screenshots independently confirm the cookie placement, the
# SESSID name and the ID format.
#
# The release was NEVER downloaded or run for this rule: it is a closed-source
# binary that bundles mimikatz. Nothing here needed it - every byte the rule
# matches is in a published capture.
#
# Not one of these fields is unusual on its own. A jQuery path, a Google
# Referer, a localhost Origin and a session cookie are all ordinary traffic
# separately, which is why the rule requires EVERY field of ONE stage on ONE
# request, and why it reads headers and the request-target only.
OKTOS_POLL_PATHS = frozenset({
    b"/v1/status", b"/favicon.ico", b"/static/logo.png",
    b"/jquery-3.3.1.min.js"})
OKTOS_RESULT_PATHS = frozenset({b"/upload", b"/submit.php", b"/v1/data"})
# '_' is NOT the fixed nine digits the published description claims. Across
# nine captured polls it rises by 5,000 to 10,531 each time, which fits
# milliseconds of host uptime (an inference from the numbers, not a stated
# fact). Nine digits would cover only hosts up between about 28 hours and
# 11.6 days, so a nine-digit rule would miss long-running servers - and most
# of the leaked victim list is servers. The 12-digit CEILING is what keeps
# ordinary jQuery traffic out: jQuery's own cache-buster is a 13-digit epoch
# in milliseconds. Whole query, both parameters, in this order.
OKTOS_QUERY_RE = re.compile(rb"_=[0-9]{1,12}&cb=[a-z0-9]{4}")
# <hostname>-<4 digits>. The hostname may hold dots (web01.example.net-0042
# is a real shape) and 253 is the DNS name ceiling. Readable, not opaque:
# the project's session screenshot shows DESKTOP-OF61LQI-4987.
OKTOS_SESS_RE = re.compile(rb"[A-Za-z0-9._-]{1,253}-[0-9]{4}")
# RFC 6265 4.1.1 cookie-name is case-SENSITIVE, so this is an exact compare;
# PHPSESSID is a different cookie and stays silent.
OKTOS_COOKIE_NAME = b"SESSID"
OKTOS_POLL_REFERER = b"https://www.google.com/"
OKTOS_RESULT_ORIGIN = b"https://127.0.0.1"
OKTOS_RESULT_CTYPE = b"application/json"
OKTOS_NOTE = (
    "A hit means the SOURCE host is running an Oktos agent and is already "
    "compromised; the agent_hostname names the machine to isolate. The "
    "request body is never read or logged. This is the default profile "
    "only - the builder has a switch that randomises every field of it.")


def parse_user_agent(ua: bytes) -> Tuple[List[bytes], List[bytes]]:
    """(product names, comment elements) from a User-Agent (RFC 9110 5.5.3).

    A User-Agent is product (RWS (product | comment))*. A product is
    token["/" token]; the name is the token before the slash. A comment is
    parenthesised, may nest, and backslash-escapes the next byte; its
    elements are separated by ';'. Only what the two rules need is kept: the
    product names in order (T01 reads the first) and the comment elements
    (T03 reads them). Nothing here normalises case - the callers lowercase
    when they compare.
    """
    products: List[bytes] = []
    comments: List[bytes] = []
    i, n = 0, len(ua)
    while i < n:
        c = ua[i:i + 1]
        if c in b" \t":
            i += 1
            continue
        if c == b"(":
            # Collect comment elements, splitting on an UNESCAPED ';' only:
            # a backslash escapes the next byte (RFC 9110), so "\\;" is a
            # literal ';' inside one element, not a separator.
            depth = 0
            elems: List[bytearray] = [bytearray()]
            while i < n:
                ch = ua[i:i + 1]
                if ch == b"\\" and i + 1 < n:
                    elems[-1] += ua[i + 1:i + 2]
                    i += 2
                    continue
                if ch == b"(":
                    depth += 1
                    if depth == 1:
                        i += 1
                        continue
                elif ch == b")":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                if ch == b";" and depth == 1:
                    elems.append(bytearray())
                    i += 1
                    continue
                elems[-1] += ch
                i += 1
            for el in elems:
                s = bytes(el).strip()
                if s:
                    comments.append(s)
        else:
            j = i
            while j < n and ua[j:j + 1] not in b" \t(":
                j += 1
            name = ua[i:j].split(b"/", 1)[0]
            if name:
                products.append(name)
            i = j
    return products, comments


def tool_marker_query_hit(target: bytes) -> Optional[Dict[str, Any]]:
    """A query parameter whose WHOLE decoded value is the XSS probe token.

    The tool writes the token raw into a query value and Python requests
    percent-encodes '<' and '>' on the wire, so the match is on the decoded
    value. The parameter NAME is the target's own form field, so it is not
    constrained. Separator is '&' only (WHATWG form-urlencoded, and what
    HexStrike joins with); bodies are never read.
    """
    q = (target or b"").split(b"?", 1)
    if len(q) < 2:
        return None
    for pair in q[1].split(b"&"):
        if not pair:
            continue
        eq = pair.find(b"=")
        if eq < 0:
            continue
        if urldecode(pair[eq + 1:]) == TOOL_MARKER_XSS:
            return {"param": urldecode(pair[:eq]).decode(
                "latin-1", "replace")[:64]}
    return None


def tool_marker_canary_hit(target, header_pairs):
    """HTTP-137: a tool's fixed canary as a WHOLE header or query value."""
    for n, v in header_pairs:
        n = n.lower()
        v = v.strip()
        if n == b"origin" and v == b"https://" + TOOL_MARKER_CANARY_HOST:
            return {"tool": "Pentest-Swarm-AI", "carrier": "origin", "marker": v}
        if n in TOOL_MARKER_CANARY_HEADERS:
            if v == TOOL_MARKER_CANARY_HOST:
                return {"tool": "Pentest-Swarm-AI",
                        "carrier": n.decode("latin-1"), "marker": v}
            if (TOOL_MARKER_CANARY_REDAMON.fullmatch(v)
                    or TOOL_MARKER_CANARY_REDAMON_FWD.fullmatch(v)):
                return {"tool": "RedAmon",
                        "carrier": n.decode("latin-1"), "marker": v}
    q = (target or b"").split(b"?", 1)
    for pair in (q[1].split(b"&") if len(q) > 1 else ()):
        name, eq, value = pair.partition(b"=")
        tool = TOOL_MARKER_CANARY_QUERY.get(urldecode(value)) if eq else None
        if tool:
            return {"tool": tool, "carrier": "query", "marker": urldecode(value)}
    return None


def tool_marker_pentestcode_hit(
        target: bytes,
        header_pairs: Sequence[Tuple[bytes, bytes]],
) -> Optional[Dict[str, Any]]:
    """A PentestCode probe default as a WHOLE query or cookie value.

    Two carriers, decoded differently because the wire differs:

      - QUERY: the tool replaces an entire parameter value, and the HTTP
        client percent-encodes it (and writes spaces as '+'), so the match is
        on the decoded value. Separator '&' only, as in the HexStrike rule.
      - COOKIE: a cookie value is sent RAW, so no decoding happens here.
        Every Cookie header field is read, not just the first: h2c may split
        the cookie list across several fields, which RFC 9113 8.2.3 allows.

    Whole-value only. The tool overwrites the entire parameter, so a
    substring test would buy no coverage and would fire on any page that
    merely quotes one of these strings. Bodies are never read - Tier T does
    not search them, so a marked form or JSON body is silent by design.
    """
    # --- query -----------------------------------------------------------
    q = (target or b"").split(b"?", 1)
    if len(q) > 1:
        for pair in q[1].split(b"&"):
            if not pair:
                continue
            eq = pair.find(b"=")
            if eq < 0:
                continue
            value = urldecode(pair[eq + 1:])
            if value in TOOL_MARKER_PCTST_ALL:
                return {
                    "carrier": "query",
                    "param": urldecode(pair[:eq]).decode(
                        "latin-1", "replace")[:64],
                    "marker": value.decode("latin-1", "replace")[:80],
                    "template_only": value in TOOL_MARKER_PCTST_MATH,
                }
    # --- cookie ----------------------------------------------------------
    for n, v in header_pairs:
        if n.lower() != b"cookie":
            continue
        for pair in v.split(b";"):
            pair = pair.strip()
            if not pair:
                continue
            name, eq, value = pair.partition(b"=")
            if eq and value.strip() in TOOL_MARKER_PCTST_ALL:
                hit = value.strip()
                return {
                    "carrier": "cookie",
                    "param": name.strip().decode(
                        "latin-1", "replace")[:64],
                    "marker": hit.decode("latin-1", "replace")[:80],
                    "template_only": hit in TOOL_MARKER_PCTST_MATH,
                }
            if pair == TOOL_MARKER_PCTST_SPLIT:
                # The '; echo pctstcmd' payload, cut in half by the cookie
                # separator it contains. Reported as the payload it came
                # from, not as the fragment on the wire.
                return {
                    "carrier": "cookie",
                    "param": "",
                    "marker": "; echo "
                              + TOOL_MARKER_PCTST_NONCE.decode("ascii")
                              + "cmd",
                    "split_at_cookie_separator": True,
                    "template_only": False,
                }
    return None


def _oktos_header(header_pairs: Sequence[Tuple[bytes, bytes]],
                  name: bytes) -> Optional[bytes]:
    """First header field with this (lowercase) name, value unchanged."""
    for n, v in header_pairs:
        if n.lower() == name:
            return v
    return None


def oktos_cookie_session(
        header_pairs: Sequence[Tuple[bytes, bytes]]) -> Optional[bytes]:
    """The agent's hostname, when the request carries its lone SESSID cookie.

    EXACTLY ONE cookie, named SESSID, whose value is <hostname>-<4 digits>.
    "Exactly one" is a condition, not decoration: a browser session on a real
    site arrives beside other cookies, and the agent sends only its own.

    Every Cookie header field is read and their pairs pooled, which IS the
    join h2c needs - RFC 9113 8.2.3 lets a cookie list be split across
    several fields, and counting per-field would see one cookie twice.
    """
    pairs: List[bytes] = []
    for n, v in header_pairs:
        if n.lower() != b"cookie":
            continue
        for pair in v.split(b";"):
            pair = pair.strip()
            if pair:
                pairs.append(pair)
    if len(pairs) != 1:
        return None
    name, eq, value = pairs[0].partition(b"=")
    if not eq or name.strip() != OKTOS_COOKIE_NAME:
        return None
    value = value.strip()
    if not OKTOS_SESS_RE.fullmatch(value):
        return None
    return value.rsplit(b"-", 1)[0]


def tool_marker_oktos_hit(
        method: bytes,
        target: bytes,
        header_pairs: Sequence[Tuple[bytes, bytes]],
) -> Optional[Dict[str, Any]]:
    """One Oktos beacon stage, every field of it, on one request.

    Two stages, one code, because they are the same agent in the same
    profile: the GET poll that asks for work and the POST upload that
    returns output. The stage rides as evidence - `result` means the agent
    has already sent something back.

    The method is a condition, not a hint. A GET to /upload or a POST to
    /favicon.ico is not this agent, and without the method the two stages
    would blur into one looser rule.
    """
    m = (method or b"").upper()
    path, _, query = (target or b"").partition(b"?")
    if m == b"GET":
        if path not in OKTOS_POLL_PATHS:
            return None
        if not OKTOS_QUERY_RE.fullmatch(query):
            return None
        if _oktos_header(header_pairs, b"referer") != OKTOS_POLL_REFERER:
            return None
        stage = "poll"
    elif m == b"POST":
        if path not in OKTOS_RESULT_PATHS:
            return None
        if query:
            return None
        if _oktos_header(header_pairs, b"origin") != OKTOS_RESULT_ORIGIN:
            return None
        ctype = _oktos_header(header_pairs, b"content-type") or b""
        # RFC 9110 8.3: media-type is type/subtype with optional parameters,
        # so a charset is fine and only the type itself is compared.
        if ctype.split(b";", 1)[0].strip().lower() != OKTOS_RESULT_CTYPE:
            return None
        stage = "result"
    else:
        return None
    host = oktos_cookie_session(header_pairs)
    if host is None:
        return None
    return {"stage": stage, "path": path, "hostname": host}


def tool_marker_implant_hit(
        header_pairs: Sequence[Tuple[bytes, bytes]]) -> Optional[int]:
    """Length of the X-Implant-Token value if the header is present.

    Presence, case-insensitive. Only the length is returned; the token is a
    credential and is never logged, matching rpcwatch's rule.
    """
    for n, v in header_pairs:
        if n.lower() == TOOL_MARKER_IMPLANT_HEADER:
            return len(v)
    return None


def check_tool_markers(header_pairs: Sequence[Tuple[bytes, bytes]],
                       target: bytes,
                       flow_id: Optional[str] = None,
                       method: bytes = b"") -> List[Finding]:
    """Tier T over one request's headers and request-target.

    One function for both transports: HTTP/1.1 passes msg.headers and
    msg.target, h2c passes its decoded HPACK header list and :path. The
    User-Agent is the first header so named; the request-target is the path.
    """
    out: List[Finding] = []
    ua: Optional[bytes] = None
    for n, v in header_pairs:
        if n.lower() == b"user-agent":
            ua = v
            break
    if ua:
        products, comments = parse_user_agent(ua)
        if products:
            hit = TOOL_MARKER_AGENT_UAS.get(products[0].lower())
            if hit:
                tool, repo, marker = hit
                out.append(make_finding("HTTP-109", {
                    "tool": tool, "marker": marker,
                    "ua_product": products[0].decode(
                        "latin-1", "replace")[:64],
                    "source_repo": repo,
                    "note": TOOL_MARKER_EDITABLE_NOTE}, flow=flow_id))
        for el in comments:
            if TOOL_MARKER_REDAMON_COMMENT.fullmatch(el.strip()):
                out.append(make_finding("HTTP-109", {
                    "tool": "RedAmon",
                    "marker": el.decode("latin-1", "replace")[:64],
                    "source_repo": "recon/main_recon_modules (samugit83/redamon)",
                    "note": TOOL_MARKER_EDITABLE_NOTE}, flow=flow_id))
                break
            if el.lower().startswith(TOOL_MARKER_WEBSHELL_UA_PREFIX):
                out.append(make_finding("HTTP-111", {
                    "tool": "CyberStrikeAI",
                    "marker": el.decode("latin-1", "replace")[:64],
                    "source_repo":
                        "internal/handler/webshell.go (Sycun/CyberStrikeAI)",
                    "note": TOOL_MARKER_EDITABLE_NOTE}, flow=flow_id))
                break
    qh = tool_marker_query_hit(target)
    if qh:
        out.append(make_finding("HTTP-110", {
            "tool": "HexStrike",
            "marker": TOOL_MARKER_XSS.decode("ascii"),
            "param": qh["param"],
            "source_repo":
                "hexstrike_server.py run_active_tests (0x4m4/hexstrike-ai)",
            "note": TOOL_MARKER_EDITABLE_NOTE}, flow=flow_id))
    ch = tool_marker_canary_hit(target, header_pairs)
    if ch:
        out.append(make_finding("HTTP-137", {
            "tool": ch["tool"], "carrier": ch["carrier"],
            "marker": ch["marker"].decode("latin-1", "replace")[:80],
            "note": TOOL_MARKER_EDITABLE_NOTE}, flow=flow_id))
    ph = tool_marker_pentestcode_hit(target, header_pairs)
    if ph:
        ev: Dict[str, Any] = {
            "tool": "PentestCode",
            "marker": ph["marker"],
            "carrier": ph["carrier"],
            "param": ph["param"],
            "source_repo":
                "tool/inject-probe.ts (s0ld13rr/pentestcode)",
            "note": TOOL_MARKER_EDITABLE_NOTE,
        }
        if ph.get("split_at_cookie_separator"):
            ev["split_at_cookie_separator"] = True
        if ph["template_only"]:
            ev["attribution"] = "PentestCode default template probe"
            ev["note"] = (TOOL_MARKER_PCTST_TEMPLATE_NOTE + " "
                          + TOOL_MARKER_EDITABLE_NOTE)
        out.append(make_finding("HTTP-135", ev, flow=flow_id))
    kh = tool_marker_oktos_hit(method, target, header_pairs)
    if kh:
        out.append(make_finding("HTTP-136", {
            "tool": "Oktos",
            "stage": kh["stage"],
            "path": kh["path"].decode("latin-1", "replace")[:128],
            "agent_hostname": kh["hostname"].decode(
                "latin-1", "replace")[:253],
            "source_repo": "1y0n/oktos - SOCRadar captures and the "
                           "project's screenshots; release not run",
            "note": OKTOS_NOTE + " " + TOOL_MARKER_EDITABLE_NOTE},
            flow=flow_id))
    tok = tool_marker_implant_hit(header_pairs)
    if tok is not None:
        out.append(make_finding("HTTP-112", {
            "tool": "CyberStrikeAI",
            "marker": "X-Implant-Token",
            "token_length": tok,
            "source_repo": "internal/c2/listener_http.go, "
                           "payload_oneliner.go (Sycun/CyberStrikeAI)",
            "note": TOOL_MARKER_EDITABLE_NOTE + " Malleable-profile mode "
                    "carries the token in a Cookie instead, which is not a "
                    "markable value and is out of reach by design."},
            flow=flow_id))
    return out


# ---------------------------------------------------------------------------
# Tier F: HTTP-113 GeoDjango raster definition sent to disk
# ---------------------------------------------------------------------------
# CVE-2026-124827 (Django4Shell, the RasterField assignment path) and
# CVE-2026-15307 (the August spatial-lookup path). One rule for both: they
# are the same bug class with the same wire shape, so the carrier is
# annotated as evidence and never chooses the code.
#
# The discriminator is Django's own patch, inverted. Django 6.1.4 added to
# django/contrib/gis/db/models/fields.py:
#
#     def init_raster(self, ds_input):
#         """Hook to reject dict values with out-of-memory drivers."""
#         value = gdal.GDALRaster._preprocess_input(ds_input)
#         if (
#             isinstance(value, dict)
#             and (driver := value.get("driver", "MEM")) is not None
#             and Driver(driver).name != "MEM"
#         ):
#             raise GDALException(...)
#
# and GDALRaster.__init__ refuses, before it ever reaches create_ds:
#
#     driver = Driver(ds_input.get("driver", "MEM"))
#     if driver.name != "MEM" and "name" not in ds_input:   raise
#     if "width" not in ds_input or "height" not in ds_input: raise
#     if "srid" not in ds_input:                            raise
#
# So a value carrying all five of driver/name/width/height/srid with a
# driver that is not MEM is exactly a value that reaches create_ds and
# writes a file as the web-server user. Every one of those five key names is
# fixed by Django's own code; nothing the attacker chooses is matched. That
# is the same ground Spring4Shell and Ruby2Shell stand on, and it is why
# this is not the rejected signature engine.
#
# This is the FIRST rule in the module to decide on a request body VALUE
# rather than a parameter name. It is admissible only because the decision
# is structural - five fixed keys and a driver that is not "mem" - and it
# reads no value the attacker is free to vary. The pixel payload under
# "bands" is never read and never logged.
#
# Every behaviour below was measured against Django 6.1.4's own source and
# CPython in the sandbox on 2026-12-02; see the README register.

# Django's own recogniser, copied verbatim from
# django/contrib/gis/geometry.py. '\s' on a str is Unicode-aware here, which
# is why a leading non-breaking space passes this regex and is then refused
# by json.loads - so Django never builds a raster and neither do we.
DJANGO_JSON_REGEX = re.compile(r"^(\s+)?\{.*}(\s+)?$", re.DOTALL)
# GDALRaster.__init__'s required keys, in Django's own order of refusal.
DJANGO_RASTER_KEYS = ("driver", "name", "width", "height", "srid")
# raster/const.py: VSI_MEM_FILESYSTEM_BASE_PATH. A name under this prefix
# stays in GDAL's in-memory filesystem; anything else is a real disk path.
DJANGO_VSIMEM_PREFIX = "/vsimem/"
# DJANGO_DATA_UPLOAD_MAX is defined above WatchConfig, which needs it as a
# field default.
# global_settings.py: DEFAULT_CHARSET.
DJANGO_DEFAULT_CHARSET = "utf-8"
# Bounds on our own walk of a parsed document. BuildKit's lesson: a passive
# decoder must not be steerable into unbounded work by attacker input.
DJANGO_JSON_MAX_DEPTH = 24
DJANGO_JSON_MAX_NODES = 4096


def django_decode_query(blob: bytes) -> str:
    """Decode a raw query string the way Django's QueryDict does.

    request.py: the bytes are decoded with the configured encoding and fall
    back to iso-8859-1 on UnicodeDecodeError - NOT errors='replace' at this
    layer. The per-value replacement happens later, inside parse_qsl.
    """
    try:
        return blob.decode(DJANGO_DEFAULT_CHARSET)
    except UnicodeDecodeError:
        return blob.decode("iso-8859-1")


def django_query_values(blob: bytes,
                        limit: int = 1000) -> List[Tuple[str, str]]:
    """(name, value) pairs as Django's QueryDict produces them.

    parse_qsl with Django's kwargs: keep_blank_values=True and the DEFAULT
    separator, which is '&' ALONE - ';' is not a separator, so 'a=1;b=2'
    yields one value '1;b=2'. errors defaults to 'replace', so undecodable
    percent octets are replaced rather than dropped. The limit mirrors
    DATA_UPLOAD_MAX_NUMBER_FIELDS (1000).
    """
    try:
        return urllib.parse.parse_qsl(
            django_decode_query(blob), keep_blank_values=True,
            encoding=DJANGO_DEFAULT_CHARSET, max_num_fields=limit)
    except ValueError:
        # Django raises TooManyFieldsSent here and reads nothing.
        return []


def django_preprocess_input(text: str) -> Optional[Any]:
    """GDALRaster._preprocess_input: the regex, then json.loads.

    Returns the parsed object, or None when Django would not have produced
    one - the regex did not match, or json.loads refused it. Both outcomes
    mean Django never built a raster from this value.
    """
    if not DJANGO_JSON_REGEX.match(text):
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def django_driver_writes(driver: Any) -> Optional[str]:
    """Would Django route this driver value to an on-disk GDAL driver?

    Mirrors Driver.__init__ and the 6.1.4 guard exactly:
      - a str is looked up case-insensitively; no entry in Driver._alias
        maps to MEM (the table is esri/shp/shape/tiff/tif/jpeg/jpg, plus
        tiger on GDAL <= 3.10), so 'mem' in any case is the ONLY spelling
        of the in-memory driver;
      - an int is a driver INDEX and is accepted. bool is a subclass of
        int in Python, so {"driver": true} reaches get_driver(1) - measured,
        and not something the preflight anticipated;
      - None short-circuits the 6.1.4 guard, and GDALRaster's own
        Driver(None) then falls to the else branch and raises;
      - a list, dict or float hits that same else branch and raises.
    Returning None means Django refuses before writing anything.
    """
    if driver is None:
        return None
    if isinstance(driver, bool):
        return "index(bool)"
    if isinstance(driver, int):
        return "index"
    if isinstance(driver, str):
        return None if driver.lower() == "mem" else "name"
    return None


def django_raster_verdict(obj: Any) -> Optional[Dict[str, Any]]:
    """Evidence when *obj* is a raster definition Django would write.

    All five keys must be present, because without any one of them
    GDALRaster raises before create_ds. The driver must not resolve to MEM.
    """
    if not isinstance(obj, dict):
        return None
    if any(k not in obj for k in DJANGO_RASTER_KEYS):
        return None
    how = django_driver_writes(obj.get("driver"))
    if how is None:
        return None
    name = obj.get("name")
    on_disk = not (isinstance(name, str)
                   and name.startswith(DJANGO_VSIMEM_PREFIX))
    ev: Dict[str, Any] = {
        "keys_present": list(DJANGO_RASTER_KEYS),
        "driver_resolved_by": how,
        "target_on_disk": on_disk,
    }
    d = obj.get("driver")
    ev["driver"] = (d.decode("latin-1", "replace")[:48]
                    if isinstance(d, bytes) else str(d)[:48])
    # The name IS the finding: it is where the file would be written. It is
    # an attacker-supplied path, not victim secret material.
    ev["name"] = (name[:160] if isinstance(name, str) else str(name)[:160])
    # Types matter: create_ds takes width/height as C ints, so a non-integer
    # there would have failed at the ctypes boundary - an attempt that wrote
    # nothing. Recorded, not gated, because the preflight's condition is key
    # presence and silently narrowing it would be a different rule.
    ev["width_type"] = type(obj.get("width")).__name__
    ev["height_type"] = type(obj.get("height")).__name__
    ev["srid_type"] = type(obj.get("srid")).__name__
    return ev


def django_json_nodes(obj: Any) -> List[Any]:
    """Every dict and str reachable in a parsed document, bounded.

    A writable DRF serializer can take the definition as a nested object or
    as a string at any depth, so both shapes are walked.
    """
    out: List[Any] = []
    stack: List[Tuple[Any, int]] = [(obj, 0)]
    while stack and len(out) < DJANGO_JSON_MAX_NODES:
        cur, depth = stack.pop()
        if depth > DJANGO_JSON_MAX_DEPTH:
            continue
        if isinstance(cur, dict):
            out.append(cur)
            for v in cur.values():
                if isinstance(v, (dict, list, str)):
                    stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for v in cur:
                if isinstance(v, (dict, list, str)):
                    stack.append((v, depth + 1))
        elif isinstance(cur, str):
            out.append(cur)
    return out


def django_raster_hits(text: str) -> Optional[Dict[str, Any]]:
    """A raster definition inside one already-decoded string value."""
    obj = django_preprocess_input(text)
    if obj is None:
        return None
    return django_raster_verdict(obj)


def check_django_raster_fields(path: bytes,
                               header_pairs: Sequence[Tuple[bytes, bytes]],
                               flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-113 over h2c, query carrier only.

    The spatial-lookup carrier (CVE-2026-15307) rides the request-target,
    which HPACK has already decoded, so it is covered over h2c exactly as
    over HTTP/1.1. The BODY carriers are not: h2c DATA frames reach no
    general body sink in this module, which is the same stated gap that
    holds for every other Tier F rule.
    """
    hits: List[Tuple[str, str, Dict[str, Any]]] = []
    q = (path or b"").find(b"?")
    if q >= 0:
        for nm, val in django_query_values(path[q + 1:]):
            ev = django_raster_hits(val)
            if ev is not None and len(hits) < 8:
                hits.append(("query", nm[:64], ev))
    cookie = b""
    for n, v in header_pairs:
        if n.lower() == b"cookie":
            cookie = v
            break
    return _django_raster_finding(hits, path or b"", cookie, flow_id)


def check_django_raster(msg: ParsedMessage, body: bytes,
                        cfg: WatchConfig = WATCH_DEFAULTS,
                        stats: Optional[Dict[str, int]] = None,
                        parts: Optional[Sequence[MultipartPart]] = None,
                        body_ctype: bytes = b"",
                        body_cparams: Optional[Dict[bytes, bytes]] = None,
                        body_info: Optional[Dict[str, Any]] = None,
                        flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-113 over every carrier a RasterField value can arrive in."""
    if msg.kind != "request":
        return []
    cap = cfg.django_raster_max_body
    hits: List[Tuple[str, str, Dict[str, Any]]] = []   # carrier, param, ev

    def note(carrier: str, param: str, ev: Optional[Dict[str, Any]]) -> None:
        if ev is not None and len(hits) < 8:
            hits.append((carrier, param, ev))

    # --- the query string: CVE-2026-15307's spatial-lookup carrier ---
    target = msg.target or b""
    q = target.find(b"?")
    if q >= 0:
        for nm, val in django_query_values(target[q + 1:]):
            note("query", nm[:64], django_raster_hits(val))

    # Django refuses on the DECLARED size: RequestDataTooBig is raised from
    # the Content-Length before the body is read, so the declared length is
    # the faithful test and it still holds when a tap truncated the body.
    declared = None
    cl = msg.get(b"content-length")
    if cl is not None:
        try:
            declared = int(cl.strip())
        except ValueError:
            declared = None
    oversize = (declared if declared is not None else len(body)) > cap
    if oversize:
        if stats is not None:
            stats["django_raster_body_over_cap"] = stats.get(
                "django_raster_body_over_cap", 0) + 1
    elif body:
        cparams = body_cparams or {}
        if body_ctype == b"application/x-www-form-urlencoded":
            for nm, val in django_query_values(body):
                note("body_urlencoded", nm[:64], django_raster_hits(val))
        elif body_ctype == b"multipart/form-data":
            for part in (parts or ()):
                # Django puts a part with a filename into request.FILES,
                # where it never reaches a CharField. Text parts only.
                if part.filename is not None:
                    continue
                charset = (part.charset or cparams.get(b"_charset_")
                           or DJANGO_DEFAULT_CHARSET.encode())
                try:
                    enc = charset.decode("ascii", "replace")
                    text = part.content.decode(enc, "replace")
                except (LookupError, UnicodeDecodeError, AttributeError):
                    text = part.content.decode("utf-8", "replace")
                pname = (part.name or b"").decode("latin-1", "replace")[:64]
                note("multipart_text", pname, django_raster_hits(text))
        elif body_ctype.endswith(b"json") or body_ctype == b"application/json":
            enc = (cparams.get(b"charset") or b"utf-8").decode(
                "ascii", "replace")
            try:
                doc = json.loads(body.decode(enc, "replace"))
            except (ValueError, RecursionError, LookupError):
                doc = None
            if doc is not None:
                for node in django_json_nodes(doc):
                    if isinstance(node, dict):
                        # Already a parsed object: step 1 is skipped, as
                        # Django skips it for a dict input.
                        note("json_object", "", django_raster_verdict(node))
                    else:
                        note("json_string", "", django_raster_hits(node))

    # Two ceilings bound what this rule can see, and they are different
    # things. Django's DATA_UPLOAD_MAX_MEMORY_SIZE decides what the VICTIM
    # would have processed: past it Django refuses the request outright, so
    # there is no attack to find. cfg.body_cap decides what THIS MODULE
    # decoded: past it the bytes never reached us, so a definition sitting
    # beyond that offset is invisible even though Django would have read it.
    # At the defaults body_cap (1 MiB) binds first, so that gap is real, and
    # an operator closes it exactly by raising body_cap to the Django cap.
    # Record it, so a quiet sensor is never read as proof of absence.
    if not hits and body_info is not None and body_info.get("truncated"):
        if stats is not None:
            stats["django_raster_body_truncated"] = stats.get(
                "django_raster_body_truncated", 0) + 1
    return _django_raster_finding(hits, msg.target or b"",
                                  msg.get(b"cookie") or b"", flow_id)


def _django_raster_finding(hits: List[Tuple[str, str, Dict[str, Any]]],
                           target: bytes, cookie: bytes,
                           flow_id: Optional[str]) -> List[Finding]:
    """Build the HTTP-113 finding. Shared by the HTTP/1.1 and h2c paths."""
    if not hits:
        return []
    carrier, param, ev = hits[0]
    out = dict(ev)
    out["carrier"] = carrier
    if param:
        out["parameter"] = param
    if len(hits) > 1:
        out["additional_carriers"] = sorted({c for c, _, _ in hits[1:]})
    # The carrier points at which CVE's path this is, but the split is not
    # reliable enough to choose a code on, so both are named and the
    # carrier is annotation only.
    out["likely_path"] = ("spatial lookup (CVE-2026-15307)" if carrier
                          == "query" else
                          "RasterField assignment (CVE-2026-124827)")
    out["django_check"] = (
        "Django 6.1.4's init_raster refuses a dict whose driver resolves "
        "to anything but MEM; GDALRaster.__init__ refuses a definition "
        "missing name, width, height or srid. This value passes both, so "
        "an unpatched Django reaches create_ds and writes a file.")
    if ev["target_on_disk"]:
        out["note"] = ("name is not under /vsimem/, so the write lands on "
                       "the real filesystem as the web-server user.")
    else:
        out["note"] = ("name is under /vsimem/, GDAL's in-memory "
                       "filesystem, so no on-disk write follows.")
    # Django fingerprint: annotation, never a gate. Arming is by grammar.
    low = cookie.lower()
    fp = []
    if b"csrftoken" in low:
        fp.append("csrftoken_cookie")
    if b"sessionid" in low:
        fp.append("sessionid_cookie")
    if target.startswith(b"/admin/"):
        fp.append("admin_path")
    if fp:
        out["django_fingerprint"] = fp
    sev = CRITICAL if ev["target_on_disk"] else HIGH
    return [make_finding("HTTP-113", out, severity=sev, flow=flow_id)]


# ---------------------------------------------------------------------------
# Drupal tier (HTTP-114..119)
# ---------------------------------------------------------------------------
# Every behaviour below was measured against real Drupal 11.4.13 and 11.4.14
# installs, the Drupal 7.103 tree, Apache 2.4 + mod_php, Apache + PHP-FPM and
# nginx + PHP-FPM, and PHP 8.3's own parse_str, in the sandbox on 2026-12-02;
# see the README register. The source facts each rule inverts were read from
# the shipped Drupal source (installer guards in install.core.inc, the
# .htaccess deny block, RequestSanitizer, the pgsql EntityQuery 9082 diff and
# the Drupal 7 expandArguments). No rule matches an attacker-chosen value or a
# request body payload, so the rejected signature engine stays rejected.

# Installer step-form ids, in the HTML (hyphenated) spelling. getFormId()
# returns the underscore form; Drupal's form builder renders id="..." with
# hyphens. All four read from the 11.4.13 source; the first three plus
# install-configure-form were also seen live driving the installer.
DRUPAL_INSTALLER_FORM_IDS = (
    b'id="install-select-language-form"',
    b'id="install-select-profile-form"',
    b'id="install-settings-form"',
    b'id="install-configure-form"',
)
DRUPAL_ALREADY_INSTALLED = b"Drupal already installed"
DRUPAL_INSTALL_TAIL = b"/core/install.php"
# X-Generator: "Drupal <major> (https://www.drupal.org)". Major only; a point
# release is not on the wire, which is why HTTP-116/117 cannot tell a patched
# 7.x/8.x from a vulnerable one and say so.
DRUPAL_GENERATOR_RE = re.compile(rb"^Drupal\s+(\d+)\b")
# The three .htaccess exemptions to the "deny other PHP files" rule, measured
# verbatim from the 11.4.13 tree. The first is anchored at end ($); the two
# test-file tails are NOT anchored, so trailing PATH_INFO after them is also
# served - a strictly larger surface than a single tail, confirmed on Apache.
DRUPAL_CORE_PHP_TAIL_RE = re.compile(rb"/core/[^/]*\.php$")
DRUPAL_TEST_PHP_RE = re.compile(
    rb"/core/modules/system/tests/https?\.php"
    rb"|/core/modules/system/tests/modules/"
    rb"legacy_front_controller_test/test_index\.php")
# A placeholder name in Drupal's DB layer can only be [A-Za-z0-9_]; anything
# else at a value position has no legitimate form (HTTP-117).
DRUPAL_PLACEHOLDER_OK_RE = re.compile(rb"\A[A-Za-z0-9_]*\Z")
# Drupal 7 login/password forms whose name/pass field is the 3704 carrier.
DRUPAL7_SQLI_FORM_IDS = frozenset(
    {b"user_login", b"user_login_block", b"user_pass"})
# A GET/POST field whose top-level name is one of these never legitimately
# carries a bracket array in these forms, so a bracketed key is the trigger.
DRUPAL7_SQLI_FIELDS = frozenset({b"name", b"pass"})
# D6/D1 host-dedup bookkeeping is on the armory, keyed per host.


def php_parse_keys(raw_name: bytes) -> List[str]:
    """The key sequence PHP's parse_str() derives from one parameter name.

    Matches the measured PHP 8.3 behaviour byte for byte (conformance pins
    it): percent-decode ONCE (so %2523 stays literal %23, never '#'), then
    split the top-level key off at the first '[' and read '[...]' groups.
    The top-level key has '.', ' ' and '[' turned into '_'; bracket contents
    are taken verbatim with no such substitution. An unterminated '[' aborts
    bracket parsing, and PHP treats the whole decoded token as one top-level
    key - which is why 'a[b' becomes 'a_b' and carries no '#'/grammar key.
    """
    s = urldecode(raw_name)

    def topkey(b: bytes) -> str:
        return b.translate(bytes.maketrans(b".[ ", b"___")).decode(
            "latin-1", "replace")

    i = s.find(b"[")
    if i < 0:
        return [topkey(s)]
    keys = [topkey(s[:i])]
    rest = s[i:]
    j = 0
    n = len(rest)
    while j < n:
        if rest[j:j + 1] != b"[":
            break                       # trailing garbage after a group
        k = rest.find(b"]", j + 1)
        if k < 0:
            # Unterminated bracket, matching measured PHP: if it is the FIRST
            # bracket (no group parsed yet), PHP discards the array syntax and
            # the whole decoded token is one converted top-level key ('a[b' ->
            # 'a_b'). If a group was already parsed, PHP keeps those keys and
            # simply drops the unterminated tail ('a[x][#y' -> [a, x]), so a
            # key after it never materialises.
            if j == 0:
                return [topkey(s)]
            break
        keys.append(rest[j + 1:k].decode("latin-1", "replace"))
        j = k + 1
    return keys


def drupal_destination_inner_keys(value: bytes) -> List[List[str]]:
    """Keys of the inner query of a 'destination' value (CVE-2018-7602).

    UrlHelper::parse treats the value as a URL: a fragment is split off at
    '#', and anything after '?' is parsed with PHP query semantics. So a '#'
    that merely starts a fragment is legitimate, while a '#' that starts a
    key INSIDE the inner query is the injection. Returns the key lists of the
    inner query parameters (empty when there is no inner query).
    """
    dec = urldecode(value)
    # External URLs (with '://' before any '?') are removed by Drupal, not
    # parsed for keys; they are not this CVE.
    scheme = dec.find(b"://")
    qpos = dec.find(b"?")
    if scheme >= 0 and (qpos < 0 or scheme < qpos):
        return []
    hashpos = dec.find(b"#")
    if 0 <= hashpos < (qpos if qpos >= 0 else len(dec)):
        # '#' before any '?': a pure fragment, no inner query.
        return []
    if qpos < 0:
        return []
    inner = dec[qpos + 1:]
    frag = inner.find(b"#")
    if frag >= 0:
        inner = inner[:frag]
    out: List[List[str]] = []
    for pair in inner.split(b"&"):
        if not pair:
            continue
        name = pair.split(b"=", 1)[0]
        # UrlHelper::parse hands the inner query to parse_str, which
        # percent-decodes the key a SECOND time (so a double-encoded %2523
        # becomes '#post_render' here, matching the measured sanitizer). Use
        # php_parse_keys, which decodes, rather than splitting raw.
        out.append(php_parse_keys(name))
    return out


def drupal_hash_key(keys: Sequence[str], safe: Sequence[str] = ()) -> Optional[str]:
    """First key in the chain that starts with '#' and is not allowlisted.

    This is RequestSanitizer::stripDangerousValues read off the wire: it
    strips any key whose first character is '#', at any depth, unless the key
    is in $settings['sanitize_input_safe_keys'].
    """
    for k in keys:
        if k and k[0] == "#" and k not in safe:
            return k
    return None


def drupal_value_position_key(keys: Sequence[str]) -> Optional[str]:
    """The <k> in a JSON:API filter value position, or None (CVE-2026-9082).

    The value arrays enter at filter[<id>][value][<k>] and
    filter[<id>][condition][value][<k>] (read from jsonapi Query/Filter.php).
    Returns <k> when the chain is exactly one of those shapes.
    """
    if len(keys) < 4 or keys[0] != "filter":
        return None
    if keys[2] == "value" and len(keys) == 4:
        return keys[3]
    if (len(keys) == 5 and keys[2] == "condition" and keys[3] == "value"):
        return keys[4]
    return None


def _drupal_bad_placeholder(k: str) -> bool:
    return DRUPAL_PLACEHOLDER_OK_RE.match(k.encode("latin-1", "replace")) is None


class DrupalArmory:
    """Which (host, server) pairs have shown Drupal and installed evidence.

    Like the Docker armory, arming outlives the flow that proved it and lives
    on the analyzer, so a response triad seen on one connection arms the host
    for requests seen on later ones - the sampled/one-sided capture case. The
    key is the request Host plus the server IP:port, because a carrier colo
    puts many vhosts on one address and keying on the address alone would arm
    the wrong site. Installed evidence carries a TTL; a stale host re-arms on
    its next response.
    """

    def __init__(self) -> None:
        self.hosts: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def key(host: bytes, server_key: str) -> str:
        return (host or b"").lower().decode("latin-1", "replace") + "|" + server_key

    def observe(self, key: str, major: Optional[int], installed: bool,
                base_path: Optional[bytes], now: float) -> None:
        e = self.hosts.setdefault(key, {})
        if major is not None:
            e["major"] = major
        if installed:
            e["installed_at"] = now
        if base_path is not None and base_path != b"":
            e["base_path"] = base_path

    def is_installed(self, key: str, now: float, ttl: float) -> bool:
        e = self.hosts.get(key)
        return bool(e and e.get("installed_at") is not None
                    and now - e["installed_at"] <= ttl)

    def major(self, key: str) -> Optional[int]:
        e = self.hosts.get(key)
        return e.get("major") if e else None

    def base_path(self, key: str) -> bytes:
        e = self.hosts.get(key)
        return (e.get("base_path") if e else None) or b""

    def mark(self, key: str, field: str, now: float) -> float:
        """Record a timestamp and return the previous one (0.0 if none)."""
        e = self.hosts.setdefault(key, {})
        prev = e.get(field, 0.0)
        e[field] = now
        return prev

    def last(self, key: str, field: str) -> float:
        e = self.hosts.get(key)
        return (e.get(field, 0.0) if e else 0.0)


def drupal_response_evidence(msg: ParsedMessage,
                             body: bytes) -> Dict[str, Any]:
    """Read Drupal arming/finding evidence off a response.

    Measured on 11.4.13/11.4.14: every routed page carries X-Generator and
    the X-Drupal-Cache / X-Drupal-Dynamic-Cache pair; installer responses
    carry none of those. The 'already installed' page is a 200 with that
    title and no X-Drupal-* headers.
    """
    gen = msg.get(b"x-generator") or b""
    m = DRUPAL_GENERATOR_RE.match(gen.strip())
    major = int(m.group(1)) if m else None
    has_drupal_cache = (msg.get(b"x-drupal-cache") is not None
                        or msg.get(b"x-drupal-dynamic-cache") is not None)
    ctype = (msg.get(b"content-type") or b"").lower()
    is_html = b"text/html" in ctype or ctype == b""
    form_id = None
    if is_html and body:
        for fid in DRUPAL_INSTALLER_FORM_IDS:
            if fid in body:
                form_id = fid[len(b'id="'):-1].decode("latin-1")
                break
    already = is_html and DRUPAL_ALREADY_INSTALLED in body
    return {
        "major": major,
        "has_drupal_cache": has_drupal_cache,
        "is_drupal": major is not None or has_drupal_cache or already,
        "installer_form": form_id,
        "already_installed": already,
    }


def drupal_base_from_path(path: bytes) -> Optional[bytes]:
    """The install base learned from a /core/install.php request path."""
    low = path.lower()
    idx = low.rfind(DRUPAL_INSTALL_TAIL)
    if idx < 0:
        return None
    return path[:idx] or b"/"


def check_drupal_response(msg: ParsedMessage, body: bytes,
                          armory: DrupalArmory,
                          host: bytes, req_path: bytes, server_key: str,
                          cfg: WatchConfig = WATCH_DEFAULTS,
                          now: float = 0.0,
                          stats: Optional[Dict[str, int]] = None,
                          flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-114 (installer reopened) and HTTP-119 (installer reachable).

    Arming also happens here. The request path is needed to tell an
    install.php response from any other routed page; it is the path of the
    request this response answers, carried on the flow.
    """
    if msg.kind != "response":
        return []
    ev = drupal_response_evidence(msg, body)
    key = DrupalArmory.key(host, server_key)
    base = drupal_base_from_path(req_path) if req_path else None
    # Arm. X-Drupal-* or an already-installed answer is installed evidence;
    # an installer form with no X-Drupal-* is NOT (a fresh, not-yet-installed
    # site), so it never arms 'installed' on its own.
    installed_ev = ev["has_drupal_cache"] or ev["already_installed"]
    armory.observe(key, ev["major"], installed_ev, base, now)
    if installed_ev and stats is not None:
        stats["drupal_hosts_armed"] = stats.get("drupal_hosts_armed", 0) + 1

    findings: List[Finding] = []
    is_install_path = bool(req_path) and req_path.lower().endswith(
        DRUPAL_INSTALL_TAIL)
    armed_installed = armory.is_installed(key, now, cfg.drupal_evidence_ttl)

    # --- HTTP-114: an installed host serving an installer step form -------
    if is_install_path and ev["installer_form"] and armed_installed:
        now_form = armory.mark(key, "install_form_at", now)
        prev_already = armory.last(key, "already_installed_at")
        out: Dict[str, Any] = {
            "form_id": ev["installer_form"],
            "host": (host or b"").decode("latin-1", "replace")[:128],
            "server_key": server_key,
            "status": msg.status,
            "install_evidence": "x-drupal-cache" if ev["has_drupal_cache"]
                                else "already-installed-page",
        }
        # Fail2Install flip vs steady-state: a host that also answered
        # "already installed" inside the TTL is flipping; otherwise the
        # installer is up steadily (the CVE-2026-136716 shape).
        if prev_already and now - prev_already <= cfg.drupal_evidence_ttl:
            out["pattern"] = "fail2install_flip"
        else:
            out["pattern"] = "steady_state"
        out["note"] = (
            "An installed Drupal host is serving a setup form from "
            "install.php. The finding is the site's own answer, which a "
            "scanner cannot forge, so setup forms coming back means a real "
            "installer exposure (Fail2Install / CVE-2026-136716).")
        findings.append(make_finding("HTTP-114", out, flow=flow_id))
        if stats is not None:
            stats["drupal_installer_reopened"] = stats.get(
                "drupal_installer_reopened", 0) + 1
        return findings           # D1 supersedes D6 on this host/response

    # --- HTTP-114 annotation: install advancing (3xx off install.php) -----
    if is_install_path and armed_installed and 300 <= (msg.status or 0) < 400:
        loc = (msg.get(b"location") or b"").lower()
        if loc and not loc.rstrip(b"/").endswith(b"core/install.php"):
            out = {
                "host": (host or b"").decode("latin-1", "replace")[:128],
                "server_key": server_key,
                "status": msg.status,
                "location": (msg.get(b"location") or b"").decode(
                    "latin-1", "replace")[:160],
                "annotation": "install_advancing",
                "note": "install.php answered a redirect off itself on an "
                        "installed host: the installer ran a task and is "
                        "advancing, not the healthy 200 'already installed'.",
            }
            findings.append(make_finding("HTTP-114", out, flow=flow_id))
            return findings

    # --- HTTP-119: installer reachable (posture) --------------------------
    if is_install_path and ev["already_installed"]:
        armory.mark(key, "already_installed_at", now)
        last_posture = armory.last(key, "d6_emitted_at")
        if not last_posture or now - last_posture > cfg.drupal_evidence_ttl:
            armory.mark(key, "d6_emitted_at", now)
            out = {
                "host": (host or b"").decode("latin-1", "replace")[:128],
                "server_key": server_key,
                "status": msg.status,
                "note": "install.php is reachable (answers 200 'Drupal "
                        "already installed') instead of being denied "
                        "(403/404). Drupal advises blocking the installer on "
                        "every live site; the fix is one web-server deny "
                        "rule. Version-independent, hence posture/Low.",
            }
            findings.append(make_finding("HTTP-119", out, flow=flow_id))
    return findings


def drupal_pathinfo_segments(path: bytes) -> Optional[Dict[str, Any]]:
    """Does *path* run a non-front PHP file through a PATH_INFO bypass?

    The shape (measured on Apache + Drupal's .htaccess): a '.php' segment
    that is NOT the last segment (so it carries PATH_INFO), where the whole
    URI matches one of the three .htaccess exemptions, and the executing
    '.php' file is not a legitimate front controller. Returns evidence or
    None. The caller supplies whether the URI matched an exemption, since
    that is what tells the deny rule was bypassed.
    """
    # Find the first '.php' that is followed by more path (PATH_INFO).
    low = path.lower()
    search = 0
    exec_end = -1
    while True:
        dot = low.find(b".php", search)
        if dot < 0:
            return None
        after = dot + 4
        if after < len(path) and path[after:after + 1] == b"/":
            exec_end = after
            break
        search = after
    exec_file = path[:exec_end]          # e.g. /modules/probe.php
    pathinfo = path[exec_end:]           # e.g. /core/install.php
    return {"exec_file": exec_file, "path_info": pathinfo}


def drupal_is_front_controller(exec_file: bytes, base: bytes) -> bool:
    """Is *exec_file* a legitimate Drupal front controller?

    index.php and update.php at the base, and any direct child of /core
    (/core/<name>.php, no deeper). These are the files Apache's .htaccess
    lets run with PATH_INFO as a matter of course; a bypass runs something
    else. Compared base-relative so a subdirectory install is handled.
    """
    low = exec_file.lower()
    b = (base or b"").rstrip(b"/").lower()
    rel = low[len(b):] if b and low.startswith(b) else low
    if rel in (b"/index.php", b"/update.php"):
        return True
    if rel.startswith(b"/core/"):
        tail = rel[len(b"/core/"):]
        return b"/" not in tail and tail.endswith(b".php")
    return False


def check_drupal_pathinfo(path: bytes, armed: bool, base: bytes,
                          flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-115: the .htaccess PATH_INFO PHP-exec bypass (request side)."""
    if not armed or not path:
        return []
    q = path.find(b"?")
    clean = path[:q] if q >= 0 else path
    seg = drupal_pathinfo_segments(clean)
    if seg is None:
        return []
    # The URI must match one of the three .htaccess exemptions, or Apache's
    # deny rule would have blocked it and nothing ran.
    exempt = None
    if DRUPAL_CORE_PHP_TAIL_RE.search(clean.lower()):
        exempt = "core_php_tail"
    elif DRUPAL_TEST_PHP_RE.search(clean.lower()):
        exempt = "test_php_tail"
    if exempt is None:
        return []
    if drupal_is_front_controller(seg["exec_file"], base):
        return []                        # legit front controller + PATH_INFO
    ev = {
        "exec_file": seg["exec_file"].decode("latin-1", "replace")[:160],
        "path_info": seg["path_info"].decode("latin-1", "replace")[:160],
        "exemption": exempt,
        "note": "A request runs a non-front PHP file via the Drupal "
                ".htaccess PATH_INFO exemption (unanchored '!/core/*.php' "
                "RewriteCond). High on the request shape; an operator "
                "correlating a 2xx non-Drupal answer has confirmed the file "
                "ran (escalates to critical).",
    }
    return [make_finding("HTTP-115", ev, flow=flow_id)]


def drupal_pathinfo_executed(status: Optional[int], is_drupal_page: bool) -> bool:
    """Response side of HTTP-115's escalation: did the bypassed file run?

    A 2xx answer that is NOT a Drupal page (no X-Generator, no installer
    title) means a non-Drupal PHP file executed - the critical case.
    """
    return bool(status is not None and 200 <= status < 300 and not is_drupal_page)


def _drupal_name_carriers(msg: ParsedMessage, body: bytes, body_ctype: bytes,
                          parts: Sequence[MultipartPart],
                          target: bytes) -> List[Tuple[str, bytes]]:
    """(carrier, raw-name) pairs for every parameter-name sink D3/D4 read.

    Names only, never values - the httpwatch carrier restriction. Query
    names, urlencoded body names, multipart part names, and cookie names.
    """
    out: List[Tuple[str, bytes]] = []
    q = target.find(b"?")
    if q >= 0:
        for pair in target[q + 1:].split(b"&"):
            if pair:
                out.append(("query", pair.split(b"=", 1)[0]))
    if body and body_ctype == b"application/x-www-form-urlencoded":
        for pair in body.split(b"&"):
            if pair:
                out.append(("body", pair.split(b"=", 1)[0]))
    for p in (parts or ()):
        if p.name is not None and p.filename is None:
            out.append(("multipart", p.name))
    cookie = msg.get(b"cookie") or b""
    for crumb in cookie.split(b";"):
        crumb = crumb.strip()
        if crumb:
            out.append(("cookie", crumb.split(b"=", 1)[0]))
    return out


def check_drupal_render_keys(msg: ParsedMessage, body: bytes,
                             body_ctype: bytes,
                             parts: Sequence[MultipartPart], target: bytes,
                             armed: bool, safe_keys: Sequence[str] = (),
                             flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-116: a render-array '#' key in a parameter name (CVE-2018-7600/02)."""
    if not armed:
        return []
    for carrier, raw in _drupal_name_carriers(msg, body, body_ctype, parts,
                                              target):
        keys = php_parse_keys(raw)
        bad = drupal_hash_key(keys, safe_keys)
        if bad is not None:
            ev = {
                "carrier": carrier,
                "parameter": raw.decode("latin-1", "replace")[:160],
                "render_key": bad[:64],
                "key_chain": [k[:48] for k in keys][:12],
                "note": "Parameter name carries a render-array '#' key. "
                        "Drupal's RequestSanitizer strips exactly these as "
                        "never legitimate; HTTP-116 is that definition read "
                        "off the wire (Drupalgeddon 2/3). X-Generator gives "
                        "only the major, so a patched build cannot be "
                        "distinguished - the finding is the attempt.",
            }
            return [make_finding("HTTP-116", ev, flow=flow_id)]
    # CVE-2018-7602: the '#' rides the 'destination' value's inner query.
    dest_sources: List[Tuple[str, bytes]] = []
    q = target.find(b"?")
    if q >= 0:
        for pair in target[q + 1:].split(b"&"):
            n, _, v = pair.partition(b"=")
            if n == b"destination":
                dest_sources.append(("query", v))
    if body and body_ctype == b"application/x-www-form-urlencoded":
        for pair in body.split(b"&"):
            n, _, v = pair.partition(b"=")
            if n == b"destination":
                dest_sources.append(("body", v))
    for carrier, v in dest_sources:
        for keys in drupal_destination_inner_keys(v):
            bad = drupal_hash_key(keys, safe_keys)
            if bad is not None:
                ev = {
                    "carrier": carrier + "_destination",
                    "parameter": "destination",
                    "render_key": bad[:64],
                    "note": "The render-array '#' key rides the "
                            "'destination' parameter's inner query "
                            "(CVE-2018-7602 / Drupalgeddon 3); a legitimate "
                            "'#'-fragment is left alone.",
                }
                return [make_finding("HTTP-116", ev, flow=flow_id)]
    return []


def check_drupal_placeholder_keys(msg: ParsedMessage, body: bytes,
                                  body_ctype: bytes,
                                  parts: Sequence[MultipartPart],
                                  target: bytes, armed: bool,
                                  major: Optional[int],
                                  flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-117: an SQL-placeholder key outside grammar (CVE-2026-9082/2014-3704)."""
    if not armed:
        return []
    # --- 9082: JSON:API filter value-position key -------------------------
    for carrier, raw in _drupal_name_carriers(msg, body, body_ctype, parts,
                                              target):
        keys = php_parse_keys(raw)
        vk = drupal_value_position_key(keys)
        if vk is not None and _drupal_bad_placeholder(vk):
            ev = {
                "carrier": carrier,
                "parameter": raw.decode("latin-1", "replace")[:160],
                "placeholder_key": vk[:64],
                "cve": "CVE-2026-9082",
                "note": "A JSON:API filter value-position key carries a byte "
                        "outside [A-Za-z0-9_], which has no legitimate SQL "
                        "placeholder form. Bites only on PostgreSQL, which "
                        "the wire does not show, so it reports an attempt "
                        "against an unknown database.",
            }
            return [make_finding("HTTP-117", ev, flow=flow_id)]
    # --- 3704: Drupal 7 login/password form field ------------------------
    if major == 7 and body and body_ctype == b"application/x-www-form-urlencoded":
        form_id = None
        fields: List[Tuple[bytes, bytes]] = []
        for pair in body.split(b"&"):
            n, _, v = pair.partition(b"=")
            fields.append((n, v))
            if n == b"form_id":
                form_id = urldecode(v)
        if form_id in DRUPAL7_SQLI_FORM_IDS:
            for n, _v in fields:
                keys = php_parse_keys(n)
                if keys and keys[0].encode("latin-1", "replace") in \
                        DRUPAL7_SQLI_FIELDS and len(keys) > 1:
                    bad = next((k for k in keys[1:]
                                if _drupal_bad_placeholder(k)), None)
                    if bad is not None:
                        ev = {
                            "carrier": "body",
                            "form_id": form_id.decode("latin-1", "replace"),
                            "parameter": n.decode("latin-1", "replace")[:160],
                            "placeholder_key": bad[:64],
                            "cve": "CVE-2014-3704",
                            "note": "A bracketed key outside placeholder "
                                    "grammar in a Drupal 7 login/password "
                                    "form field - the original Drupalgeddon "
                                    "SQL injection via expandArguments().",
                        }
                        return [make_finding("HTTP-117", ev, flow=flow_id)]
    return []


def check_httpoxy_proxy(msg: ParsedMessage,
                        flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-118: a client 'Proxy' request header (httpoxy, CVE-2016-5385).

    Unarmed and generic: no standard client sends a Proxy header, and under
    CGI/FastCGI it lands in HTTP_PROXY. One code, Drupal's CVE as one label.
    """
    if msg.kind != "request":
        return []
    val = msg.get(b"proxy")
    if val is None:
        return []
    ev = {
        "proxy_header": val.decode("latin-1", "replace")[:160],
        "note": "Request carries a 'Proxy' header (httpoxy). No standard "
                "client sends one; under CGI/FastCGI it becomes HTTP_PROXY "
                "and reroutes the server's outbound requests. Generic signal "
                "across PHP (incl. Drupal 8.0-8.1.6, SA-CORE-2016-003), Go, "
                "Python and others.",
    }
    return [make_finding("HTTP-118", ev, flow=flow_id)]


# ---------------------------------------------------------------------------
# Drupal JSON:API tier (HTTP-133..134) - SA-CORE-2026-020 / CVE-2026-154269
# ---------------------------------------------------------------------------
# Both rules invert a condition read from Drupal's own fix, diffed 11.5.0 ->
# 11.5.1 from the vendor's release tags in the sandbox on 2026-12-17:
#
#  - D7 (HTTP-133) inverts the guard FieldResolver::resolveInternalEntityQueryPath
#    gained in 11.5.1. A property that is not a reference property now "must
#    be the last part of the path", so a path that continues past one is a
#    400 on every patched branch. The vendor's own fix comment names
#    `uid.target_id.entity.name` as the example, and says that without the
#    guard "the entity query system would follow a relationship after a field
#    column ... without validating the remaining parts" - which is how the
#    resolver's field-access checks were skipped.
#  - D8 (HTTP-134) inverts the jsonapi.debug container parameter added in the
#    same release. Core ships it false, with the comment "Do not enable on
#    production sites: it discloses information about inaccessible
#    resources." The normalizer now emits meta.omitted only when it is on.
#
# Where a path LANDS is measured, not inferred. Query/Filter.php and
# Query/Sort.php are byte-identical across the fix, and their own
# expand()/expandItem()/expandFieldString() were executed against 11 query
# strings by oracles/drupal_jsonapi/path_positions.php. That is where the
# precedence below comes from, including the one case a naive reading gets
# wrong: with a top-level `value`, an explicit top-level `path` WINS over the
# filter id, so `filter[uid.target_id.x][value]=v&filter[uid.target_id.x][path]=created`
# resolves to `created` and must stay silent. Query keys are decoded by
# php_parse_keys, already pinned byte-for-byte against PHP 8.3's parse_str.
#
# The rule is deliberately NARROWER than the fix. Only target_id and
# target_revision_id are tested: they are scalar columns on every
# entity_reference / entity_reference_revisions field, so a continuation past
# one has no legitimate form on any site and needs no schema. Other scalar
# columns (value, format, uri ...) are equally covered by the fix but telling
# a column from a relationship there needs the site's field definitions, so
# they are NOT flagged - a gap recorded rather than guessed at.
#
# Neither rule matches an attacker-chosen value: D7 reads a path in a fixed
# query position and D8 reads a member name the server itself emitted, so the
# rejected signature engine stays rejected. Filter VALUES are never logged.

# Scalar columns present on every entity-reference field.
JSONAPI_SCALAR_COLUMNS = frozenset({"target_id", "target_revision_id"})
# The hop a continuation uses to leave the column, and the user-sensitive
# leaves that raise the finding to critical. Annotation only, never a gate:
# the rule fires identically without them.
JSONAPI_ENTITY_HOP = "entity"
JSONAPI_SENSITIVE_LEAVES = frozenset({"mail", "pass", "init"})


def jsonapi_under_base(target: bytes,
                       base: bytes = JSONAPI_BASE_DEFAULT) -> bool:
    """True when a request target's path sits under the JSON:API base route.

    Case-sensitive, as Symfony matches a route prefix. The query string is
    cut first so a '?jsonapi' in it cannot arm the rule.
    """
    if not target or not base:
        return False
    path = target.split(b"?", 1)[0]
    if not path.startswith(base):
        return False
    rest = path[len(base):]
    return rest == b"" or rest.startswith(b"/")


def jsonapi_query_paths(target: bytes) -> List[Tuple[str, str]]:
    """Every (carrier, path) a JSON:API query resolves, as Drupal resolves it.

    Mirrors Query/Filter.php expand()/expandItem() and Query/Sort.php
    expandFieldString()/expandItem(), measured against those very files:

      filter[K]=v                      -> path is K
      filter[K][value]=v               -> path is K
      filter[K][value]=v & [path]=p    -> path is p   (explicit path wins)
      filter[K][condition][path]=p     -> path is p
      filter[K][path]=p   (no value)   -> no path; the resolver is not reached
      filter[K][operator]=x (no value) -> no path
      filter[K][condition][value]=v    -> no path
      filter[K][group][...]            -> no path; groups do not carry one
      sort=a,-b                        -> paths a and b
      sort[K][path]=p                  -> path is p
    """
    out: List[Tuple[str, str]] = []
    qm = target.find(b"?")
    if qm < 0:
        return out
    items: Dict[str, Dict[str, Any]] = {}
    sort_paths: List[str] = []
    for pair in target[qm + 1:].split(b"&"):
        if not pair:
            continue
        k, _, v = pair.partition(b"=")
        raw = k.strip()
        if not raw:
            continue
        keys = php_parse_keys(raw)
        if not keys:
            continue
        val = urldecode(v)
        if keys[0] == "filter" and len(keys) >= 2:
            item = items.setdefault(keys[1], {})
            if len(keys) == 2:
                item["value"] = True            # filter[K]=v
            elif keys[2] == "value":
                item["value"] = True            # filter[K][value] (or deeper)
            elif keys[2] == "path" and len(keys) == 3:
                item["path"] = val.decode("latin-1", "replace")
            elif (len(keys) == 4 and keys[2] == "condition"
                  and keys[3] == "path"):
                item["condition_path"] = val.decode("latin-1", "replace")
        elif keys[0] == "sort":
            if len(keys) == 1:
                for field in val.split(b","):
                    if field.startswith(b"-"):
                        field = field[1:]
                    if field:
                        out.append(
                            ("sort", field.decode("latin-1", "replace")))
            elif len(keys) == 3 and keys[2] == "path":
                sort_paths.append(val.decode("latin-1", "replace"))
    for fid, item in items.items():
        if item.get("value"):
            resolved = item["path"] if "path" in item else fid
        elif "condition_path" in item:
            resolved = item["condition_path"]
        else:
            continue
        out.append(("filter", resolved))
    for p in sort_paths:
        out.append(("sort", p))
    return out


def jsonapi_column_continuation(path_value: str) -> Optional[Dict[str, Any]]:
    """The offending column when a path continues past a scalar column.

    None when the path is legitimate: the column is the last part, or no
    universal column appears in it at all. Segment equality is exact, so a
    field actually named 'target_idx' is untouched.
    """
    segs = path_value.split(".")
    for i, seg in enumerate(segs[:-1]):          # never the final segment
        if seg in JSONAPI_SCALAR_COLUMNS:
            return {"column": seg, "index": i, "tail": segs[i + 1:]}
    return None


def _jsonapi_sensitive_leaf(tail: Sequence[str]) -> Optional[str]:
    """The user-sensitive leaf a continuation reaches, for the severity."""
    if JSONAPI_ENTITY_HOP not in tail:
        return None
    for seg in tail:
        if seg in JSONAPI_SENSITIVE_LEAVES:
            return seg
    return None


def check_drupal_jsonapi_paths(target: bytes,
                               base: bytes = JSONAPI_BASE_DEFAULT,
                               flow_id: Optional[str] = None,
                               transport: str = "http") -> List[Finding]:
    """HTTP-133: a JSON:API filter/sort path continuing past a column.

    Armed by the base path and the grammar alone, not by a Drupal
    fingerprint - the same reasoning as the WordPress tier. A decoupled
    frontend's JSON:API calls are often the only Drupal traffic on the tap,
    and a site that strips X-Generator would otherwise go uncovered.
    """
    if not jsonapi_under_base(target, base):
        return []
    out: List[Finding] = []
    for carrier, path_value in jsonapi_query_paths(target):
        hit = jsonapi_column_continuation(path_value)
        if hit is None:
            continue
        leaf = _jsonapi_sensitive_leaf(hit["tail"])
        ev: Dict[str, Any] = {
            "carrier": carrier,
            "path": path_value[:200],
            "column": hit["column"],
            "continues_with": ".".join(hit["tail"])[:120],
            "transport": transport,
            "note": "A JSON:API " + carrier + " path continues past the "
                    "scalar column '" + hit["column"] + "'. Drupal 11.5.1 "
                    "answers such a path 400 ('is not a reference property "
                    "and must be the last part of the path'); before the "
                    "fix the entity query followed a relationship after the "
                    "column without the resolver's field-access checks, so "
                    "an anonymous caller could filter or sort on fields it "
                    "cannot read and infer their values (SA-CORE-2026-020). "
                    "Verify patch level: 12.0.1 / 11.5.1 / 11.4.15 / "
                    "10.6.24. The filter value is deliberately not logged.",
        }
        if leaf:
            ev["sensitive_leaf"] = leaf
        out.append(make_finding(
            "HTTP-133", ev,
            severity=CRITICAL if leaf else HIGH,
            flow=flow_id))
    return out


def jsonapi_meta_omitted(body: bytes) -> bool:
    """True when a JSON:API document's TOP-LEVEL meta carries 'omitted'.

    Only the top level counts: that is the member the normalizer merges, so
    an 'omitted' key nested inside data or included is not this signal.
    """
    if not body or len(body) > JSONAPI_META_SCAN_MAX:
        return False
    try:
        doc = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return False
    if not isinstance(doc, dict):
        return False
    meta = doc.get("meta")
    return isinstance(meta, dict) and "omitted" in meta


def check_drupal_jsonapi_omitted(msg: ParsedMessage, body: bytes,
                                 flow_id: Optional[str] = None,
                                 transport: str = "http") -> List[Finding]:
    """HTTP-134: meta.omitted in a JSON:API response (posture, no CVE claim).

    Never a vulnerable/not verdict: a patched site running jsonapi.debug
    emits the same member, which is exactly why this carries no CVE.
    """
    if msg.kind != "response":
        return []
    ctype = (msg.get(b"content-type") or b"").strip().lower()
    if not ctype.startswith(JSONAPI_CTYPE):
        return []
    if not jsonapi_meta_omitted(body):
        return []
    ev: Dict[str, Any] = {
        "content_type": ctype.decode("latin-1", "replace")[:80],
        "transport": transport,
        "note": "A JSON:API response carries a top-level meta.omitted, "
                "which lists resources withheld for access reasons. Since "
                "the SA-CORE-2026-020 releases core emits it only when the "
                "jsonapi.debug parameter is on, and ships it false with the "
                "comment 'Do not enable on production sites: it discloses "
                "information about inaccessible resources.' So this host is "
                "either running JSON:API from before those releases or has "
                "debug on. This is posture, not a vulnerability verdict: "
                "verify patch level (12.0.1 / 11.5.1 / 11.4.15 / 10.6.24) "
                "and the jsonapi.debug setting. The omitted entries "
                "themselves are not logged.",
    }
    return [make_finding("HTTP-134", ev, flow=flow_id)]


# ---------------------------------------------------------------------------
# WordPress core tier (HTTP-120..123)
# ---------------------------------------------------------------------------
# Every rule inverts a condition read from the WordPress source and measured
# against WordPress's own functions running under PHP 8.3, in the sandbox on
# 2026-12-02: the 7.1.2 get_page_template guard (W1), the 7.0.2
# serve_batch_request_v1 and author__not_in fixes (W2), the 7.1.5
# get_working_dir_name hardening (W3) and the 7.1.5 pingback_processed guard
# (W4). Nothing here matches an attacker-chosen payload: each rule reads a
# fixed core field, a route or a request path, so the rejected signature
# engine stays rejected.
#
# Decoding follows PHP, not Go or Python convention. Query strings and
# urlencoded bodies are form-decoded ONCE. JSON follows json_decode: keys are
# case-sensitive and the last duplicate wins, which is what json.loads does -
# so docker_go_field's case folding is deliberately NOT reused here.

WP_UPGRADE_DIR = b"wp-content/upgrade/"
WP_SETUP_CONFIG = b"setup-config.php"
# The two spellings every WordPress REST route answers on. A rule covering
# one leaves the other open, so both are always read.
WP_RESTROUTE_PREFIX = b"/wp-json/"
WP_RESTROUTE_PARAM = b"rest_route"
WP_BATCH_ROUTE = b"batch/v1"
WP_V2_PREFIX = b"wp/v2/"
# W5 carriers: the unauthenticated comment endpoint and the REST comments
# route (both REST spellings handled by wp_rest_route).
WP_COMMENTS_POST = b"wp-comments-post.php"
WP_COMMENTS_ROUTE = b"wp/v2/comments"
# author_exclude is schema-typed "array of integer", so a legitimate client
# can only ever send digits, separators and whitespace.
WP_AUTHOR_EXCLUDE_OK = re.compile(rb"\A[0-9+,\-\s]*\Z")
# sanitize_title_with_dashes, query context, in source order.
_WP_PCT_OCTET = re.compile(r"%([a-fA-F0-9][a-fA-F0-9])")
_WP_PCT_RESTORE = re.compile(r"---([a-fA-F0-9][a-fA-F0-9])---")
_WP_ENTITY = re.compile(r"&.+?;", re.S)
_WP_NOT_ALLOWED = re.compile(r"[^%a-z0-9 _-]")
_WP_WS = re.compile(r"\s+")
_WP_DASHES = re.compile(r"-+")
_WP_TAGS = re.compile(r"<[^>]*>")
# wp_normalize_path: collapse a run of slashes that has something before it.
_WP_DUP_SLASH = re.compile(r"(?<=.)/+")


def wp_normalize_path(path: str) -> str:
    """wp_normalize_path(), minus the stream-wrapper split.

    Backslashes become forward slashes, repeated slashes collapse (except a
    leading pair, which has nothing before it to anchor the lookbehind), and
    a Windows drive letter is upper-cased. A batch path or template name
    never carries a stream wrapper, so that branch is left out.
    """
    p = path.replace("\\", "/")
    p = _WP_DUP_SLASH.sub("/", p)
    if len(p) > 1 and p[1] == ":":
        p = p[:1].upper() + p[1:]
    return p


def wp_validate_file(file: str) -> int:
    """validate_file() from wp-includes/functions.php, ported exactly.

    This is the gate WordPress 7.1.2 added in front of the decoded template
    name, so a non-zero return is precisely what the patch refuses. Note what
    it ALLOWS: a single '../' at the very end returns 0, and so does a bare
    '..' with no slash. Firing on "any '..' segment" would therefore report
    values the vendor's own fix permits, which is why the rule uses this
    function instead.
    """
    if file == "":
        return 0
    f = wp_normalize_path(file)
    if f == "../":
        return 1
    if f.count("../") > 1:
        return 1
    if "../" in f and not f.endswith("../"):
        return 1
    if len(f) > 1 and f[1] == ":":
        return 2
    return 0


def wp_basename(path: str) -> str:
    """wp_basename(): urlencode, fold %2F/%5C to '/', basename, urldecode.

    The encode-then-fold dance is why a SINGLE-encoded traversal dies here
    (its separators are real '/' after the form decode, so basename strips
    everything before the last one) while a DOUBLE-encoded one survives (its
    separators are still %xx text, and urlencode turns the '%' into '%25', so
    the uppercase '%2F' str_replace never matches).
    """
    enc = urllib.parse.quote(path, safe="")
    enc = enc.replace("%2F", "/").replace("%5C", "/")
    # PHP basename() strips trailing slashes before taking the last segment,
    # so "y/" -> "y", not "". Measured against the real wp_basename.
    enc = enc.rstrip("/")
    base = enc.rsplit("/", 1)[-1]
    return urllib.parse.unquote(base)


def wp_utf8_uri_encode(s: str, length: int = 200) -> str:
    """utf8_uri_encode(): percent-encode non-ASCII, bounded by *length*.

    Only non-ASCII is encoded, and every byte of a multibyte character is
    >= 0x80, so this can never manufacture a '.' or a '/' - which is why a
    non-ASCII slug cannot become a traversal.
    """
    out: List[str] = []
    used = 0
    for ch in s:
        if ord(ch) < 128:
            if used + 1 > length:
                break
            out.append(ch)
            used += 1
        else:
            enc = "".join("%%%02x" % b for b in ch.encode("utf-8"))
            if used + len(enc) > length:
                break
            out.append(enc)
            used += len(enc)
    return "".join(out)


def wp_sanitize_title_for_query(title: str) -> str:
    """sanitize_title_for_query() -> sanitize_title_with_dashes, query context.

    The 'save'-only branch is skipped, as WordPress skips it here. Two steps
    decide W1: valid %xx octets are carried through intact, and then every
    literal '.' becomes '-' while every character outside [%a-z0-9 _-] - the
    literal '/' included - is deleted. So a traversal can only reach the
    include as percent-encoded octets; literal dots and slashes never survive.
    """
    t = _WP_TAGS.sub("", title)
    t = _WP_PCT_OCTET.sub(r"---\1---", t)
    t = t.replace("%", "")
    t = _WP_PCT_RESTORE.sub(r"%\1", t)
    t = wp_utf8_uri_encode(t.lower(), 200)
    t = t.lower()
    t = _WP_ENTITY.sub("", t)
    t = t.replace(".", "-")
    t = _WP_NOT_ALLOWED.sub("", t)
    t = _WP_WS.sub("-", t)
    t = _WP_DASHES.sub("-", t)
    return t.strip("-")


def wp_pagename_pipeline(field_value: str) -> Dict[str, Any]:
    """The whole WordPress pagename path, from form-decoded field to verdict.

    *field_value* is the value as PHP would hold it in $_POST/$_GET, i.e.
    already form-decoded once. Returns the two intermediate values, whether
    get_page_template() would add a decoded candidate at all, and what
    validate_file() says about it.
    """
    step2 = wp_sanitize_title_for_query(wp_basename(field_value))
    step3 = urllib.parse.unquote(step2)
    differs = step3 != step2
    return {
        "step2": step2,
        "step3": step3,
        "differs": differs,
        "validate_file": wp_validate_file(step3),
        # 7.1.1 builds this unconditionally when differs; 7.1.2 also requires
        # validate_file() == 0.
        "template": ("page-%s.php" % step3) if differs else None,
    }


# The parse_url failure verdict, ported from PHP's own ext/standard/url.c
# (php_url_parse_ex2) rather than guessed, and measured against php-cli over
# an 8,924-input differential corpus with zero false positives and zero
# recall gap. The failure paths in url.c are unchanged across PHP 7.4 - 8.4
# (the only diffs in that span are a zend_bool -> bool rename, a
# php_replace_controlchars rename applied after parsing, and empty
# query/fragment allocation in 8.0), so this verdict is version-stable over
# every PHP minor WordPress 7.x supports (its floor is 7.4).
def _wp_port_ok(ps):
    i=0
    if i<len(ps) and ps[i] in "+-": i+=1
    j=i
    while j<len(ps) and ps[j].isdigit(): j+=1
    if j==i: return False
    try: v=int(ps[:j])
    except ValueError: return False
    return 0<=v<=65535
def _wp_authority_fails(auth):
    e=len(auth)
    for sep in "/?#":
        k=auth.find(sep)
        if k>=0: e=min(e,k)
    auth=auth[:e]
    at=auth.rfind("@")
    if at>=0: auth=auth[at+1:]
    if len(auth)>=2 and auth.startswith("[") and auth.endswith("]"): return False
    i=auth.rfind(":")
    if i>=0:
        ps=auth[i+1:]
        if len(ps)>5: return True
        if len(ps)>0 and not _wp_port_ok(ps): return True
        host=auth[:i]
    else:
        host=auth
    return host==""
def _wp_port_shaped(rest):
    j=0
    while j<len(rest) and rest[j].isdigit(): j+=1
    return 0<j<6 and (j==len(rest) or rest[j]=="/")
def _wp_port_tail_fails(whole, rest):
    """A port-shaped tail, as PHP's parse_port then parse_host treat it.

    An out-of-range value is an immediate failure. A valid one sets the port
    and parsing continues into parse_host on the UNADVANCED string, where the
    userinfo is stripped at the last '@' and the host runs up to the last
    ':'. An empty host there is the failure.
    """
    j=0
    while j<len(rest) and rest[j].isdigit(): j+=1
    if not _wp_port_ok(rest[:j]): return True
    t=whole
    for sep in "/?#":
        k=t.find(sep)
        if k>=0: t=t[:k]
    at=t.rfind("@")
    if at>=0: t=t[at+1:]
    i=t.rfind(":")
    host=t[:i] if i>=0 else t
    return host==""
def php_parse_url_fails(p: str) -> bool:
    if p.startswith("//"): return _wp_authority_fails(p[2:])
    if p.startswith("/"):  return False
    c=p.find(":")
    if c<0: return False
    prefix=p[:c]
    # PHP's scheme char test allows alnum, '+', '.', '-' with no requirement
    # that the first character be a letter, so '..' counts as a scheme.
    is_scheme=(c>0 and all(ch.isalnum() or ch in "+-." for ch in prefix))
    rest=p[c+1:]
    if is_scheme:
        if rest[:2]=="//": return _wp_authority_fails(rest[2:])
        # A port-shaped tail is read as a port even behind a scheme.
        if _wp_port_shaped(rest): return _wp_port_tail_fails(p, rest)
        return False
    qh=min([i for i in (p.find("?"),p.find("#")) if i>=0] or [len(p)])
    if rest and c<qh:
        if _wp_port_shaped(rest): return _wp_port_tail_fails(p, rest)
        return False
    # A bare trailing colon after a non-scheme prefix reaches just_path; only
    # a colon at index 0 with nothing after it is the empty-scheme failure.
    return c==0 and rest==""


def wp_parse_url_fails(path: str) -> bool:
    """wp_parse_url(): the placeholder rewrite, then the parse_url verdict.

    A batch member path normally starts with one '/', which the rewrite turns
    into 'placeholder://placeholder/...' - an authority that always parses. So
    a failure means the member carried something stranger than a route.
    """
    if path.startswith("//"):
        rewritten = "placeholder:" + path
    elif path.startswith("/"):
        rewritten = "placeholder://placeholder" + path
    else:
        rewritten = path
    return php_parse_url_fails(rewritten)


def wp_rest_route(target: bytes) -> Optional[bytes]:
    """The REST route a request addresses, in either spelling, or None.

    Both forms are read because the batch endpoint answers on both and a rule
    covering one of them leaves the other open.
    """
    q = target.find(b"?")
    path = target[:q] if q >= 0 else target
    query = target[q + 1:] if q >= 0 else b""
    low = path.lower()
    i = low.find(WP_RESTROUTE_PREFIX)
    if i >= 0:
        return path[i + len(WP_RESTROUTE_PREFIX):].strip(b"/")
    for pair in query.split(b"&"):
        name, _, value = pair.partition(b"=")
        if name == WP_RESTROUTE_PARAM:
            return urldecode(value).strip(b"/")
    return None


def wp_param_values(name: bytes, msg: ParsedMessage, body: bytes,
                    body_ctype: bytes, parts: Sequence[MultipartPart],
                    target: bytes) -> List[Tuple[str, str]]:
    """(carrier, value) for one parameter, in WP::parse_request's own order.

    WP::parse_request reads $_POST before $_GET, so a request carrying the
    field twice is judged on the POST copy first. Values are form-decoded
    once, as PHP does.
    """
    out: List[Tuple[str, str]] = []

    def add(carrier: str, raw: bytes) -> None:
        out.append((carrier, urldecode(raw).decode("latin-1", "replace")))

    if body and body_ctype == b"application/x-www-form-urlencoded":
        for pair in body.split(b"&"):
            n, _, v = pair.partition(b"=")
            if urldecode(n) == name:
                add("body", v)
    for p in (parts or ()):
        if p.name is not None and p.filename is None and p.name == name:
            out.append(("multipart", (p.content or b"").decode(
                "latin-1", "replace")))
    q = target.find(b"?")
    if q >= 0:
        for pair in target[q + 1:].split(b"&"):
            n, _, v = pair.partition(b"=")
            if urldecode(n) == name:
                add("query", v)
    return out


def check_wp_pagename_traversal(
        msg: ParsedMessage, body: bytes, body_ctype: bytes,
        parts: Sequence[MultipartPart], target: bytes,
        flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-120: a pagename that reaches the include as a traversal."""
    if msg.kind != "request":
        return []
    for carrier, value in wp_param_values(b"pagename", msg, body, body_ctype,
                                          parts, target):
        if not value:
            continue
        r = wp_pagename_pipeline(value)
        # The 7.1.2 condition, inverted: a decoded candidate is built AND
        # validate_file() refuses it.
        if r["differs"] and r["validate_file"] != 0:
            ev = {
                "carrier": carrier,
                "parameter": "pagename",
                "after_sanitize": r["step2"][:160],
                "after_urldecode": r["step3"][:160],
                "validate_file": r["validate_file"],
                "template_candidate": (r["template"] or "")[:160],
                "note": "A pagename value survives wp_basename and "
                        "sanitize_title_for_query as percent-encoded octets, "
                        "then urldecode turns it into a path validate_file() "
                        "refuses - exactly the candidate WordPress 7.1.2 "
                        "added that check to block. Literal dots and slashes "
                        "cannot reach here (the sanitizer dashes and strips "
                        "them), so a double-encoded traversal is the only "
                        "shape that fires.",
            }
            return [make_finding("HTTP-120", ev, flow=flow_id)]
    return []


def wp_json_body(body: bytes, body_ctype: bytes) -> Any:
    """json_decode() semantics: case-sensitive keys, last duplicate wins.

    json.loads matches PHP here, so no folding helper is involved; the Docker
    tier's case-folding field lookup must not be reused for WordPress.
    """
    if not body or b"json" not in body_ctype.lower():
        return None
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return None


def wp_batch_members(body: bytes, body_ctype: bytes) -> List[Dict[str, Any]]:
    """The batch members, from a JSON body or the urlencoded bracket form."""
    doc = wp_json_body(body, body_ctype)
    if isinstance(doc, dict) and isinstance(doc.get("requests"), list):
        return [m for m in doc["requests"] if isinstance(m, dict)]
    members: Dict[int, Dict[str, Any]] = {}
    if body and body_ctype == b"application/x-www-form-urlencoded":
        for pair in body.split(b"&"):
            n, _, v = pair.partition(b"=")
            keys = php_parse_keys(n)
            if len(keys) >= 3 and keys[0] == "requests":
                try:
                    idx = int(keys[1])
                except ValueError:
                    continue
                members.setdefault(idx, {})[keys[2]] = urldecode(v).decode(
                    "latin-1", "replace")
    return [members[k] for k in sorted(members)]


def wp_author_exclude_bad(value: Any) -> Optional[str]:
    """Is this author_exclude value outside the schema's integer list?"""
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return None
    if isinstance(value, list):
        for el in value:
            if isinstance(el, bool) or not isinstance(el, int):
                return "json:%s" % type(el).__name__
        return None
    if isinstance(value, str):
        if WP_AUTHOR_EXCLUDE_OK.match(value.encode("latin-1", "replace")):
            return None
        return "scalar"
    return "json:%s" % type(value).__name__


def check_wp_rest_batch(msg: ParsedMessage, body: bytes, body_ctype: bytes,
                        parts: Sequence[MultipartPart], target: bytes,
                        flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-121: batch desync (CVE-2026-63030) and author_exclude (60137)."""
    if msg.kind != "request":
        return []
    route = wp_rest_route(target)
    findings: List[Finding] = []

    # --- Trigger A: a member whose path PHP cannot parse ------------------
    if route is not None and route.lower().startswith(WP_BATCH_ROUTE):
        members = wp_batch_members(body, body_ctype)
        for i, m in enumerate(members):
            p = m.get("path")
            if not isinstance(p, str) or not p:
                continue
            if not wp_parse_url_fails(p):
                continue
            later = members[i + 1:]
            if not later:
                # Nothing follows, so nothing can shift: the attempt is
                # visible but inert.
                ev = {
                    "member_index": i,
                    "unparseable_path": p[:160],
                    "members": len(members),
                    "position": "last",
                    "note": "A batch member's path fails wp_parse_url, so "
                            "7.0.1 would store a WP_Error without adding to "
                            "$matches - but it is the last member, so no "
                            "later request can be shifted onto another "
                            "handler.",
                }
                findings.append(make_finding("HTTP-121", ev, severity=INFO,
                                             flow=flow_id))
                return findings
            # Later members exist: the arrays are now misaligned for all of
            # them. Escalate on the published chain's shape.
            nested = any(
                isinstance(x.get("path"), str)
                and WP_BATCH_ROUTE in x["path"].encode(
                    "latin-1", "replace").lower()
                for x in later)
            carries_author = any(
                "author_exclude" in (x.get("path") or "")
                or (isinstance(x.get("body"), dict)
                    and "author_exclude" in x["body"])
                for x in later)
            ev = {
                "member_index": i,
                "unparseable_path": p[:160],
                "members": len(members),
                "shifted_members": len(later),
                "nested_batch": nested,
                "later_author_exclude": carries_author,
                "note": "A batch member's path fails wp_parse_url. In 7.0.1 "
                        "the failed member is appended to $requests but not "
                        "to $matches, so every later member is dispatched "
                        "under the handler matched for the one after it. The "
                        "7.0.2 fix is the single line $matches[] = "
                        "$single_request.",
            }
            sev = CRITICAL if (nested or carries_author) else HIGH
            findings.append(make_finding("HTTP-121", ev, severity=sev,
                                         flow=flow_id))
            return findings

    # --- Trigger B: a non-integer author_exclude --------------------------
    def report_author(carrier: str, value: Any, shape: str) -> None:
        ev = {
            "carrier": carrier,
            "parameter": "author_exclude",
            "value_shape": shape,
            "note": "author_exclude is schema-typed as an array of integers, "
                    "so the REST layer rejects anything else before "
                    "WP_Query sees it and a real client never sends one. In "
                    "7.0.1 a scalar skipped the absint() path and was "
                    "imploded raw into post_author NOT IN (...); 7.0.2 "
                    "routes every value through wp_parse_id_list(). Outside "
                    "a desynced batch the server answers 400, so on its own "
                    "this is an attempt.",
        }
        findings.append(make_finding("HTTP-121", ev, severity=WARN,
                                     flow=flow_id))

    if route is not None and (route.lower().startswith(WP_V2_PREFIX)
                              or route.lower().startswith(WP_BATCH_ROUTE)):
        for carrier, value in wp_param_values(b"author_exclude", msg, body,
                                              body_ctype, parts, target):
            shape = wp_author_exclude_bad(value)
            if shape is not None:
                report_author(carrier, value, shape)
                return findings
        doc = wp_json_body(body, body_ctype)
        if isinstance(doc, dict) and "author_exclude" in doc:
            shape = wp_author_exclude_bad(doc["author_exclude"])
            if shape is not None:
                report_author("json", doc["author_exclude"], shape)
                return findings
        for m in wp_batch_members(body, body_ctype):
            mp = m.get("path")
            if isinstance(mp, str) and "author_exclude" in mp:
                q = mp.find("?")
                if q >= 0:
                    for pair in mp[q + 1:].split("&"):
                        n, _, v = pair.partition("=")
                        if urllib.parse.unquote_plus(n) == "author_exclude":
                            shape = wp_author_exclude_bad(
                                urllib.parse.unquote_plus(v))
                            if shape is not None:
                                report_author("batch_member_query", v, shape)
                                return findings
            mb = m.get("body")
            if isinstance(mb, dict) and "author_exclude" in mb:
                shape = wp_author_exclude_bad(mb["author_exclude"])
                if shape is not None:
                    report_author("batch_member_body", mb["author_exclude"],
                                  shape)
                    return findings
    return findings


def check_wp_upgrade_path(msg: ParsedMessage, target: bytes,
                          cfg: WatchConfig = WATCH_DEFAULTS,
                          flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-122: any request for a path under wp-content/upgrade/."""
    if msg.kind != "request":
        return []
    canon = canonical_uri_path(target)
    if canon is None:
        return []
    low = canon.lower()
    i = low.find(WP_UPGRADE_DIR)
    hit = WP_UPGRADE_DIR
    if i < 0:
        for extra in (cfg.wp_upgrade_dirs or ()):
            cand = extra.lower().encode("latin-1", "replace")
            if not cand.endswith(b"/"):
                cand += b"/"
            j = low.find(cand)
            if j >= 0:
                i, hit = j, cand
                break
    if i < 0:
        return []
    tail = low[i + len(hit):]
    if tail.endswith(WP_SETUP_CONFIG):
        sev, why = CRITICAL, "setup-config.php, the published exploit target"
    elif tail.endswith(b".php"):
        sev, why = HIGH, "a staged .php from a core, plugin or theme package"
    else:
        sev, why = WARN, "a directory or non-PHP request: recon for the name"
    ev = {
        "path": canon.decode("latin-1", "replace")[:200],
        "under_upgrade": tail.decode("latin-1", "replace")[:160],
        "upgrade_dir": hit.decode("latin-1", "replace"),
        "grade": why,
        "note": "WordPress reads and writes wp-content/upgrade/ only through "
                "the filesystem; nothing in core ever requests it over HTTP. "
                "Before 7.1.5 the working directory was the package name with "
                "'.tmp'/'.zip' stripped, so an attacker could predict it from "
                "the release number; 7.1.5 adds a random suffix via "
                "get_working_dir_name() and drops a silencing index.php in. "
                "Winning the race is not visible on the wire - the attempt "
                "is, and that is what this reports.",
    }
    return [make_finding("HTTP-122", ev, severity=sev, flow=flow_id)]


def wp_xmlrpc_methods(body: bytes) -> Optional[List[str]]:
    """methodName values of a system.multicall body, or None.

    The XML is scanned without resolving a DTD or any entity, so a hostile
    document cannot make this parser fetch or expand anything. WordPress's IXR
    server matches methodName exactly and case-sensitively, and refuses a
    nested system.multicall, so the same matching is used here.
    """
    if not body:
        return None
    head = body[:4096].lstrip()
    if not head.startswith(b"<"):
        return None
    try:
        text = body.decode("utf-8", "replace")
    except Exception:                                    # pragma: no cover
        return None
    call = re.search(r"<methodName>\s*([^<\s]+)\s*</methodName>", text)
    if not call or call.group(1) != "system.multicall":
        return None
    inner = text[call.end():]
    return re.findall(r"<name>\s*methodName\s*</name>\s*<value>\s*"
                      r"<string>\s*([^<]*?)\s*</string>", inner)


def check_wp_xmlrpc_multicall(msg: ParsedMessage, body: bytes, target: bytes,
                              flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-123: two or more pingback.ping members in one multicall."""
    if msg.kind != "request" or msg.method != b"POST":
        return []
    canon = canonical_uri_path(target)
    if canon is None or not canon.lower().endswith(b"/xmlrpc.php"):
        return []
    methods = wp_xmlrpc_methods(body)
    if methods is None:
        return []
    pings = [m for m in methods if m == "pingback.ping"]
    if len(pings) < 2:
        return []
    ev = {
        "path": canon.decode("latin-1", "replace")[:160],
        "members": len(methods),
        "pingback_members": len(pings),
        "note": "Core's own pingback client sends exactly one pingback.ping "
                "per request, and WordPress 7.1.5 added $pingback_processed "
                "so the server refuses every pingback after the first in a "
                "request (error 49). Two in one multicall is the shape that "
                "fix made inert, so the line needs no count tuning. Posture, "
                "not a CVE.",
    }
    return [make_finding("HTTP-123", ev, flow=flow_id)]


# --- W5 / HTTP-124: Comment2Shell (CVE-2026-93485) -------------------------
# The rule reads the one shape measured, in the sandbox on 2026-12-03, to
# break WordPress 7.1.0 and stay inert on 7.1.1: a blockquote start tag whose
# cite attribute value carries a raw CR or LF. The oracle (wp_comment2shell_
# oracle.php) ran WordPress's own kses + comment_text chain on both trees and
# confirmed this is exactly the firing set. Three measured facts fix the rule:
#
#   * kses splits a tag from '<' to the FIRST '>', quotes included, so a '>'
#     inside cite truncates the tag there and a newline after it never reaches
#     wpautop (cite="a>b\nc" is inert). The scan uses the same boundary.
#   * kses keeps only 'cite' on a comment blockquote and reserialises the tag,
#     dropping inter-attribute newlines; so a newline survives inside the tag
#     only when it sits inside the cite value. A newline in a stripped attr
#     (id="a\nb") or between attributes is inert and must not fire.
#   * a raw CR alone fires (wpautop standardises \r->\n before the placeholder
#     step); a tab does not; the match is case-insensitive on tag and attr.
#
# No rendered output or payload signature is involved: this is a grammar test
# on a fixed field, so the rejected signature engine stays rejected, and the
# victim's-own-sanitiser condition (a newline a valid cite URL can never hold)
# keeps it false-positive-free.

# kses element-name charset ([a-zA-Z0-9]+), matched at the start of a tag's
# inner text after optional leading whitespace. Case-insensitive.
_WP_TAG_NAME = re.compile(r"[a-z0-9]+", re.I)


def _wp_cite_value_newline(attrs: str) -> Optional[str]:
    """Walk a blockquote tag's attribute text; return the kind of newline
    ('LF'/'CR'/'CRLF') inside the first cite value that carries one, else None.

    *attrs* is the tag inner after the element name, already truncated at the
    kses tag boundary (the first '>'), so a cite value with no closing quote
    simply runs to the end of this string - which is what makes a '>' inside
    cite truncate the value before any later newline.
    """
    i, n = 0, len(attrs)
    while i < n:
        # skip whitespace and stray solidus between attributes
        while i < n and (attrs[i].isspace() or attrs[i] == "/"):
            i += 1
        if i >= n:
            break
        # attribute name: up to ws, '=', a quote, or '/'
        start = i
        while i < n and attrs[i] not in " \t\r\n\f=\"'/":
            i += 1
        name = attrs[start:i].lower()
        if i == start:
            # No name char consumed (a stray '=' or quote at this position):
            # skip one char so the walk always makes progress, and move on.
            i += 1
            continue
        while i < n and attrs[i].isspace():
            i += 1
        value = None
        if i < n and attrs[i] == "=":
            i += 1
            while i < n and attrs[i].isspace():
                i += 1
            if i < n and attrs[i] in "\"'":
                q = attrs[i]
                i += 1
                vstart = i
                while i < n and attrs[i] != q:
                    i += 1
                if i < n:            # closing quote found: a terminated value
                    value = attrs[vstart:i]
                    i += 1
                else:
                    # No closing quote before the kses tag boundary (the first
                    # '>' truncated it): kses never yields a clean cite here,
                    # and the oracle confirms such a submission is inert, so it
                    # is not the exploit shape. Leave value None.
                    value = None
            else:                    # unquoted value: to next whitespace
                vstart = i
                while i < n and not attrs[i].isspace():
                    i += 1
                value = attrs[vstart:i]
                # an unquoted value cannot hold a raw newline (ws ends it),
                # and a newline there is not inside quotes, so it never fires
                value = None
        if name == "cite" and value is not None:
            has_cr = "\r" in value
            has_lf = "\n" in value
            if has_cr and has_lf:
                return "CRLF"
            if has_lf:
                return "LF"
            if has_cr:
                return "CR"
    return None


def wp_blockquote_cite_newline(text: str) -> Optional[Dict[str, Any]]:
    """Scan a decoded comment body for the Comment2Shell shape.

    Returns evidence for the first blockquote whose cite value carries a CR or
    LF within kses's tag boundary, or None. All blockquotes are scanned, so a
    clean one before the exploit one does not mask it.
    """
    pos, n = 0, len(text)
    tag_index = -1
    while True:
        lt = text.find("<", pos)
        if lt < 0:
            return None
        gt = text.find(">", lt + 1)
        inner_end = gt if gt >= 0 else n
        inner = text[lt + 1:inner_end]
        pos = inner_end + 1 if gt >= 0 else n
        tag_index += 1
        # name: optional leading ws, reject a closing tag, match the name
        j = 0
        while j < len(inner) and inner[j].isspace():
            j += 1
        if j < len(inner) and inner[j] == "/":
            continue                                   # closing tag
        m = _WP_TAG_NAME.match(inner, j)
        if not m:
            continue
        if m.group(0).lower() != "blockquote":
            continue
        attrs = inner[m.end():]
        kind = _wp_cite_value_newline(attrs)
        if kind is not None:
            return {
                "tag_index": tag_index,
                "newline": kind,
            }


def check_wp_comment_newline(msg: ParsedMessage, body: bytes,
                             body_ctype: bytes,
                             parts: Sequence[MultipartPart],
                             target: bytes,
                             flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-124: a comment submission carrying the Comment2Shell shape.

    Two carriers, each read where its PHP sink actually reads:
      * POST wp-comments-post.php -> $_POST['comment'] (urlencoded body or a
        multipart text part). Query is not read: wp-comments-post reads POST.
      * POST the REST comments route (both spellings) -> 'content' as a string
        param (body / multipart / query, since WP_REST_Request merges them) or
        'content'/'content.raw' in a JSON body.
    """
    if msg.kind != "request" or msg.method != b"POST":
        return []
    canon = canonical_uri_path(target)

    def report(carrier: str, field: str, value: str) -> Optional[Finding]:
        ev0 = wp_blockquote_cite_newline(value)
        if ev0 is None:
            return None
        ev = {
            "carrier": carrier,
            "field": field,
            "element": "blockquote",
            "attribute": "cite",
            "newline": ev0["newline"],
            "note": "A comment carries a blockquote whose cite attribute value "
                    "holds a raw " + ev0["newline"] + ". On WordPress <= 7.1.0 "
                    "that newline survives the comment kses set inside the "
                    "cite value and reaches wpautop, whose pre-7.1.1 "
                    "'<p><blockquote([^>]*)>' regex stops at the newline "
                    "placeholder's '>' and injects '><p>' inside the "
                    "attribute (Comment2Shell, CVE-2026-93485). A valid cite "
                    "URL can never contain a newline, so this is the exploit "
                    "shape, not a false positive. 7.1.1's quoted-string-aware "
                    "regex makes it inert.",
        }
        return make_finding("HTTP-124", ev, flow=flow_id)

    # --- Carrier 1: wp-comments-post.php, 'comment' (POST body only) -------
    if canon is not None and canon.lower().endswith(WP_COMMENTS_POST):
        for carrier, value in wp_param_values(b"comment", msg, body,
                                              body_ctype, parts, target):
            if carrier == "query":
                continue                 # wp-comments-post reads $_POST only
            f = report(carrier, "comment", value)
            if f is not None:
                return [f]

    # --- Carrier 2: REST comments route, 'content' / content.raw ----------
    route = wp_rest_route(target)
    if route is not None and route.lower().startswith(WP_COMMENTS_ROUTE):
        for carrier, value in wp_param_values(b"content", msg, body,
                                              body_ctype, parts, target):
            f = report(carrier, "content", value)
            if f is not None:
                return [f]
        doc = wp_json_body(body, body_ctype)
        if isinstance(doc, dict):
            c = doc.get("content")
            if isinstance(c, str):
                f = report("json", "content", c)
                if f is not None:
                    return [f]
            elif isinstance(c, dict) and isinstance(c.get("raw"), str):
                f = report("json", "content.raw", c["raw"])
                if f is not None:
                    return [f]
    return []


def check_wp_fields(path: bytes, method: bytes,
                    flow_id: Optional[str] = None) -> List[Finding]:
    """h2c leg for the WordPress rules that ride the request target.

    The query string in :path gives W1 (pagename) and W2 trigger B
    (author_exclude) h2c coverage for nothing, and W3 reads the path itself.
    W5's REST 'content' param rides the query too, so its query carrier is
    covered here. W2 trigger A (a JSON/urlencoded batch body), W4 (an XML-RPC
    body) and W5's body/multipart/JSON carriers are not here: DATA frames
    reach no body sink, the same gap the README records for the other
    body-carried Tier F rules. A synthetic request-only message carries the
    query so the same rule code runs.
    """
    out: List[Finding] = []
    msg = ParsedMessage(kind="request")
    msg.method = method or b"GET"
    msg.target = path
    out.extend(check_wp_pagename_traversal(msg, b"", b"", (), path,
                                           flow_id=flow_id))
    out.extend(check_wp_rest_batch(msg, b"", b"", (), path, flow_id=flow_id))
    out.extend(check_wp_upgrade_path(msg, path, flow_id=flow_id))
    out.extend(check_wp_comment_newline(msg, b"", b"", (), path,
                                        flow_id=flow_id))
    out.extend(check_vb_routes(msg, b"", b"", (), path, flow_id=flow_id))
    return out


# === vBulletin tier (S1 HTTP-125, S2 HTTP-126) =============================
#
# Both rules arm on a route GRAMMAR, never on a port or a vBulletin
# fingerprint, and both read a field by PHP's own parse of the parameter
# name rather than by the raw name. The payload half of S2 is never
# inspected and the payload half of S1 is only ever parsed as PHP's
# serialize grammar, so neither is the rejected signature engine.
#
# Routes. vBulletin accepts a route both in the path and as a routestring
# parameter; the ostorlab write-up shows routestring=ajax/render/
# contententry_editor being accepted, and the exploitee.rs write-ups show the
# path form. vBulletin's server is closed commercial source and the sandbox
# cannot obtain it, so WHICH source wins when several disagree rests on those
# write-ups and is the one parity point with no code behind it. The rules do
# not depend on precedence: they fire on any of the three placements, which
# is the superset, and a request carrying the route plus the field is the
# exploit shape whichever source the router honours.
VB_ROUTE_SETTINGS = b"ajax/render/contententry_editor"
VB_ROUTE_WIDGET_PHP = b"ajax/render/widget_php"
VB_ROUTESTRING = b"routestring"
# S1's field path, under PHP's parse: conversation -> attachments -> any one
# index -> settings, and settings must be the LEAF. A request that sends
# settings[sub] makes settings an array, so no string ever reaches
# unserialize and the path is correctly four components long, not five.
VB_SETTINGS_PATH_HEAD = ("conversation", "attachments")
VB_SETTINGS_LEAF = "settings"
VB_RAWTEXT_PATH = ("conversation", "rawtext")
VB_WIDGET_CODE_PATH = ("widgetConfig", "code")
VB_ATTACH_CONFIG = b"[attach=config]"
# Bounds. A passive detector parses attacker-chosen input, so the serialize
# walk is capped on nesting and on node count. Both caps are far above any
# legitimate settings blob and keep a hostile payload from costing more than
# it should; a value that exceeds them is reported as unparsed, never fired.
VB_UNSER_MAX_DEPTH = 64
VB_UNSER_MAX_NODES = 4096


class _VbUnserState:
    __slots__ = ("found_object", "kinds", "classes", "nodes", "max_depth",
                 "signed_length")

    def __init__(self) -> None:
        self.found_object = False
        self.kinds: List[str] = []
        self.classes: List[str] = []
        self.nodes = 0
        self.max_depth = 0
        self.signed_length = False


def _vb_digits(data: bytes, i: int, allow_sign: bool = False
               ) -> Tuple[Optional[int], int, bool]:
    """Read a decimal run; returns (value, next index, sign_seen)."""
    n = len(data)
    sign_seen = False
    start = i
    if allow_sign and i < n and data[i:i + 1] in (b"+", b"-"):
        # PHP 8.3 rejects a signed length outright. The rule still accepts
        # '+' as a deliberate superset: older PHP, which vBulletin installs
        # still run on, took it, and no legitimate value carries it.
        if data[i:i + 1] == b"+":
            sign_seen = True
            i += 1
        else:
            return None, start, False
    d0 = i
    while i < n and 0x30 <= data[i] <= 0x39:
        i += 1
    if i == d0 or i - d0 > 10:
        return None, start, False
    return int(data[d0:i]), i, sign_seen


def _vb_class_name(data: bytes, i: int, st: _VbUnserState
                   ) -> Tuple[Optional[str], int]:
    """Read ':"<exactly len bytes>":' as PHP's unserializer does."""
    n = len(data)
    if i >= n or data[i:i + 1] != b":":
        return None, i
    i += 1
    length, i, signed = _vb_digits(data, i, allow_sign=True)
    if length is None:
        return None, i
    if signed:
        st.signed_length = True
    if data[i:i + 2] != b':"':
        return None, i
    i += 2
    if i + length > n:
        return None, i                    # truncated: the length does not fit
    cls = data[i:i + length]
    i += length
    if data[i:i + 2] != b'":':
        return None, i                    # the length does not match the name
    i += 2
    if not _PHP_CLASS_FIRST.match(cls[:1]):
        return None, i
    if b'";' in cls:
        return None, i                    # PHP rejects this class name
    return cls.decode("latin-1"), i


def _vb_unser_value(data: bytes, i: int, depth: int,
                    st: _VbUnserState) -> Optional[int]:
    """Parse one serialized value at *i*; return the index after it, or None.

    A port of PHP's unserializer grammar, not a search for 'O:'. Every
    accept/reject below was measured against php-cli 8.3.6 through
    oracles/vb_php_oracle.php.
    """
    n = len(data)
    st.nodes += 1
    if st.nodes > VB_UNSER_MAX_NODES or depth > VB_UNSER_MAX_DEPTH:
        return None
    if depth > st.max_depth:
        st.max_depth = depth
    if i >= n:
        return None
    tag = data[i:i + 1]
    if tag == b"N":
        return i + 2 if data[i:i + 2] == b"N;" else None
    if tag == b"b":
        return i + 4 if data[i:i + 4] in (b"b:0;", b"b:1;") else None
    if tag == b"i":
        if data[i:i + 2] != b"i:":
            return None
        j = i + 2
        if data[j:j + 1] in (b"-", b"+"):
            j += 1
        k = j
        while k < n and 0x30 <= data[k] <= 0x39:
            k += 1
        if k == j or data[k:k + 1] != b";":
            return None
        return k + 1
    if tag == b"d":
        if data[i:i + 2] != b"d:":
            return None
        end = data.find(b";", i + 2)
        if end < 0:
            return None
        body = data[i + 2:end]
        if not body:
            return None
        if body in (b"INF", b"-INF", b"NAN"):
            return end + 1
        try:
            float(body.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            return None
        return end + 1
    if tag in (b"s", b"S"):
        if data[i + 1:i + 2] != b":":
            return None
        length, j, _ = _vb_digits(data, i + 2)
        if length is None or data[j:j + 2] != b':"':
            return None
        j += 2
        if tag == b"s":
            if j + length > n:
                return None
            j += length
        else:
            # S: counts DECODED bytes, each \xx escape being one of them.
            taken = 0
            while taken < length:
                if j >= n:
                    return None
                if data[j:j + 1] == b"\\":
                    if j + 3 > n:
                        return None
                    j += 3
                else:
                    j += 1
                taken += 1
        if data[j:j + 2] != b'";':
            return None
        return j + 2
    if tag in (b"r", b"R"):
        if data[i + 1:i + 2] != b":":
            return None
        val, j, _ = _vb_digits(data, i + 2)
        if val is None or data[j:j + 1] != b";":
            return None
        return j + 1
    if tag == b"E":
        if data[i + 1:i + 2] != b":":
            return None
        length, j, _ = _vb_digits(data, i + 2)
        if length is None or data[j:j + 2] != b':"':
            return None
        j += 2
        if j + length > n:
            return None
        j += length
        if data[j:j + 2] != b'";':
            return None
        return j + 2                      # an enum case is not an object
    if tag == b"a":
        if data[i + 1:i + 2] != b":":
            return None
        count, j, _ = _vb_digits(data, i + 2)
        if count is None or data[j:j + 2] != b':{':
            return None
        j += 2
        for _ in range(count):
            # PHP requires an int or string key
            if data[j:j + 2] not in (b"i:", b"s:", b"S:"):
                return None
            j2 = _vb_unser_value(data, j, depth + 1, st)
            if j2 is None:
                return None
            j = _vb_unser_value(data, j2, depth + 1, st)
            if j is None:
                return None
        if data[j:j + 1] != b"}":
            return None
        return j + 1
    if tag in (b"O", b"C"):
        cls, j = _vb_class_name(data, i + 1, st)
        if cls is None:
            return None
        count, j, _ = _vb_digits(data, j)
        if count is None or data[j:j + 2] != b':{':
            return None
        j += 2
        if tag == b"O":
            for _ in range(count):
                if data[j:j + 2] not in (b"i:", b"s:", b"S:"):
                    return None
                j2 = _vb_unser_value(data, j, depth + 1, st)
                if j2 is None:
                    return None
                j = _vb_unser_value(data, j2, depth + 1, st)
                if j is None:
                    return None
        else:
            # C: carries exactly count bytes of opaque custom data, and the
            # length must match the braces exactly (measured: a short or long
            # count is rejected).
            if j + count > n:
                return None
            j += count
        if data[j:j + 1] != b"}":
            return None
        st.found_object = True
        if tag.decode("ascii") not in st.kinds:
            st.kinds.append(tag.decode("ascii"))
        if cls not in st.classes and len(st.classes) < 8:
            st.classes.append(cls[:120])
        return j + 1
    return None


def vb_serialized_object(value: bytes) -> Optional[Dict[str, Any]]:
    """Does PHP's unserializer accept *value*, and does it hold an object?

    Returns evidence when a complete serialized value parses AND an object
    (O: or C:) appears at any depth, else None. Measured against php-cli
    8.3.6: a leading space or newline, a lowercase o:/c:, a truncated value
    and a class-name length mismatch are all rejected, while trailing junk
    after a complete value is accepted (PHP returns the value and only warns
    'Extra data'), so trailing data is tolerated here the same way.

    A serialized ARRAY with no object never returns evidence. The fix is not
    available as a diff - vBulletin is closed source - so the rule keys on
    the object that the gadget chain needs rather than on the vendor's
    change, and an array stays silent.
    """
    if not value:
        return None
    st = _VbUnserState()
    end = _vb_unser_value(value, 0, 0, st)
    if end is None or not st.found_object:
        return None
    return {
        "kinds": list(st.kinds),
        "classes": list(st.classes),
        "depth": st.max_depth,
        "nodes": st.nodes,
        "consumed": end,
        "trailing_bytes": len(value) - end,
        "signed_length_form": st.signed_length,
    }


def vb_route_names(msg: ParsedMessage, body: bytes, body_ctype: bytes,
                   parts: Sequence[MultipartPart],
                   target: bytes) -> List[Tuple[str, bytes]]:
    """Every route this request names: the path, plus any routestring value.

    Returns (source, route) with source in {"path", "query", "body",
    "multipart"}. The route is lowercased and stripped of surrounding
    slashes so the path and parameter forms compare alike.
    """
    out: List[Tuple[str, bytes]] = []
    canon = canonical_uri_path(target)
    if canon:
        out.append(("path", canon.strip(b"/").lower()))
    for carrier, raw in vb_param_raw(VB_ROUTESTRING, msg, body, body_ctype,
                                     parts, target):
        out.append((carrier, raw.strip(b"/").lower()))
    return out


def vb_param_raw(name: bytes, msg: ParsedMessage, body: bytes,
                 body_ctype: bytes, parts: Sequence[MultipartPart],
                 target: bytes) -> List[Tuple[str, bytes]]:
    """Decoded values of an exactly-named parameter, across the carriers.

    Query string, urlencoded body and multipart TEXT parts. File parts are
    excluded: PHP puts those in $_FILES, so they never reach a $_POST field
    and firing on one would be a false positive.
    """
    out: List[Tuple[str, bytes]] = []

    def scan_pairs(blob: bytes, carrier: str) -> None:
        for pair in blob.replace(b";", b"&").split(b"&"):
            if not pair:
                continue
            k, _, v = pair.partition(b"=")
            if urldecode(k.strip()) == name:
                out.append((carrier, urldecode(v)))
    q = b""
    if target:
        qm = target.find(b"?")
        if qm >= 0:
            q = target[qm + 1:]
    if q:
        scan_pairs(q, "query")
    ctype = (body_ctype or b"").lower()
    if body and b"x-www-form-urlencoded" in ctype:
        scan_pairs(body, "body")
    for p in parts or ():
        if p.filename is not None:
            continue                       # $_FILES, not $_POST
        if p.name == name:
            out.append(("multipart", p.content or b""))
    return out


def vb_bracket_fields(msg: ParsedMessage, body: bytes, body_ctype: bytes,
                      parts: Sequence[MultipartPart],
                      target: bytes) -> List[Tuple[str, List[str], bytes]]:
    """Every parameter as (carrier, PHP-parsed key path, decoded value).

    The key path comes from php_parse_keys, PHP's own parse_str name parse,
    so a dotted top-level name, an unterminated bracket or a space are
    matched as PHP would store them and not as the raw name reads. One
    scoped divergence is recorded in the conformance tier: PHP gives an
    empty index [] the next free integer, while php_parse_keys reports it as
    '' - which does not reach these rules, whose attachment index is a
    wildcard.
    """
    out: List[Tuple[str, List[str], bytes]] = []

    def scan_pairs(blob: bytes, carrier: str) -> None:
        for pair in blob.replace(b";", b"&").split(b"&"):
            if not pair:
                continue
            k, _, v = pair.partition(b"=")
            raw = urldecode(k.strip())
            if not raw:
                continue
            out.append((carrier, php_parse_keys(raw), urldecode(v)))
    q = b""
    if target:
        qm = target.find(b"?")
        if qm >= 0:
            q = target[qm + 1:]
    if q:
        scan_pairs(q, "query")
    ctype = (body_ctype or b"").lower()
    if body and b"x-www-form-urlencoded" in ctype:
        scan_pairs(body, "body")
    for p in parts or ():
        if p.filename is not None:
            continue                       # $_FILES, not $_POST
        if p.name:
            out.append(("multipart", php_parse_keys(p.name),
                        p.content or b""))
    return out


def check_vb_routes(msg: ParsedMessage, body: bytes, body_ctype: bytes,
                    parts: Sequence[MultipartPart], target: bytes,
                    flow_id: Optional[str] = None) -> List[Finding]:
    """HTTP-125 and HTTP-126: the two vBulletin render routes."""
    if msg.kind != "request":
        return []
    routes = vb_route_names(msg, body, body_ctype, parts, target)
    if not routes:
        return []
    want = {VB_ROUTE_SETTINGS, VB_ROUTE_WIDGET_PHP}
    hits = [(src, r) for src, r in routes if r in want]
    if not hits:
        return []
    fields = vb_bracket_fields(msg, body, body_ctype, parts, target)
    out: List[Finding] = []

    # --- S2 / HTTP-126: widget_php with a non-empty widgetConfig[code] ----
    wp_src = next((src for src, r in hits if r == VB_ROUTE_WIDGET_PHP), None)
    if wp_src is not None:
        for carrier, path, value in fields:
            if tuple(path) != VB_WIDGET_CODE_PATH or not value:
                continue
            ev = {
                "route": VB_ROUTE_WIDGET_PHP.decode("ascii"),
                "route_source": wp_src,
                "field": "widgetConfig[code]",
                "field_carrier": carrier,
                "code_length": len(value),
                "vbulletin_session_cookie": vb_session_cookie(msg),
                "note": "A render of widget_php carrying a non-empty "
                        "widgetConfig[code]. vBulletin 5.5.5 made this "
                        "request render nothing for anyone: the AJAX handler "
                        "returns an empty template when the route's template "
                        "name is widget_php, and cleanRegistered unsets "
                        "widgetConfig before rendering. No current client "
                        "sends it, so the shape is the attack "
                        "(CVE-2019-16759, CISA KEV). The code itself is "
                        "never inspected or reported.",
            }
            out.append(make_finding("HTTP-126", ev, flow=flow_id))
            break

    # --- S1 / HTTP-125: contententry_editor with a serialized object ------
    se_src = next((src for src, r in hits if r == VB_ROUTE_SETTINGS), None)
    if se_src is not None:
        attach_config = any(
            tuple(path) == VB_RAWTEXT_PATH
            and VB_ATTACH_CONFIG in value.lower()
            for _c, path, value in fields)
        for carrier, path, value in fields:
            if len(path) != 4:
                continue
            if tuple(path[:2]) != VB_SETTINGS_PATH_HEAD:
                continue
            if path[3] != VB_SETTINGS_LEAF:
                continue
            obj = vb_serialized_object(value)
            if obj is None:
                continue
            sev = CRITICAL if attach_config else HIGH
            ev = {
                "route": VB_ROUTE_SETTINGS.decode("ascii"),
                "route_source": se_src,
                "field": "conversation[attachments][" + path[2][:32]
                         + "][settings]",
                "field_carrier": carrier,
                "attachment_index": path[2][:32],
                "object_kinds": obj["kinds"],
                "object_classes": obj["classes"],
                "serialized_depth": obj["depth"],
                "signed_length_form": obj["signed_length_form"],
                "trailing_bytes": obj["trailing_bytes"],
                "attach_config_tag": attach_config,
                "note": "A contententry_editor render carries a serialized "
                        "PHP OBJECT in an attachment's settings. The value "
                        "satisfies PHP's own unserializer grammar - a "
                        "grammar port, not a match on 'O:' - and the object "
                        "is what the Guzzle gadget chain needs; a serialized "
                        "array alone never fires. "
                        + ("conversation[rawtext] also carries an "
                           "[ATTACH=CONFIG] tag, the condition under which "
                           "the BBCode parser reads this settings field, so "
                           "the chain is complete (critical). "
                           if attach_config else
                           "No [ATTACH=CONFIG] tag accompanies it, so the "
                           "BBCode parser is not steered to read this field "
                           "on this request (high). ")
                        + "vBulletin2Shell, CVE-2026-137330. The serialized "
                          "bytes are not reported.",
            }
            out.append(make_finding("HTTP-125", ev, severity=sev,
                                    flow=flow_id))
            break
    return out


def vb_session_cookie(msg: ParsedMessage) -> bool:
    """Is a vBulletin session cookie present? An annotation, never a gate.

    A pre-5.5.5 admin is the only conceivable legitimate sender of the S2
    shape, and on a server that old the alert is true anyway, so this only
    colours the evidence.
    """
    for name, value in (msg.headers or ()):
        if name.lower() != b"cookie":
            continue
        low = value.lower()
        for marker in (b"bb_sessionhash", b"bb_lastvisit", b"bb_userid",
                       b"vbseo_", b"bb_password"):
            if marker in low:
                return True
    return False


def analyse_http1_message(msg: ParsedMessage, raw: bytes,
                          service: Optional[str] = None,
                          server_banner: Optional[bytes] = None,
                          cfg: WatchConfig = WATCH_DEFAULTS,
                          stats: Optional[Dict[str, int]] = None,
                          docker_armory: Optional["DockerArmory"] = None,
                          server_key: str = "",
                          drupal_armory: Optional["DrupalArmory"] = None,
                          host_hint: bytes = b"",
                          req_path_hint: bytes = b"",
                          now: float = 0.0,
                          peer: Optional[Tuple[str, str, int]] = None,
                          cpanel_armory: Optional["CpanelArmory"] = None,
                          connectwise_armory: Optional["ConnectWiseArmory"] = None,
                          automate_dedup: Optional["LeakDedup"] = None,
                          shortname_watch: Optional["ShortNameWatch"] = None,
                          exchange_watch: Optional["ExchangeWatch"] = None,
                          patheq_watch: Optional["IisPathEqWatch"] = None,
                          ) -> List[Finding]:
    """Run every Tier A/B/C rule over one parsed message."""
    findings: List[Finding] = []
    # ConnectWise tier: CW1 on the request target, CW2 on cleartext
    # /LabTech/ traffic, CW-A1 on a code-bearing /LabTech/ response. Every
    # one tolerates peer/armory/dedup being None (the synthetic call sites);
    # without a peer there is no dedup, which only the live analyzer needs.
    # HTTP-023: the request target is the only carrier.
    findings.extend(check_nemesiis(msg, peer=peer, flow_id=None))
    # Gate G3's widening, fed from both directions: an Exchange route on the
    # way out, an Exchange-only response header on the way back.
    if peer and exchange_watch is not None:
        if msg.kind == "request" and msg.target:
            if exchange_route_match(msg.target):
                exchange_watch.mark(peer[1], "route", now)
        elif msg.kind == "response":
            if exchange_response_marker(msg) is not None:
                exchange_watch.mark(peer[1], "response_header", now)
    # HTTP-025 / HTTP-026. A NemesIIS request carries a token and dots too,
    # so one request can match both rules; both are emitted, cross-linked,
    # because they need two different patches - the 2026-12-08 .NET update
    # and the 2026-12-10 Windows update - and a NOC has to apply both.
    # The response-side annotations, fed here and read on later requests.
    if peer and patheq_watch is not None and msg.kind == "response":
        if stale_path_body(raw, msg):
            patheq_watch.mark_stale(peer[1], now)
        if (msg.status in IisPathEqWatch.LOGIN_STATUSES and req_path_hint):
            patheq_watch.mark_denied(peer[0], req_path_hint, now)
    _y3 = check_iis_patheq(msg, peer=peer, exchange_watch=exchange_watch,
                           patheq_watch=patheq_watch, now=now, flow_id=None)
    if _y3:
        _nem = [f for f in findings if f.code == "HTTP-023"]
        if _nem:
            for f in _y3:
                f.evidence["also_nemesiis"] = _nem[0].code
                f.evidence["separate_patch"] = (
                    "CVE-2026-105519 needs the 2026-12-10 Windows update; "
                    "CVE-2026-142748 needs the 2026-12-08 .NET update")
            for f in _nem:
                f.evidence["also_iis_patheq"] = _y3[0].code
        findings.extend(_y3)
    # HTTP-024 on HTTP/1.1. The CVE's path is HTTP/2 and HTTP/3, so the
    # same broken invariant here fires the same code with NO CVE
    # attribution: it is a real defect, just not this CVE.
    if msg.kind == "request" and shortname_watch is not None and peer:
        if msg.target and path_has_shortname(msg.target):
            shortname_watch.mark(peer[0], now)
    if msg.kind == "response" and msg.status == 206:
        _y2_ctx: Dict[str, Any] = {"transport": "http1"}
        if peer:
            _y2_ctx["client"], _y2_ctx["server"] = peer[0], peer[1]
        if (peer and shortname_watch is not None
                and shortname_watch.seen(peer[0], now)):
            _y2_ctx["shortname_probe_recent"] = True
        _y2_b = multipart_byteranges_boundary(msg.get(b"content-type") or b"")
        if _y2_b is not None:
            body = raw[msg.body_offset:] if msg.body_offset else b""
            findings.extend(RangePartScanner(
                _y2_b, flow_id=None, ctx=_y2_ctx,
                attribute_cve=False).feed(body))
        else:
            _y2_cr = msg.get(b"content-range") or b""
            if _y2_cr:
                findings.extend(content_range_findings(
                    _y2_cr, "response_header", _y2_ctx, flow_id=None,
                    attribute_cve=False))
    findings.extend(check_screenconnect_wizard(
        msg, peer=peer, armory=connectwise_armory, now=now,
        body=raw[msg.body_offset:] if msg.body_offset else b"",
        body_visible=bool(msg.body_offset), flow_id=None))
    findings.extend(check_automate_cleartext(
        msg, peer=peer, armory=connectwise_armory, dedup=automate_dedup,
        now=now, stats=stats, flow_id=None))
    if msg.kind == "response":
        observe_automate_version(msg, raw, req_path_hint, peer,
                                 connectwise_armory, now)
        findings.extend(check_automate_code_fetch(
            msg, raw, req_path_hint, peer=peer, armory=connectwise_armory,
            dedup=automate_dedup, now=now, stats=stats, flow_id=None))
    # cPanel tier: observe a /cpsess 307 leak (response side), then run the
    # Basic-auth control-byte rules (request side). Both tolerate peer/armory
    # being None (the synthetic call sites).
    observe_cpanel_response(msg, peer, cpanel_armory, now)
    findings.extend(check_cpanel_basic(msg, peer, cpanel_armory, now,
                                       flow_id=None))

    # Oracle XDB tier Z1 (request-header trigger). Runs on every HTTP leg -
    # plain-HTTP XDB ports fall here directly, and the 1521 TNS leg feeds
    # reconstructed HTTP through this same path (transport is set there).
    findings.extend(check_oracle_xdb_auth(msg, flow_id=None))

    cl_vals = msg.get_all(b"content-length")
    te_vals = msg.get_all(b"transfer-encoding")
    cl_value, cl_defects = parse_content_length(cl_vals)
    te = analyse_transfer_encoding(te_vals)

    # --- HTTP-001 CL + TE both present ---
    if cl_vals and te_vals:
        findings.append(make_finding("HTTP-001", {
            "content_length": [v.decode("latin-1")[:80] for v in cl_vals],
            "transfer_encoding": [v.decode("latin-1")[:80] for v in te_vals],
            "http_version": (msg.version or b"").decode("latin-1"),
            # the Netty 1.1-only guard is exactly this case on HTTP/1.0
            "http_10": msg.version == b"1.0",
        }, severity=HIGH if msg.version == b"1.0" else WARN))

    # --- HTTP-002 Transfer-Encoding deviations ---
    if te["present"] and te["defects"]:
        findings.append(make_finding("HTTP-002", {
            "codings": te["codings"],
            "defects": sorted(set(te["defects"])),
            "treated_as_chunked": te["chunked"],
        }))

    # --- HTTP-003 Content-Length deviations ---
    if cl_defects:
        findings.append(make_finding("HTTP-003", {
            "values": [v.decode("latin-1")[:80] for v in cl_vals],
            "defects": sorted(set(cl_defects)),
        }))

    # --- HTTP-006 / 007 / 008 grammar ---
    if msg.bare_lf or msg.bare_cr:
        findings.append(make_finding("HTTP-006", {
            "bare_lf": msg.bare_lf, "bare_cr": msg.bare_cr,
            "note": "Line terminator deviation. Benign on its own in some "
                    "stacks; a desync primitive when paired with a framing "
                    "finding on the same message.",
        }))
    if msg.space_before_colon:
        findings.append(make_finding("HTTP-007", {
            "note": "RFC 9112 5.1: a recipient MUST reject such a message.",
        }))
    if msg.obs_fold and msg.kind == "request":
        findings.append(make_finding("HTTP-008", {
            "note": "RFC 9112 5.2: obs-fold is not allowed in a request.",
        }))

    # --- chunk-level rules ---
    body = b""
    te_end: Optional[int] = None
    if te["chunked"]:
        sc = scan_chunked(raw, msg.body_offset)
        if sc.defects:
            size_defects = [d for d in sc.defects if d.startswith("chunk_size")]
            if size_defects:
                findings.append(make_finding("HTTP-004", {
                    "defects": sorted(set(size_defects))}))
        if sc.ext_defects:
            findings.append(make_finding("HTTP-005", {
                "defects": sorted(set(sc.ext_defects)),
                "note": "An unclosed quote cannot occur in a well-formed "
                        "chunk extension and is the published smuggling "
                        "vector in Jetty and Netty.",
            }))
        if sc.complete:
            te_end = sc.end_offset
            body = b""  # chunk data is not reassembled; counters only
        # --- HTTP-022 request trailers toward http.sys ---
        if msg.kind == "request" and sc.trailers:
            banner = (server_banner or b"").lower()
            is_httpsys = (b"microsoft-httpapi" in banner
                          or b"microsoft-iis" in banner)
            findings.append(make_finding(
                "HTTP-022",
                {
                    "trailer_fields": [n.decode("latin-1")[:60]
                                       for n, _ in sc.trailers][:10],
                    "trailer_header_declared": bool(msg.get(b"trailer")),
                    "server_banner": (server_banner or b"").decode("latin-1")[:80]
                                     or None,
                    "precondition_unobserved": True,
                    "note": "EnableTrailerSupport is device config and is not "
                            "visible from a tap. Microsoft published the "
                            "component but not the malformation, so "
                            "posture-of-possible is the ceiling; no signature "
                            "will be reverse-engineered.",
                },
                severity=WARN if is_httpsys else INFO))
    else:
        if cl_value is not None:
            end = msg.body_offset + cl_value
            body = raw[msg.body_offset:end]

    # --- HTTP-009 framer disagreement ---
    if cl_value is not None and te["chunked"] and te_end is not None:
        cl_end = msg.body_offset + cl_value
        if cl_end != te_end:
            lo, hi = min(cl_end, te_end), max(cl_end, te_end)
            remainder = raw[lo:hi]
            looks_like_request = bool(
                REQUEST_LINE_RE.match(remainder.split(b"\n", 1)[0].rstrip(b"\r")))
            if looks_like_request:
                findings.append(make_finding("HTTP-009", {
                    "cl_end_offset": cl_end,
                    "te_end_offset": te_end,
                    "smuggled_bytes": hi - lo,
                    "smuggled_request_line":
                        remainder.split(b"\n", 1)[0].rstrip(b"\r")
                        .decode("latin-1")[:120],
                    "note": "The two framers delimit this message differently "
                            "and the difference parses as a request line.",
                }))

    # --- HTTP-010 response framing ---
    if msg.kind == "response":
        anomalies = []
        if cl_vals and te_vals:
            anomalies.append("cl_and_te")
        if cl_defects:
            anomalies.append("invalid_content_length")
        if anomalies:
            findings.append(make_finding("HTTP-010", {
                "anomalies": sorted(set(anomalies))}))

    # HTTP-103. Its own statement rather than a branch of the chain below:
    # the response leg is where a Docker server identifies itself, and
    # arming here is what lets the request rules run against a capture
    # whose requests arrive on other connections.
    if msg.kind == "response" and docker_armory is not None:
        findings.extend(check_docker_api_response(
            msg, armory=docker_armory, server_key=server_key, cfg=cfg,
            stats=stats))

    # Drupal tier (HTTP-114/119), response side: arming plus the two
    # response-driven findings. The response body is read the same bounded
    # way a request body is.
    if msg.kind == "response" and drupal_armory is not None:
        d_body, _ = request_body(msg, raw, cfg.body_cap)
        findings.extend(check_drupal_response(
            msg, d_body, drupal_armory, host_hint, req_path_hint,
            server_key, cfg=cfg, now=now, stats=stats, flow_id=None))

    # Drupal JSON:API tier (HTTP-134), response side. Outside the armory
    # block for the same reason as D7: a vnd.api+json response is already
    # Drupal-specific. The media type is checked before the body is read so
    # an ordinary response costs nothing.
    if msg.kind == "response":
        _ja_ctype = (msg.get(b"content-type") or b"").strip().lower()
        if _ja_ctype.startswith(JSONAPI_CTYPE):
            _ja_body, _ = request_body(msg, raw, cfg.body_cap)
            findings.extend(check_drupal_jsonapi_omitted(
                msg, _ja_body, flow_id=None))

    if msg.kind == "request":
        findings.extend(check_host(msg))
        findings.extend(check_range_overflow(msg))
        findings.extend(check_accept_encoding(msg))
        findings.extend(check_credentials(msg, body, service))
        # --- Tier E ---
        findings.extend(check_shellshock(msg, cfg))
        findings.extend(check_java4shell(msg))
        findings.extend(check_struts_s2045(msg, cfg))
        findings.extend(check_exchange_proxylogon(msg, cfg))
        findings.extend(check_ncentral_forwarded_bypass(msg, cfg, stats))
        findings.extend(check_lookup_grammar(msg, cfg, stats))
        # --- Tier T: tool markers (headers + request-target, no body) ---
        findings.extend(check_tool_markers(
            msg.headers, msg.target or b"", flow_id=None,
            method=msg.method or b""))
        # --- Tier F ---
        # The decoded body is built once and shared: dechunking a 23 MB
        # body twice would be the kind of cost that gets a rule disabled.
        decoded, body_info = request_body(msg, raw, cfg.body_cap)
        findings.extend(check_react2shell(msg, decoded, body_info, cfg,
                                          stats))
        findings.extend(check_spring4shell(msg, decoded, body_info, cfg))
        findings.extend(check_struts_s2046(msg, decoded, body_info, cfg))
        findings.extend(check_exchange_proxyshell(msg, decoded, cfg))
        findings.extend(check_sharepoint_toolshell(msg, decoded, cfg, stats))
        php_ctype, php_cparams = parse_content_type(msg.get(b"content-type"))
        struts_parts: Sequence[MultipartPart] = ()
        if php_ctype == b"multipart/form-data":
            php_parts, _ = parse_multipart(
                decoded, php_cparams.get(b"boundary", b""))
            findings.extend(check_php_aftershell(msg, php_parts, cfg, stats))
            struts_parts = php_parts
        findings.extend(check_struts_param_rules(
            msg, decoded, cfg, stats, parts=struts_parts,
            body_ctype=php_ctype or b""))
        # HTTP-113. Shares the already-parsed multipart parts and the
        # content-type parameters, so the body is not parsed a third time.
        findings.extend(check_django_raster(
            msg, decoded, cfg, stats, parts=struts_parts,
            body_ctype=php_ctype or b"", body_cparams=php_cparams,
            body_info=body_info, flow_id=None))
        findings.extend(check_rack_method_override(
            msg, decoded, cfg, stats, parts=struts_parts,
            body_ctype=php_ctype or b""))
        # --- Drupal tier (HTTP-115..118), request side -------------------
        # D5 (httpoxy) is unarmed; D2/D3/D4 arm against a host shown to be
        # installed Drupal. The host key is this request's Host plus the
        # server identity.
        findings.extend(check_httpoxy_proxy(msg, flow_id=None))
        if drupal_armory is not None:
            d_host = msg.get(b"host") or b""
            d_key = DrupalArmory.key(d_host, server_key)
            d_armed = drupal_armory.is_installed(
                d_key, now, cfg.drupal_evidence_ttl)
            d_base = drupal_armory.base_path(d_key)
            d_major = drupal_armory.major(d_key)
            findings.extend(check_drupal_pathinfo(
                msg.target or b"", d_armed, d_base, flow_id=None))
            findings.extend(check_drupal_render_keys(
                msg, decoded, php_ctype or b"", struts_parts,
                msg.target or b"", d_armed,
                safe_keys=cfg.drupal_safe_keys, flow_id=None))
            findings.extend(check_drupal_placeholder_keys(
                msg, decoded, php_ctype or b"", struts_parts,
                msg.target or b"", d_armed, d_major, flow_id=None))
        # --- Drupal JSON:API tier (HTTP-133), request side ----------------
        # Outside the armory block on purpose: D7 arms on the JSON:API base
        # path plus the filter/sort grammar, which is already Drupal-
        # specific, so a decoupled frontend whose API calls are the only
        # Drupal traffic on the tap is covered. Same reasoning as the
        # WordPress tier immediately below.
        findings.extend(check_drupal_jsonapi_paths(
            msg.target or b"", base=cfg.jsonapi_base_path, flow_id=None))
        # --- WordPress core tier (HTTP-120..123) -------------------------
        # These arm on path and field grammar, not on a WordPress
        # fingerprint: every trigger is already specific to WordPress, which
        # also covers sites that strip X-Generator and the wp-json Link
        # header. Parameters are read POST-before-GET, the order
        # WP::parse_request itself uses.
        findings.extend(check_wp_pagename_traversal(
            msg, decoded, php_ctype or b"", struts_parts,
            msg.target or b"", flow_id=None))
        findings.extend(check_wp_rest_batch(
            msg, decoded, php_ctype or b"", struts_parts,
            msg.target or b"", flow_id=None))
        findings.extend(check_wp_upgrade_path(
            msg, msg.target or b"", cfg=cfg, flow_id=None))
        findings.extend(check_wp_xmlrpc_multicall(
            msg, decoded, msg.target or b"", flow_id=None))
        findings.extend(check_wp_comment_newline(
            msg, decoded, php_ctype or b"", struts_parts,
            msg.target or b"", flow_id=None))
        findings.extend(check_vb_routes(
            msg, decoded, php_ctype or b"", struts_parts,
            msg.target or b"", flow_id=None))
        findings.extend(check_soap_axis(msg, decoded, body_info, cfg, stats))
        # HTTP-100/101/102 in one call: all three key on the same routed
        # path, so splitting them by tier label would parse it three
        # times. They are dispatched here rather than with Tier E because
        # HTTP-100's critical grade needs the decoded body.
        findings.extend(check_adcs_esc8(msg, decoded, body_info, cfg,
                                        stats, flow_id=None))
        # HTTP-104..107. Dispatched here for the same reason as the ADCS
        # tier: the create and exec-create bodies are what D2 and D3 read.
        # The route, the framing and the raw target come from the message.
        if docker_armory is not None:
            docker_ctype, _dkparams = parse_content_type(
                msg.get(b"content-type"))
            findings.extend(check_docker_api_request(
                msg.target or b"", msg.method or b"", docker_ctype or b"",
                decoded, content_length=cl_value,
                chunked=bool(te["chunked"]),
                armory=docker_armory, server_key=server_key, cfg=cfg,
                stats=stats,
                body_visible=not (body_info or {}).get(
                    "inspect_truncated", False)))
        # --- Tier G ---
        findings.extend(check_brotli(msg, decoded, body_info, cfg.brotli,
                                     stats))
    elif cfg.brotli is not None and cfg.brotli_scan_responses:
        # Outbound fetches: a client library decoding a br response is the
        # other half of this CVE. Most outbound traffic is TLS, so this is
        # off unless an operator turns it on.
        decoded, body_info = request_body(msg, raw, cfg.body_cap)
        findings.extend(check_brotli(msg, decoded, body_info, cfg.brotli,
                                     stats))

    return findings


# ---------------------------------------------------------------------------
# BuildKit gRPC: protobuf field reader and the CVE-2024-23653 correlator
# ---------------------------------------------------------------------------
#
# Why a hand-rolled protobuf reader rather than a generated stub: a passive
# module must decode bytes an attacker chose, and a generated stub carries a
# schema dependency plus allocation driven by declared lengths. This reader
# extracts five fields by number, bounds-checks before every slice, and
# never allocates on a length it has not already seen bytes for.
#
# The rule it feeds is the gateway patch read backwards. BuildKit v0.12.5
# added, in solver/llbsolver/bridge.go:
#
#     func (b *llbBridge) validateEntitlements(p executor.ProcessInfo) error {
#         ent, err := loadEntitlements(b.builder)
#         ...
#         v := entitlements.Values{
#             NetworkHost:      p.Meta.NetMode == pb.NetMode_HOST,
#             SecurityInsecure: p.Meta.SecurityMode == pb.SecurityMode_INSECURE,
#         }
#         return ent.Check(v)
#     }
#
# called from Run and from Exec, which before the fix called neither. The
# entitlements in `ent` are the ones granted at Solve time; Meta.NetMode
# comes from NewContainerRequest.Network and Meta.SecurityMode from
# InitMessage.Security (frontend/gateway/container/container.go Start, and
# gateway.go:1353). So the condition this module tests is the condition the
# daemon's own patch tests, with the verdict inverted: a build that did not
# ask for an entitlement at Solve time, then asked for the matching mode on
# the interactive container API, is a request a patched daemon refuses.
#
# That is also why the correlation is mandatory rather than decorative. A
# NetMode of HOST on its own is a legitimate, documented build option; it
# is only the absence of the matching grant in the same build that has no
# conforming form, because a conforming client asks at Solve time.

PB_VARINT, PB_I64, PB_LEN, PB_SGROUP, PB_EGROUP, PB_I32 = 0, 1, 2, 3, 4, 5

# A protobuf varint is at most ten base-128 groups (64 bits). Go's decoder
# rejects an eleventh group, so this reader stops there too.
PB_MAX_VARINT_SHIFT = 63
# A ceiling on fields scanned per message. BuildKit's largest request here
# has eleven fields; this is three orders of magnitude of headroom and
# exists only so a crafted message cannot spin the scanner.
PB_MAX_FIELDS = 4096


def pb_varint(buf: bytes, i: int) -> Optional[Tuple[int, int]]:
    """Read a base-128 varint at *i*; return (value, next index) or None.

    None means the encoding is not a varint Go would accept: it ran off the
    end of the buffer, or it carried an eleventh continuation group.
    """
    val = 0
    shift = 0
    n = len(buf)
    while i < n:
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, i
        shift += 7
        if shift > PB_MAX_VARINT_SHIFT:
            return None
    return None


def pb_parse(buf: bytes,
             limit: int = PB_MAX_FIELDS) -> Tuple[List[Tuple[int, int, Any]], bool]:
    """Scan a protobuf message into (fields, clean).

    Each field is (number, wire type, value): an int for varint/I64/I32 and
    bytes for a length-delimited field. *clean* is True only when the scan
    consumed the whole buffer with every field well-formed, which is the
    condition under which Go's Unmarshal returns a populated struct. A
    partial scan returns what it read with clean False, and the rules
    decline to act on it - the daemon acted on nothing, so neither do we.
    """
    out: List[Tuple[int, int, Any]] = []
    i = 0
    n = len(buf)
    while i < n:
        if len(out) >= limit:
            return out, False
        head = pb_varint(buf, i)
        if head is None:
            return out, False
        key, i = head
        wt = key & 7
        fnum = key >> 3
        if fnum == 0:
            # Field number zero is reserved and no encoder emits it.
            return out, False
        if wt == PB_VARINT:
            got = pb_varint(buf, i)
            if got is None:
                return out, False
            val, i = got
            out.append((fnum, wt, val))
        elif wt == PB_I64:
            if i + 8 > n:
                return out, False
            out.append((fnum, wt, int.from_bytes(buf[i:i + 8], "little")))
            i += 8
        elif wt == PB_I32:
            if i + 4 > n:
                return out, False
            out.append((fnum, wt, int.from_bytes(buf[i:i + 4], "little")))
            i += 4
        elif wt == PB_LEN:
            got = pb_varint(buf, i)
            if got is None:
                return out, False
            ln, i = got
            # Bounds check before the slice, so a declared length of 2**40
            # costs a comparison rather than a copy.
            if ln > n - i:
                return out, False
            out.append((fnum, wt, bytes(buf[i:i + ln])))
            i += ln
        else:
            # Wire types 3 and 4 are groups, removed in proto3. BuildKit's
            # messages are proto3 and Go's decoder errors on a group it has
            # no field for, so stopping here is what the daemon does.
            return out, False
    return out, True


def pb_enum(val: Optional[int]) -> Optional[int]:
    """Read a varint as a protobuf enum, which is an int32 field.

    This is not cosmetic. A proto3 enum is stored in an int32, and both Go
    and the reference C++ implementation truncate the decoded varint to 32
    bits with wraparound, so Security = 2**32 + 1 arrives at the daemon as
    1 - which is SecurityMode INSECURE. A reader that compared the full
    varint against 1 would see 4294967297, call it "not INSECURE" and stay
    silent on the exact request the daemon honours. Found by the Google
    protobuf oracle, which disagreed with this module on 2**31.
    """
    if val is None:
        return None
    v = val & 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


def pb_first(fields: Sequence[Tuple[int, int, Any]], number: int,
             wire: int) -> Optional[Any]:
    """The LAST value for *number* at wire type *wire*, or None.

    Last, not first: protobuf's merge semantics give a repeated appearance
    of a scalar field the final value, which is what Go's Unmarshal leaves
    in the struct.
    """
    found = None
    for fnum, wt, val in fields:
        if fnum == number and wt == wire:
            found = val
    return found


def pb_all(fields: Sequence[Tuple[int, int, Any]], number: int,
           wire: int) -> List[Any]:
    return [val for fnum, wt, val in fields if fnum == number and wt == wire]


# -- gRPC length-prefixed message framing -----------------------------------

GRPC_PREFIX_LEN = 5
# Our buffering ceiling, not a protocol limit: gRPC's default maximum
# receive size is 4 MiB, and a frame declaring more than that is dropped
# rather than accumulated.
GRPC_MAX_MESSAGE = 4 << 20


def grpc_messages(buf: bytes) -> Tuple[List[Tuple[int, bytes]], int,
                                       Optional[str]]:
    """Split a gRPC data stream into messages.

    Returns (messages, consumed, defect). Each message is (compressed flag,
    payload). *consumed* is how many bytes are finished with, so a caller
    can keep the tail for the next DATA frame. A message still arriving
    stops the walk without being consumed; a malformed or oversized one
    stops it with a defect named.
    """
    out: List[Tuple[int, bytes]] = []
    i = 0
    n = len(buf)
    while i + GRPC_PREFIX_LEN <= n:
        flag = buf[i]
        ln = int.from_bytes(buf[i + 1:i + 5], "big")
        if flag not in (0, 1):
            # The compressed-flag byte is 0 or 1; anything else means this
            # is not gRPC framing and the walk cannot be trusted onward.
            return out, i, "grpc_bad_compressed_flag"
        if ln > GRPC_MAX_MESSAGE:
            return out, n, "grpc_message_over_cap"
        if i + GRPC_PREFIX_LEN + ln > n:
            break
        out.append((flag, bytes(buf[i + GRPC_PREFIX_LEN:
                                    i + GRPC_PREFIX_LEN + ln])))
        i += GRPC_PREFIX_LEN + ln
    return out, i, None


# -- BuildKit wire constants ------------------------------------------------
#
# Every number below is read off BuildKit v0.12.5's own .proto files rather
# than inferred: api/services/control/control.proto (SolveRequest),
# frontend/gateway/pb/gateway.proto (NewContainerRequest, ExecMessage,
# InitMessage) and solver/pb/ops.proto (the two enums).

BUILDKIT_BUILDID_HEADER = b"buildkit-controlapi-buildid"
BUILDKIT_SOLVE = b"/moby.buildkit.v1.Control/Solve"
BUILDKIT_NEWCONTAINER = (
    b"/moby.buildkit.v1.frontend.LLBBridge/NewContainer")
BUILDKIT_EXECPROCESS = (
    b"/moby.buildkit.v1.frontend.LLBBridge/ExecProcess")
BUILDKIT_METHODS = (BUILDKIT_SOLVE, BUILDKIT_NEWCONTAINER,
                    BUILDKIT_EXECPROCESS)

SOLVE_F_REF = 1
SOLVE_F_ENTITLEMENTS = 9
NEWCONTAINER_F_CONTAINERID = 1
NEWCONTAINER_F_NETWORK = 3
EXEC_F_PROCESSID = 1
EXEC_F_INIT = 2
INIT_F_CONTAINERID = 1
INIT_F_SECURITY = 5

NETMODE_UNSET, NETMODE_HOST, NETMODE_NONE = 0, 1, 2
SECURITYMODE_SANDBOX, SECURITYMODE_INSECURE = 0, 1
NETMODE_NAMES = {0: "UNSET", 1: "HOST", 2: "NONE"}
SECURITYMODE_NAMES = {0: "SANDBOX", 1: "INSECURE"}

ENT_SECURITY_INSECURE = "security.insecure"
ENT_NETWORK_HOST = "network.host"
# util/entitlements/entitlements.go Parse accepts exactly these two.
BUILDKIT_ENTITLEMENTS = (ENT_SECURITY_INSECURE, ENT_NETWORK_HOST)


def buildkit_solve_grants(payload: bytes) -> Optional[Dict[str, Any]]:
    """Decode a Control/Solve request's Ref and Entitlements.

    None when the message does not decode cleanly: an unparsed Solve tells
    us nothing about what was granted, and guessing an empty grant set
    there would manufacture the exact condition the rule fires on.
    """
    fields, clean = pb_parse(payload)
    if not clean:
        return None
    ref = pb_first(fields, SOLVE_F_REF, PB_LEN)
    ents: List[str] = []
    for raw in pb_all(fields, SOLVE_F_ENTITLEMENTS, PB_LEN):
        try:
            ents.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            # Go would fail the whole Unmarshal on an invalid UTF-8 string
            # field, so the message granted nothing.
            return None
    return {
        # The RAW bytes are the join key, because the gateway calls carry
        # this same value as an HTTP/2 header and a lossy decode on one
        # side only would stop the two matching.
        "ref_raw": ref or b"",
        "ref": ref.decode("utf-8", "replace")[:128] if ref else None,
        "granted": frozenset(ents),
    }


def buildkit_newcontainer(payload: bytes) -> Optional[Dict[str, Any]]:
    """Decode a NewContainerRequest's ContainerID and Network."""
    fields, clean = pb_parse(payload)
    if not clean:
        return None
    cid = pb_first(fields, NEWCONTAINER_F_CONTAINERID, PB_LEN)
    net = pb_first(fields, NEWCONTAINER_F_NETWORK, PB_VARINT)
    return {
        "container_id": (cid.decode("utf-8", "replace")[:128]
                         if cid else None),
        # Absent means proto3's zero value, which is NetMode UNSET.
        # Present means an int32, so the varint is truncated the way the
        # daemon's enum field truncates it.
        "netmode": NETMODE_UNSET if net is None else pb_enum(net),
    }


def buildkit_exec_init(payload: bytes) -> Optional[Dict[str, Any]]:
    """Decode an ExecMessage carrying an InitMessage.

    Returns None when the message does not decode, and a dict with
    ``init`` False when it decodes but carries one of the other oneof arms
    (File, Resize, Signal): those start no process and ask for no mode.
    """
    fields, clean = pb_parse(payload)
    if not clean:
        return None
    pid = pb_first(fields, EXEC_F_PROCESSID, PB_LEN)
    init = pb_first(fields, EXEC_F_INIT, PB_LEN)
    out: Dict[str, Any] = {
        "process_id": pid.decode("utf-8", "replace")[:128] if pid else None,
        "init": False, "container_id": None,
        "security": SECURITYMODE_SANDBOX,
    }
    if init is None:
        return out
    ifields, iclean = pb_parse(init)
    if not iclean:
        return None
    cid = pb_first(ifields, INIT_F_CONTAINERID, PB_LEN)
    sec = pb_first(ifields, INIT_F_SECURITY, PB_VARINT)
    out["init"] = True
    out["container_id"] = cid.decode("utf-8", "replace")[:128] if cid else None
    out["security"] = (SECURITYMODE_SANDBOX if sec is None
                       else pb_enum(sec))
    return out


# A build id is a UUID in practice, but it is attacker-supplied, so it is
# treated as an opaque key with a length bound.
BUILDKIT_BUILDID_MAX = 128
# Per-connection ceiling on buffered gRPC DATA. A Solve carries the whole
# LLB definition and is the only large message of the three, and there is
# one Solve per build; the gateway messages are a few hundred bytes.
BUILDKIT_BUFFER_BUDGET = 8 << 20
# Grants are held per (server, build id) because buildx issues the Solve and
# the gateway calls on the same gRPC connection, but a reconnect inside one
# build would otherwise lose the grant and silence the rule.
BUILDKIT_ARMORY_MAX = 512


class BuildkitArmory:
    """Per-server record of what each build was granted at Solve time.

    The rule needs both halves of the correlation, and only ever fires when
    it has seen the Solve. A build whose Solve happened before the capture
    started has no entry, so it is not reported: an unknown grant set is
    not an empty one.
    """

    def __init__(self, limit: int = BUILDKIT_ARMORY_MAX):
        self.limit = limit
        self.grants: "OrderedDict[Tuple[str, bytes], Dict[str, Any]]" = \
            OrderedDict()
        self.containers: "OrderedDict[Tuple[str, bytes, str], int]" = \
            OrderedDict()

    def _trim(self, od: "OrderedDict") -> None:
        while len(od) > self.limit:
            od.popitem(last=False)

    def record_solve(self, server: str, build_id: bytes,
                     info: Dict[str, Any]) -> None:
        key = (server, build_id[:BUILDKIT_BUILDID_MAX])
        prior = self.grants.get(key)
        if prior is not None:
            # One build id, two Solve requests: keep the union, so a
            # re-sent Solve cannot be used to shrink the recorded grant
            # set and conjure a finding.
            info = dict(info)
            info["granted"] = prior["granted"] | info["granted"]
        self.grants[key] = info
        self.grants.move_to_end(key)
        self._trim(self.grants)

    def granted(self, server: str,
                build_id: bytes) -> Optional[FrozenSet[str]]:
        info = self.grants.get((server, build_id[:BUILDKIT_BUILDID_MAX]))
        return None if info is None else info["granted"]

    def solve_ref(self, server: str, build_id: bytes) -> Optional[str]:
        info = self.grants.get((server, build_id[:BUILDKIT_BUILDID_MAX]))
        return None if info is None else info.get("ref")

    def record_container(self, server: str, build_id: bytes,
                         container_id: Optional[str], netmode: int) -> None:
        if not container_id:
            return
        key = (server, build_id[:BUILDKIT_BUILDID_MAX], container_id)
        self.containers[key] = netmode
        self.containers.move_to_end(key)
        self._trim(self.containers)

    def container_netmode(self, server: str, build_id: bytes,
                          container_id: Optional[str]) -> Optional[int]:
        if not container_id:
            return None
        return self.containers.get(
            (server, build_id[:BUILDKIT_BUILDID_MAX], container_id))


def check_buildkit_gateway(method: bytes, payload: bytes,
                           build_id: Optional[bytes],
                           armory: Optional[BuildkitArmory],
                           server: str,
                           flow_id: Optional[str] = None,
                           transport: str = "h2c") -> List[Finding]:
    """Correlate a BuildKit gateway container request with its Solve grants.

    HTTP-108 (CVE-2024-23653). The Solve leg only records; the two gateway
    legs compare what they ask for against what the recorded Solve granted
    and report the mismatch, which is what the v0.12.5 patch refuses.
    """
    findings: List[Finding] = []
    if armory is None:
        return findings

    if method == BUILDKIT_SOLVE:
        # A Solve carries NO build-id metadata header - measured on a real
        # buildx session, and the reason is in BuildKit's own client:
        # buildid.AppendToOutgoingContext is applied by
        # gatewayClientForBuild (client/build.go), so only the LLBBridge
        # calls are tagged. The join key is the Solve's own Ref, which
        # client/build.go:51 hands to gatewayClientForBuild as the build
        # id. Keying the Solve on a header it never sends would record no
        # grants at all, and HTTP-108 could never fire on real traffic.
        info = buildkit_solve_grants(payload)
        if info is None or not info["ref_raw"]:
            return findings
        armory.record_solve(server, info["ref_raw"], info)
        return findings

    if not build_id:
        # A gateway call with no build-id metadata: the second half of the
        # pair is unavailable, so nothing is decidable.
        return findings

    granted = armory.granted(server, build_id)
    if granted is None:
        # Solve not seen on this capture. Reporting here would be a guess
        # about what the build was allowed to do.
        return findings

    bid = build_id.decode("latin-1", "replace")[:BUILDKIT_BUILDID_MAX]
    base = {
        "attack": "BuildKit interactive-container entitlement bypass",
        "cve": "CVE-2024-23653",
        "transport": transport,
        "build_id": bid,
        "solve_ref": armory.solve_ref(server, build_id),
        "granted_entitlements": sorted(granted),
        "note": "BuildKit v0.12.5 added validateEntitlements to the "
                "gateway's Run and Exec, which before the fix performed "
                "no entitlement check at all. This finding is that same "
                "comparison: a mode asked for on the interactive "
                "container API that the build's own Solve did not request. "
                "A conforming client asks at Solve time, so the mismatch "
                "has no benign form.",
    }

    if method == BUILDKIT_NEWCONTAINER:
        info = buildkit_newcontainer(payload)
        if info is None:
            return findings
        armory.record_container(server, build_id, info["container_id"],
                                info["netmode"])
        if (info["netmode"] == NETMODE_HOST
                and ENT_NETWORK_HOST not in granted):
            ev = dict(base)
            ev.update({
                "method": "NewContainer",
                "container_id": info["container_id"],
                "requested": "NetMode=HOST",
                "missing_entitlement": ENT_NETWORK_HOST,
                "daemon_check": "entitlements.Values{NetworkHost: true} "
                                "fails Set.Check without network.host",
            })
            findings.append(make_finding("HTTP-108", ev, flow=flow_id))
        return findings

    if method == BUILDKIT_EXECPROCESS:
        info = buildkit_exec_init(payload)
        if info is None or not info["init"]:
            return findings
        if (info["security"] == SECURITYMODE_INSECURE
                and ENT_SECURITY_INSECURE not in granted):
            ev = dict(base)
            ev.update({
                "method": "ExecProcess",
                "process_id": info["process_id"],
                "container_id": info["container_id"],
                "requested": "SecurityMode=INSECURE",
                "missing_entitlement": ENT_SECURITY_INSECURE,
                "daemon_check": "entitlements.Values{SecurityInsecure: "
                                "true} fails Set.Check without "
                                "security.insecure",
            })
            net = armory.container_netmode(server, build_id,
                                          info["container_id"])
            if net is not None:
                ev["container_netmode"] = NETMODE_NAMES.get(net, net)
            findings.append(make_finding("HTTP-108", ev, flow=flow_id))
        return findings

    return findings


# ---------------------------------------------------------------------------
# Tier D: cleartext HTTP/2 and gRPC
# ---------------------------------------------------------------------------

RAPID_RESET_MULTIPLIER = 2.0
RAPID_RESET_WINDOW = 1.0


@dataclass
class H2Stream:
    stream_id: int
    opened_at: float
    server_responded: bool = False
    reset: bool = False
    path: Optional[bytes] = None
    is_grpc: bool = False
    # Set only for the three BuildKit methods HTTP-108 reads, so an
    # ordinary gRPC stream costs no buffering at all.
    grpc_method: Optional[bytes] = None
    build_id: Optional[bytes] = None
    grpc_buf: Optional[bytearray] = None
    grpc_saturated: bool = False
    # HTTP-024 (IIS2Bleed). range_count comes from the request on this
    # stream; the scanner exists only for a 206 multipart/byteranges reply,
    # so every other stream costs one attribute lookup per DATA frame.
    range_count: int = 0
    status: Optional[bytes] = None
    range_scanner: Optional["RangePartScanner"] = None


class H2ConnectionState:
    """Per-connection HTTP/2 state for the Tier D rules."""

    def __init__(self, flow_id: str, synced: bool = True,
                 cfg: WatchConfig = WATCH_DEFAULTS,
                 php_cfg: Optional[PhpCookieConfig] = None,
                 buildkit_armory: Optional[BuildkitArmory] = None,
                 server_key: str = "",
                 peer: Optional[Tuple[str, str, int]] = None,
                 connectwise_armory: Optional["ConnectWiseArmory"] = None,
                 automate_dedup: Optional["LeakDedup"] = None,
                 shortname_watch: Optional["ShortNameWatch"] = None,
                 exchange_watch: Optional["ExchangeWatch"] = None,
                 patheq_watch: Optional["IisPathEqWatch"] = None):
        self.flow_id = flow_id
        # Carried for the ConnectWise tier: h2c IS a cleartext leg, so CW2
        # applies there, and without the peer its 24 h per-pair dedup could
        # not work and an agent fleet would flood. Deliberately NOT passed
        # to the cPanel rules, whose own preflight asked for no port-based
        # X1 h2c case; that gap stays exactly as it was recorded.
        self.peer = peer
        self.connectwise_armory = connectwise_armory
        self.automate_dedup = automate_dedup
        self.shortname_watch = shortname_watch
        self.exchange_watch = exchange_watch
        self.patheq_watch = patheq_watch
        self._now = 0.0
        self.synced = synced
        if php_cfg is not None:
            cfg = replace(cfg, php=php_cfg)
        self.cfg = cfg
        self.dec_client = HpackDecoder(synced=synced)
        self.dec_server = HpackDecoder(synced=synced)
        self.streams: Dict[int, H2Stream] = {}
        self.reset_events: List[float] = []
        self.peer_max_concurrent = DEFAULT_MAX_CONCURRENT
        self.peer_max_header_list = DEFAULT_MAX_HEADER_LIST
        self.reported: set = set()
        self.grpc_seen = False
        self.gnmi_seen = False
        self.rapid_reset_reported = False
        # Whether the client's connection preface has been dealt with.
        # It is NOT always already gone by the time frames start arriving:
        # on an h2c upgrade the client sends the preface only AFTER the
        # server's 101, so anything that strips it at upgrade time strips
        # an empty buffer. See _feed_h2.
        self.client_preface_done = False
        self.buildkit_armory = buildkit_armory
        self.server_key = server_key
        # One budget for the whole connection rather than a cap per stream:
        # a per-stream cap multiplied by a crafted number of streams is not
        # a bound. Exhausting it stops buffering, which can only cost a
        # detection - never invent one, because an unrecorded Solve leaves
        # the grant set unknown and HTTP-108 declines to fire on unknown.
        self.grpc_budget = BUILDKIT_BUFFER_BUDGET

    # -- helpers ----------------------------------------------------------
    def _once(self, key: str) -> bool:
        if key in self.reported:
            return False
        self.reported.add(key)
        return True

    def observe_settings(self, frame: H2Frame) -> None:
        payload = frame.payload
        for i in range(0, len(payload) - 5, 6):
            ident = int.from_bytes(payload[i:i + 2], "big")
            value = int.from_bytes(payload[i + 2:i + 6], "big")
            if ident == SETTINGS_MAX_CONCURRENT_STREAMS:
                self.peer_max_concurrent = value
            elif ident == SETTINGS_MAX_HEADER_LIST_SIZE:
                self.peer_max_header_list = value
            elif ident == SETTINGS_HEADER_TABLE_SIZE:
                self.dec_client.max_table_size = value

    # -- the rules --------------------------------------------------------
    def feed(self, frames: Sequence[H2Frame], from_client: bool,
             now: Optional[float] = None) -> List[Finding]:
        now = time.time() if now is None else now
        self._now = now
        findings: List[Finding] = []
        pending_block: Optional[Dict[str, Any]] = None

        for fr in frames:
            if fr.ftype == FRAME_SETTINGS and not from_client:
                self.observe_settings(fr)
            elif fr.ftype == FRAME_SETTINGS and from_client:
                self.observe_settings(fr)

            # --- HTTP-062: header block assembly ---
            if fr.ftype in (FRAME_HEADERS, FRAME_PUSH_PROMISE):
                if pending_block is not None:
                    findings.append(self._continuation_finding(
                        pending_block, "new_header_block_before_end_headers"))
                frag = strip_header_padding(fr)
                pending_block = {
                    "stream": fr.stream_id, "bytes": len(frag),
                    "frames": 1, "cont_frames": 0, "fragments": [frag],
                }
                if fr.flags & FLAG_END_HEADERS:
                    findings.extend(self._finish_block(pending_block,
                                                       from_client, fr))
                    pending_block = None
            elif fr.ftype == FRAME_CONTINUATION:
                if pending_block is None:
                    if self._once("orphan_continuation"):
                        findings.append(make_finding("HTTP-062", {
                            "reason": "continuation_without_header_block",
                            "stream": fr.stream_id,
                        }, flow=self.flow_id))
                    continue
                pending_block["bytes"] += len(fr.payload)
                pending_block["frames"] += 1
                pending_block["cont_frames"] += 1
                pending_block["fragments"].append(fr.payload)
                if fr.flags & FLAG_END_HEADERS:
                    findings.extend(self._finish_block(pending_block,
                                                       from_client, fr))
                    pending_block = None
            else:
                if pending_block is not None:
                    # RFC 9113 6.10: a header block must not be interrupted.
                    findings.append(self._continuation_finding(
                        pending_block,
                        f"interrupted_by_{FRAME_NAMES.get(fr.ftype, fr.ftype)}"))
                    pending_block = None

            # --- HTTP-108: gRPC DATA sink for the BuildKit methods ---
            if fr.ftype == FRAME_DATA and from_client:
                findings.extend(self._grpc_data(fr))

            # --- HTTP-024: multipart/byteranges part headers ---
            if fr.ftype == FRAME_DATA and not from_client:
                _y2_s = self.streams.get(fr.stream_id)
                if _y2_s is not None and _y2_s.range_scanner is not None:
                    findings.extend(
                        _y2_s.range_scanner.feed(strip_data_padding(fr)))

            # --- stream bookkeeping for HTTP-061 ---
            if fr.ftype == FRAME_HEADERS and from_client:
                self.streams.setdefault(
                    fr.stream_id, H2Stream(fr.stream_id, now))
            elif fr.ftype in (FRAME_HEADERS, FRAME_DATA) and not from_client:
                st = self.streams.get(fr.stream_id)
                if st:
                    st.server_responded = True
            elif fr.ftype == FRAME_RST_STREAM and from_client:
                st = self.streams.get(fr.stream_id)
                if st and not st.server_responded and not st.reset:
                    st.reset = True
                    self.reset_events.append(now)
                    f = self._check_rapid_reset(now)
                    if f:
                        findings.append(f)

        if pending_block is not None:
            # block left open at the end of this batch: not an error by
            # itself, the next segment may continue it.
            pass
        return findings

    def _grpc_data(self, fr: H2Frame) -> List[Finding]:
        """Accumulate and dispatch gRPC messages on a BuildKit stream.

        Only streams whose :path was one of the three BuildKit methods have
        a buffer at all, so every other DATA frame on the connection is a
        dictionary lookup and a return.
        """
        st = self.streams.get(fr.stream_id)
        if st is None or st.grpc_buf is None or st.grpc_method is None:
            return []
        payload = strip_data_padding(fr)
        if not payload:
            return []
        if st.grpc_saturated:
            return []
        if len(payload) > self.grpc_budget:
            # Mark the stream rather than truncating: a truncated Solve
            # would decode to a smaller grant set than was really sent,
            # which is the one error that could manufacture a finding.
            self.grpc_budget += len(st.grpc_buf)
            st.grpc_saturated = True
            st.grpc_buf = bytearray()
            return []
        self.grpc_budget -= len(payload)
        st.grpc_buf.extend(payload)

        msgs, consumed, defect = grpc_messages(bytes(st.grpc_buf))
        if consumed:
            self.grpc_budget += consumed
            del st.grpc_buf[:consumed]
        if defect is not None:
            # Not gRPC framing after all, or a message past the cap: stop
            # reading this stream. Reported nowhere, because a framing
            # defect on a stream we only opportunistically decode is not
            # evidence of anything.
            self.grpc_budget += len(st.grpc_buf)
            st.grpc_saturated = True
            st.grpc_buf = bytearray()

        findings: List[Finding] = []
        for flag, body in msgs:
            if flag:
                # grpc-encoding compression. BuildKit's client does not
                # compress, and decompressing an attacker-chosen stream in
                # a passive module is a trade this module does not make, so
                # this is a stated evasion route rather than a guess.
                continue
            findings.extend(check_buildkit_gateway(
                st.grpc_method, body, st.build_id,
                self.buildkit_armory, self.server_key,
                flow_id=self.flow_id))
        return findings

    def _continuation_finding(self, block: Dict[str, Any],
                              reason: str) -> Finding:
        return make_finding("HTTP-062", {
            "reason": reason,
            "stream": block["stream"],
            "block_bytes": block["bytes"],
            "continuation_frames": block.get("cont_frames", 0),
            "note": "RFC 9113 6.10 requires an uninterrupted header block; "
                    "an interruption has no benign reading.",
        }, flow=self.flow_id)

    def _finish_block(self, block: Dict[str, Any], from_client: bool,
                      fr: H2Frame) -> List[Finding]:
        findings: List[Finding] = []
        limit = self.peer_max_header_list or DEFAULT_MAX_HEADER_LIST
        if block["bytes"] > limit:
            findings.append(make_finding("HTTP-062", {
                "reason": "header_block_exceeds_peer_limit",
                "stream": block["stream"],
                "block_bytes": block["bytes"],
                "peer_max_header_list_size": limit,
                "note": "Threshold is the peer's own advertised SETTINGS "
                        "value, not an invented number.",
            }, flow=self.flow_id))
        # The cap counts CONTINUATION frames, not the HEADERS frame that
        # opened the block: a cap named for one thing must measure that thing.
        if block.get("cont_frames", 0) > MAX_CONTINUATION_FRAMES:
            findings.append(make_finding("HTTP-062", {
                "reason": "excessive_continuation_frames",
                "stream": block["stream"],
                "continuation_frames": block["cont_frames"],
                "threshold": MAX_CONTINUATION_FRAMES,
            }, confidence=HEURISTIC, flow=self.flow_id))

        decoder = self.dec_client if from_client else self.dec_server
        if not decoder.synced:
            return findings
        blob = b"".join(block["fragments"])
        try:
            headers, defects = decoder.decode(blob)
        except HpackError as exc:
            findings.append(make_finding("HTTP-062", {
                "reason": "hpack_decode_error",
                "stream": block["stream"],
                "error": str(exc),
            }, confidence=HEURISTIC, flow=self.flow_id))
            return findings

        if "integer_trailing_zero_group" in defects:
            findings.append(make_finding("HTTP-063", {
                "stream": block["stream"],
                "defects": sorted(set(defects)),
                "note": "HPACK integers are least-significant group first, so "
                        "a value-preserving pad can only be a trailing zero "
                        "group. A correct encoder never emits one.",
            }, flow=self.flow_id))
        elif "integer_exceeds_32bit" in defects:
            findings.append(make_finding("HTTP-063", {
                "stream": block["stream"],
                "defects": sorted(set(defects)),
            }, confidence=HEURISTIC, flow=self.flow_id))

        findings.extend(self._header_rules(headers, block, from_client))
        return findings

    def _header_rules(self, headers: Sequence[Tuple[bytes, bytes]],
                      block: Dict[str, Any], from_client: bool) -> List[Finding]:
        findings: List[Finding] = []
        hmap: Dict[bytes, bytes] = {}
        for n, v in headers:
            hmap.setdefault(n.lower(), v)
        total = sum(len(n) + len(v) + 32 for n, v in headers)
        ctype = hmap.get(b"content-type", b"")
        path = hmap.get(b":path", b"")
        is_grpc = ctype.startswith(b"application/grpc")
        if is_grpc:
            self.grpc_seen = True
        if is_grpc and from_client and path in BUILDKIT_METHODS:
            # The build id travels as gRPC metadata, which on the wire is an
            # ordinary header (client/buildid/metadata.go sets the key
            # "buildkit-controlapi-buildid"), so it is already decoded here
            # and the correlator needs nothing from the protobuf.
            st = self.streams.setdefault(
                block["stream"], H2Stream(block["stream"], 0.0))
            st.is_grpc = True
            st.path = path
            st.grpc_method = path
            # Exactly one, not the first. BuildKit's own
            # buildid.FromIncomingContext is
            #     if ids := md.Get(metadataKey); len(ids) == 1 { ... }
            #     return ""
            # so two build-id headers leave the daemon with NO build id at
            # all. Taking the first would have httpwatch name a build the
            # daemon never associated the call with - a finding whose
            # stated reason would be wrong, and a way to point the rule at
            # someone else's grant set.
            bids = [hv.strip(b" \t") for hn, hv in headers
                    if hn.lower() == BUILDKIT_BUILDID_HEADER]
            if len(bids) == 1 and bids[0]:
                st.build_id = bids[0][:BUILDKIT_BUILDID_MAX]
            if st.grpc_buf is None:
                st.grpc_buf = bytearray()
        is_gnmi = any(m in path for m in GNMI_PATH_MARKERS)
        if is_gnmi:
            self.gnmi_seen = True

        # --- Tier E over decoded h2 request headers ---
        # _finish_block has already run HPACK, so every rule that reads
        # only headers and the request line gets h2c coverage for free.
        # The rules that need a body (the rest of Tier F, and Tier G) do
        # not: DATA frames reach no body sink, which the README states as a
        # gap. HTTP-086/087/088 are here because they read no body either -
        # over-approximation on a leg Exchange and SharePoint cannot
        # actually serve, since IIS supports HTTP/2 only over TLS.
        if not from_client:
            # --- HTTP-024 (IIS2Bleed) response headers ---
            # The only response-body rule in this module, and it starts
            # here: a scanner is created only for a 206 whose content type
            # is multipart/byteranges. A 200 whose body merely contains the
            # words "Content-Range" never gets one.
            _y2_st = self.streams.get(block["stream"])
            _status = hmap.get(b":status", b"")
            if _y2_st is not None:
                _y2_st.status = _status
            if _status == b"206":
                _y2_ctx: Dict[str, Any] = {"transport": "h2c",
                                           "stream": block["stream"]}
                if _y2_st is not None and _y2_st.range_count >= 2:
                    _y2_ctx["request_ranges"] = _y2_st.range_count
                if (self.peer and self.shortname_watch is not None
                        and self.shortname_watch.seen(self.peer[0],
                                                      self._now)):
                    _y2_ctx["shortname_probe_recent"] = True
                if self.peer:
                    _y2_ctx["client"] = self.peer[0]
                    _y2_ctx["server"] = self.peer[1]
                _y2_b = multipart_byteranges_boundary(ctype)
                if _y2_b is not None:
                    if _y2_st is None:
                        _y2_st = self.streams.setdefault(
                            block["stream"],
                            H2Stream(block["stream"], self._now))
                    _y2_st.range_scanner = RangePartScanner(
                        _y2_b, flow_id=self.flow_id, ctx=_y2_ctx)
                else:
                    _y2_cr = hmap.get(b"content-range", b"")
                    if _y2_cr:
                        findings.extend(content_range_findings(
                            _y2_cr, "response_header", _y2_ctx,
                            flow_id=self.flow_id))
        if from_client:
            findings.extend(check_shellshock_fields(
                headers, obs_fold=False, cfg=self.cfg, flow_id=self.flow_id))
            findings.extend(check_java4shell_fields(
                headers, flow_id=self.flow_id))
            # cPanel X1/X2 read only the Authorization/Cookie headers and the
            # request line, so h2c costs nothing. peer is None here (the h2
            # connection state carries no port or client address and the
            # README records that gap), so X2 gets its generic h2c coverage
            # for any control byte, and X1 still fires when a cPanel session
            # cookie rides the request - the preflight asks for no port-based
            # X1 h2c case. The precursor/cpsess annotations need the armory,
            # which is not plumbed here, so they are simply absent on h2c.
            _cp_msg = ParsedMessage(kind="request")
            _cp_msg.method = hmap.get(b":method", b"")
            _cp_msg.target = path
            _cp_msg.headers = [(n, v) for n, v in headers
                               if not n.startswith(b":")]
            findings.extend(check_cpanel_basic(
                _cp_msg, peer=None, armory=None, now=0.0,
                flow_id=self.flow_id))
            # Oracle XDB Z1 over decoded h2 headers: the aws/Basic
            # Authorization header is carried identically, so h2c coverage
            # is free. (A real XDB request does not arrive as h2c, but the
            # rule costs nothing and stays uniform across legs.)
            findings.extend(check_oracle_xdb_auth(
                _cp_msg, flow_id=self.flow_id, transport="h2c"))
            # ConnectWise tier over decoded h2 headers. Both rules read only
            # :method and :path, so h2c costs nothing. CW1's wizard_postback
            # annotation needs a body, which DATA frames never reach, so it
            # is simply absent here.
            _cw_msg = ParsedMessage(kind="request")
            _cw_msg.method = hmap.get(b":method", b"")
            _cw_msg.target = path
            _cw_msg.headers = [(n, v) for n, v in headers
                               if not n.startswith(b":")]
            findings.extend(check_screenconnect_wizard(
                _cw_msg, peer=self.peer, armory=self.connectwise_armory,
                now=0.0, body_visible=False, flow_id=self.flow_id))
            findings.extend(check_automate_cleartext(
                _cw_msg, peer=self.peer, armory=self.connectwise_armory,
                dedup=self.automate_dedup, now=0.0, flow_id=self.flow_id))
            # HTTP-023 over h2c: the carrier is :path, exactly as on
            # HTTP/1.x, so the rule is the same call.
            findings.extend(check_nemesiis(
                _cw_msg, peer=self.peer, flow_id=self.flow_id))
            # HTTP-025/026 over h2c: :path is HPACK-decoded but never
            # URL-decoded, so it is the raw target these rules need.
            if (self.peer and self.exchange_watch is not None and path
                    and exchange_route_match(path)):
                self.exchange_watch.mark(self.peer[1], "route", self._now)
            _y3h = check_iis_patheq(
                _cw_msg, peer=self.peer, exchange_watch=self.exchange_watch,
                patheq_watch=self.patheq_watch, now=self._now,
                flow_id=self.flow_id)
            if _y3h:
                _nemh = [f for f in findings if f.code == "HTTP-023"]
                if _nemh:
                    for f in _y3h:
                        f.evidence["also_nemesiis"] = _nemh[0].code
                    for f in _nemh:
                        f.evidence["also_iis_patheq"] = _y3h[0].code
                findings.extend(_y3h)
            # HTTP-024 request side: how many ranges this stream asked for,
            # and the short-name note. Both annotate only.
            _y2_st = self.streams.setdefault(
                block["stream"], H2Stream(block["stream"], self._now))
            _rng = hmap.get(b"range", b"")
            if _rng:
                _y2_st.range_count = range_request_count(_rng)
            if (self.peer and self.shortname_watch is not None
                    and path and path_has_shortname(path)):
                self.shortname_watch.mark(self.peer[0], self._now)
            findings.extend(check_tool_markers(
                list(headers), path, flow_id=self.flow_id,
                method=hmap.get(b":method", b"")))
            findings.extend(check_django_raster_fields(
                path, list(headers), flow_id=self.flow_id))
            findings.extend(check_wp_fields(
                path, hmap.get(b":method", b""), flow_id=self.flow_id))
            # D7 h2c leg: the filter/sort path rides the :path query, so h2c
            # coverage is the same rule reading the same bytes. D8 is
            # response-side and needs a body sink, which DATA frames do not
            # reach - the gap the README already records for Tier F.
            findings.extend(check_drupal_jsonapi_paths(
                path, base=self.cfg.jsonapi_base_path,
                flow_id=self.flow_id, transport="h2c"))
            cookies = [v for n, v in headers if n.lower() == b"cookie"]
            authority = hmap.get(b":authority") or hmap.get(b"host") or b"host"
            method = hmap.get(b":method", b"")
            findings.extend(check_exchange_proxylogon_fields(
                cookies, method, path, cfg=self.cfg, flow_id=self.flow_id))
            findings.extend(check_exchange_proxyshell_fields(
                path, authority, method, hmap.get(b"authorization"), cookies,
                cfg=self.cfg, flow_id=self.flow_id))
            # stats is None here: the h2 connection state carries no
            # counter dict, and the R2 counter is corroborating only, so it
            # is left un-plumbed rather than threading a new field through
            # for it. R1 is unaffected.
            findings.extend(check_sharepoint_toolshell_fields(
                path, hmap.get(b"referer"), method, b"", body_visible=False,
                cfg=self.cfg, stats=None, flow_id=self.flow_id))
            # The lookup walker reads only headers and the request target,
            # so h2c costs nothing. HTTP-089 is not here: it needs the
            # multipart body, and DATA frames reach no body sink, which the
            # README states as a gap.
            h2_carriers: List[Tuple[str, bytes]] = []
            for hn, hv in headers:
                hl = hn.lower()
                if hl == b":path":
                    continue
                if hl == b"cookie":
                    if LOOKUP_OPEN in hv:
                        h2_carriers.append(("header:cookie", hv))
                    for cn, cv in parse_cookie(hv):
                        if LOOKUP_OPEN in cv:
                            h2_carriers.append(
                                ("cookie:" + cn.decode("latin-1")[:48], cv))
                    continue
                if hl == b"authorization":
                    continue
                if LOOKUP_OPEN in hv:
                    h2_carriers.append(
                        ("header:" + hl.decode("latin-1")[:48],
                         hv.strip(b" \t")))
            if LOOKUP_OPEN in path:
                h2_carriers.append(("target_raw", path))
                q = path.find(b"?")
                if q >= 0:
                    for pair in re.split(rb"[&;]", path[q + 1:]):
                        if not pair:
                            continue
                        eq = pair.find(b"=")
                        pn = urldecode(pair[:eq] if eq >= 0 else pair)
                        pv = urldecode(pair[eq + 1:]) if eq >= 0 else pn
                        if LOOKUP_OPEN in pv:
                            h2_carriers.append(
                                ("query:" + pn.decode("latin-1")[:48], pv))
            if h2_carriers:
                findings.extend(check_lookup_grammar_fields(
                    h2_carriers, cfg=self.cfg, stats=self.cfg and None,
                    flow_id=self.flow_id))
            # HTTP-099 rides :path plus the decoded Forwarded header, so
            # unlike the body-carried rules it gets full h2c coverage.
            fwd_h2 = [hv.strip(b" \t") for hl, hv in headers
                      if hl.lower() == b"forwarded"]
            if fwd_h2:
                findings.extend(check_ncentral_forwarded_bypass(
                    None, self.cfg, None, self.flow_id,
                    target_override=path, forwarded_override=fwd_h2,
                    transport="h2c"))
            # HTTP-100 and HTTP-102 ride :path and the Authorization
            # header, so they get h2c coverage for nothing, the same way
            # HTTP-099 does. HTTP-101 is not here: the CertAttrib field
            # needs the request body and DATA frames reach no body sink -
            # the same gap the README records for HTTP-089/093/096/097/098.
            # In practice this leg is near-dead for AD CS either way, since
            # IIS serves HTTP/2 only over TLS; it is wired because it is
            # free and because a reverse proxy in front of the CA can
            # speak h2c to it, which is exactly how HTTP-086/087 are
            # treated two blocks up.
            adcs_auth = [hv.strip(b" \t") for hn, hv in headers
                         if hn.lower() in (b"authorization",
                                           b"proxy-authorization")]
            if adcs_auth:
                findings.extend(check_adcs_esc8_fields(
                    path, method, adcs_auth, body=b"", body_ctype=b"",
                    body_visible=False, host=authority, cfg=self.cfg,
                    stats=None, flow_id=self.flow_id, transport="h2c"))
            # HTTP-094 and HTTP-095 read parameter NAMES only, so the query
            # string in :path gives them h2c coverage for nothing. HTTP-093
            # is not here: it needs the multipart file parts to know which
            # properties Struts would have set, and DATA frames reach no
            # body sink - stated in the README as a gap.
            if b"?" in path:
                for carrier, pname, _ in struts_param_names(
                        path, b"", b"", ()):
                    nav = struts_nav_verdict(pname)
                    if nav is not None:
                        ev = dict(nav)
                        ev.update({
                            "attack": "Struts S2-016",
                            "carrier": carrier, "transport": "h2c",
                            "param": pname.decode("latin-1")[:200],
                            "param_length": len(pname),
                            "param_digest": redact(pname),
                        })
                        findings.append(make_finding("HTTP-094", ev,
                                                     flow=self.flow_id))
                    dmi = struts_dmi_verdict(pname)
                    if dmi is not None:
                        ev = dict(dmi)
                        ev.update({
                            "attack": "Struts S2-032",
                            "carrier": carrier, "transport": "h2c",
                            "param": pname.decode("latin-1")[:200],
                            "param_length": len(pname),
                            "param_digest": redact(pname),
                        })
                        findings.append(make_finding("HTTP-095", ev,
                                                     flow=self.flow_id))

        if from_client and self._once("h2c_posture"):
            findings.append(make_finding("HTTP-060", {
                "grpc": is_grpc,
                "gnmi": is_gnmi,
                "path": path.decode("latin-1")[:120] or None,
                "note": "Management and telemetry planes carried in cleartext "
                        "h2 are readable and modifiable by anyone on the "
                        "segment.",
            }, severity=WARN if is_gnmi else INFO, flow=self.flow_id))

        # --- HTTP-064 gRPC header violations (CVE-2023-1428) ---
        if is_grpc and from_client:
            violations = []
            te = hmap.get(b"te")
            if te is not None and te.strip().lower() != b"trailers":
                violations.append(f"te={te.decode('latin-1')[:40]}")
            scheme = hmap.get(b":scheme")
            if scheme is not None and scheme.lower() not in (b"http", b"https"):
                violations.append(f"scheme={scheme.decode('latin-1')[:40]}")
            if b"grpclb_client_stats" in hmap:
                violations.append("grpclb_client_stats")
            if violations:
                findings.append(make_finding("HTTP-064", {
                    "stream": block["stream"],
                    "violations": violations,
                    "header_list_bytes": total,
                    "over_8kib": total > 8192,
                    "note": "CVE-2023-1428 aborts the C++ server once the "
                            "header list also passes 8 KiB; below that the "
                            "violation is posture.",
                }, severity=HIGH if total > 8192 else WARN,
                    flow=self.flow_id))

        # --- HTTP-048 PHP session-cookie leak, response direction ---
        # _finish_block decodes server header blocks with dec_server, so the
        # fields are already here; only the rules above happened to be
        # client-side. A mid-stream join leaves the decoder unsynced and
        # _finish_block returns before this point - a stated blind spot, not
        # a silent one.
        if not from_client:
            findings.extend(php_cookie_findings(
                php_cookie_hits_fields(headers, self.cfg.php),
                flow_id=self.flow_id, http_version=b"2"))

        # --- HTTP-065 credentials in gRPC metadata ---
        if from_client:
            creds = []
            for n, v in headers:
                ln = n.lower()
                if ln in CRED_PASS_KEYS and v:
                    creds.append((ln, v))
                elif ln == b"authorization" and v[:6].lower() == b"basic ":
                    creds.append((ln, v))
            if creds and (is_grpc or self.grpc_seen):
                findings.append(make_finding("HTTP-065", {
                    "stream": block["stream"],
                    "keys": sorted(k.decode("latin-1") for k, _ in creds),
                    "credential": redact(creds[0][1]),
                    "gnmi": is_gnmi,
                }, flow=self.flow_id))
        return findings

    def _check_rapid_reset(self, now: float) -> Optional[Finding]:
        cutoff = now - RAPID_RESET_WINDOW
        self.reset_events = [t for t in self.reset_events if t >= cutoff]
        threshold = max(2, int(self.peer_max_concurrent * RAPID_RESET_MULTIPLIER))
        if len(self.reset_events) <= threshold:
            return None
        if self.rapid_reset_reported:
            return None
        self.rapid_reset_reported = True
        return make_finding("HTTP-061", {
            "resets_in_window": len(self.reset_events),
            "window_seconds": RAPID_RESET_WINDOW,
            "peer_max_concurrent_streams": self.peer_max_concurrent,
            "threshold": threshold,
            "multiplier": RAPID_RESET_MULTIPLIER,
            "note": "Counts only streams reset before the server sent any "
                    "frame on them. gRPC cancels streams legitimately, so the "
                    "bar is scaled to the server's own concurrency limit - "
                    "the limit the attack exists to beat.",
        }, flow=self.flow_id)


# ---------------------------------------------------------------------------
# Slow-read tracking (HTTP-046 / HTTP-047)
# ---------------------------------------------------------------------------

# Apache httpd mod_reqtimeout defaults, used as the per-connection bar rather
# than an invented number: header=20-40,MinRate=500 body=20,MinRate=500.
SLOW_MIN_RATE = 500            # bytes/second
SLOW_HEADER_GRACE = 20.0       # seconds
SLOW_BODY_GRACE = 20.0
SLOW_SOURCE_THRESHOLD = 20     # concurrent slow flows from one source
SLOW_SOURCE_WINDOW = 60.0


class SlowTracker:
    """Per-source volume rule. A single slow connection is a mobile client."""

    def __init__(self, min_rate: int = SLOW_MIN_RATE,
                 threshold: int = SLOW_SOURCE_THRESHOLD,
                 window: float = SLOW_SOURCE_WINDOW):
        self.min_rate = min_rate
        self.threshold = threshold
        self.window = window
        self.events: Dict[Tuple[str, str], List[float]] = {}
        self.reported: set = set()

    def is_slow(self, byte_count: int, elapsed: float, grace: float) -> bool:
        if elapsed <= grace:
            return False
        return byte_count < self.min_rate * elapsed

    def record(self, src: str, kind: str, now: float,
               flow_id: Optional[str] = None) -> Optional[Finding]:
        key = (src, kind)
        bucket = [t for t in self.events.get(key, []) if t >= now - self.window]
        bucket.append(now)
        self.events[key] = bucket
        if len(bucket) <= self.threshold:
            return None
        if key in self.reported:
            return None
        self.reported.add(key)
        code = "HTTP-046" if kind == "headers" else "HTTP-047"
        return make_finding(code, {
            "source": src,
            "slow_flows_in_window": len(bucket),
            "window_seconds": self.window,
            "min_rate_bytes_per_second": self.min_rate,
            "threshold": self.threshold,
            "note": "Per-connection bar is Apache httpd mod_reqtimeout's "
                    "default minimum rate; the finding needs many concurrent "
                    "slow flows from one source, not one slow client.",
        }, flow=flow_id)


# ---------------------------------------------------------------------------
# Flow tracking and reassembly
# ---------------------------------------------------------------------------

FLOW_IDLE_TIMEOUT = 120.0
# How often feed() reaps idle state. Nothing called expire() until this was
# wired in: a sensor that runs for weeks under systemd was accumulating a
# Flow for every connection it had ever seen, and the HTTP-048 dedup table
# would have joined it. Reaping on a timer inside feed() means every entry
# point gets it - live capture, a pcap read and a replay alike.
EXPIRE_INTERVAL = 30.0


@dataclass
class Direction:
    buf: bytearray = field(default_factory=bytearray)
    anchored: bool = False
    first_byte_at: float = 0.0
    bytes_seen: int = 0
    head_analysed: bool = False
    # HTTP-048 state for the head currently in buf: how many hits have
    # already been reported, and the buffer length at the last scan.
    php_reported: int = 0
    php_scanned_len: int = -1
    # Oracle XDB-over-TNS: HTTP bytes reconstructed from DATA(6) payloads on
    # this direction, kept apart from buf (which holds TNS frames). Never
    # logged; bounded by HEAD_BUFFER_CEILING like any other head buffer.
    tns_http: bytearray = field(default_factory=bytearray)


class Flow:
    """One TCP flow, classified by its first bytes rather than by port."""

    def __init__(self, flow_id: str, src: str, dst: str,
                 service: Optional[str] = None, now: float = 0.0,
                 port: int = 0):
        self.flow_id = flow_id
        self.src = src
        self.dst = dst
        self.service = service
        # dissect_packet normalises src to the client and dst to the server,
        # so (dst, port) is the server identity HTTP-048 dedups on.
        self.port = port
        self.upload_progress_seen = False
        self.created = now
        self.last_seen = now
        self.protocol: Optional[str] = None    # "http1" | "h2c" | None
        self.c2s = Direction()
        self.s2c = Direction()
        self.h2: Optional[H2ConnectionState] = None
        self.server_banner: Optional[bytes] = None
        self.h2_upgrade_pending = False
        self.joined_midstream = False
        # The most recent request's Host and path on this flow, so the Drupal
        # response rules (HTTP-114/119) know which vhost and whether the
        # response answers /core/install.php. HTTP/1.1 keep-alive is ordered
        # request-then-response, so these belong to the response that follows.
        self.last_request_host: bytes = b""
        self.last_request_path: bytes = b""
        # HTTP-115 escalation: a request that matched the PATH_INFO bypass is
        # held here until its response; a 2xx answer with no X-Generator means
        # a non-Drupal file executed, which upgrades the finding to critical.
        self.drupal_pathinfo_pending: Optional[bytes] = None

    def direction(self, from_client: bool) -> Direction:
        return self.c2s if from_client else self.s2c


def looks_like_http1_request(data: bytes) -> bool:
    line = data.split(b"\n", 1)[0].rstrip(b"\r")
    return bool(REQUEST_LINE_RE.match(line))


def looks_like_http1_response(data: bytes) -> bool:
    return bool(STATUS_LINE_RE.match(data))


def classify(data: bytes, from_client: bool) -> Optional[str]:
    if from_client:
        if data.startswith(H2_PREFACE):
            return "h2c"
        if len(data) < len(H2_PREFACE) and H2_PREFACE.startswith(data):
            return None                      # still arriving
        if looks_like_http1_request(data):
            return "http1"
        if looks_like_tns(data):
            return "tns"            # Oracle TNS CONNECT (XDB listener leg)
    else:
        if looks_like_http1_response(data):
            return "http1"
    return None


class HttpWatch:
    """The analyzer. Fed TCP payload; returns findings. Emits nothing."""

    def __init__(self, tcp_ports: Sequence[int] = DEFAULT_TCP_PORTS,
                 slow_tracker: Optional[SlowTracker] = None,
                 cfg: WatchConfig = WATCH_DEFAULTS,
                 php_cfg: Optional[PhpCookieConfig] = None):
        self.tcp_ports = tuple(tcp_ports)
        self.flows: Dict[str, Flow] = {}
        self.slow = slow_tracker or SlowTracker()
        # php_cfg is kept as a convenience for callers that only want to set
        # the HTTP-048 threshold; it folds into the one config object.
        if php_cfg is not None:
            cfg = replace(cfg, php=php_cfg)
        self.cfg = cfg
        self.leak_dedup = LeakDedup()
        # Which servers have identified themselves as the Docker Engine API.
        # Lives on the analyzer rather than the flow: a response triad on one
        # connection has to arm the server for requests seen on later ones,
        # which is what makes a sampled or one-sided capture usable.
        self.docker_armory = DockerArmory()
        self.buildkit_armory = BuildkitArmory()
        # Which (host, server) pairs have shown installed-Drupal evidence.
        # On the analyzer, not the flow, for the same reason as the others.
        self.drupal_armory = DrupalArmory()
        self.cpanel_armory = CpanelArmory()
        # ConnectWise tier. The armory outlives flows because ScreenConnect
        # (8040) and the Automate agents (80) are seen on different
        # connections to the same server, which is what CW-A2 ties together.
        # HTTP-024 annotation state: which clients asked for a short-name
        # path recently. Annotation only; it can never make a finding.
        # Gate G3: Exchange recorded per SERVER, so a root-application
        # request with no /owa in its path still gets Exchange context.
        self.exchange_watch = ExchangeWatch()
        self.patheq_watch = IisPathEqWatch()
        self.shortname_watch = ShortNameWatch()
        self.connectwise_armory = ConnectWiseArmory()
        self.automate_dedup = LeakDedup(AUTOMATE_DEDUP_WINDOW)
        self.attack_dedup = LeakDedup(ATTACK_DEDUP_WINDOW)
        # Tier T: per (code, source, destination) latch, its own window so a
        # scan's thousands of requests collapse to one finding that carries
        # the rest as hits. Separate from attack_dedup: the window differs
        # and the allowlist downgrade is Tier-T-specific.
        self.tool_marker_latch = LeakDedup(self.cfg.tool_marker_window)
        self._last_expire = 0.0
        self.stats: Dict[str, int] = {
            "flows": 0, "http1_messages": 0, "h2_frames": 0, "findings": 0,
            "leaks_suppressed": 0, "tierf_inspect_truncated": 0,
            "attacks_suppressed": 0,
            "automate_cleartext_suppressed": 0,
            "posture_suppressed": 0,
            "tool_markers_suppressed": 0,
            "toolshell_signout_nonallowlisted": 0,
            "php_scalar_record_shape": 0,
            "walker_budget_exceeded": 0,
        }

    # -- lifecycle --------------------------------------------------------
    def _flow(self, flow_id: str, src: str, dst: str, dport: int,
              now: float) -> Flow:
        fl = self.flows.get(flow_id)
        if fl is None:
            fl = Flow(flow_id, src, dst, SERVICE_PORTS.get(dport), now,
                      port=dport)
            self.flows[flow_id] = fl
            self.stats["flows"] += 1
        fl.last_seen = now
        return fl

    def expire(self, now: float) -> None:
        dead = [k for k, f in self.flows.items()
                if now - f.last_seen > FLOW_IDLE_TIMEOUT]
        for k in dead:
            del self.flows[k]
        self.leak_dedup.expire(now)
        self.automate_dedup.expire(now)
        self.attack_dedup.expire(now)

    # -- the feed ---------------------------------------------------------
    def feed(self, flow_id: str, src: str, dst: str, dport: int,
             payload: bytes, from_client: bool,
             now: Optional[float] = None) -> List[Finding]:
        now = time.time() if now is None else now
        if not payload:
            return []
        if now - self._last_expire > EXPIRE_INTERVAL:
            self._last_expire = now
            self.expire(now)
        fl = self._flow(flow_id, src, dst, dport, now)
        d = fl.direction(from_client)
        if not d.bytes_seen:
            d.first_byte_at = now
        d.bytes_seen += len(payload)
        d.buf.extend(payload)

        if fl.protocol is None:
            proto = classify(bytes(d.buf), from_client)
            if proto is None:
                if len(d.buf) > MAX_HEADER_SECTION:
                    d.buf.clear()            # not HTTP; stop buffering
                return []
            fl.protocol = proto
            if proto == "h2c":
                fl.h2 = H2ConnectionState(
                    flow_id, synced=True, cfg=self.cfg,
                    buildkit_armory=self.buildkit_armory,
                    server_key=docker_server_key(fl.dst, fl.port),
                    peer=(fl.src, fl.dst, fl.port),
                    connectwise_armory=self.connectwise_armory,
                    automate_dedup=self.automate_dedup,
                    shortname_watch=self.shortname_watch,
                    exchange_watch=self.exchange_watch,
                    patheq_watch=self.patheq_watch)
                del d.buf[:len(H2_PREFACE)]

        if fl.protocol == "h2c":
            out = self._feed_h2(fl, d, from_client, now)
        elif fl.protocol == "tns":
            out = self._feed_tns(fl, d, from_client, now)
        else:
            out = self._feed_http1(fl, d, from_client, now)
        return self._dedup_tool_markers(
            self._dedup_attacks(self._dedup_leaks(out, fl, now), fl, now),
            fl, now)

    def _dedup_tool_markers(self, findings: List[Finding], fl: Flow,
                            now: float) -> List[Finding]:
        """Latch Tier T per (code, source, destination); allowlist to info.

        A scan sends thousands of requests, so one finding per key per
        window is the signal and the rest are counted, not emitted. The
        suppressed count rides the next window's finding as `hits`, the
        first moment it can be known. An allowlisted source (your own
        sanctioned tool host) still fires, but at info - a hit names the
        tool, never who ran it, so the operator says in config that this
        source is theirs. Keys are RFC 5952 canonical so a v4 and v6
        source never collide or split.
        """
        if not any(f.code in TOOL_MARKER_CODES for f in findings):
            return findings
        src_c = docker_canonical_host(fl.src)
        dst_c = docker_canonical_host(fl.dst)
        allowed_src = src_c in self.cfg.tool_marker_allow_src
        kept: List[Finding] = []
        for f in findings:
            if f.code not in TOOL_MARKER_CODES:
                kept.append(f)
                continue
            if allowed_src:
                f.severity = INFO
                f.evidence["allowlisted_source"] = True
            allow, suppressed = self.tool_marker_latch.allow(
                (f"{f.code}|{src_c}|{dst_c}", fl.port), now)
            if not allow:
                self.stats["tool_markers_suppressed"] += 1
                continue
            if suppressed:
                f.evidence["hits"] = suppressed
                f.evidence["window_seconds"] = self.tool_marker_latch.window
            kept.append(f)
        self.stats["findings"] -= len(findings) - len(kept)
        return kept

    def _dedup_attacks(self, findings: List[Finding], fl: Flow,
                       now: float) -> List[Finding]:
        """Rate-limit each attack-class code per client/server pair."""
        if not any(f.code in ATTACK_CODES for f in findings):
            return findings
        kept: List[Finding] = []
        for f in findings:
            if f.code not in ATTACK_CODES:
                kept.append(f)
                continue
            # The ProxyLogon write-stage annotation takes its own latch
            # slot. In the real chain the session-establishment HTTP-086
            # (/ecp/proxyLogon.ecp) comes first from the same client to the
            # same server, so a shared slot would swallow the very finding
            # the annotation exists to surface - measured in the sealed lab.
            # Annotated repeats are still rate-limited against each other.
            stage = f.evidence.get("proxylogon_stage")
            slot = f"{f.code}|{stage}" if stage else f.code
            # A code whose severity depends on the request splits by
            # severity too, and the sealed lab is what caught it. A
            # ScreenConnect attacker sends GET /SetupWizard.aspx/ (high,
            # the wizard opens) and then POSTs to it (critical, the
            # administrator is created) from one client to one server; a
            # NemesIIS attacker probes the traversal (high) and then sends
            # the breakout (critical). Either way a shared slot let the
            # high finding swallow the critical one, so the operator saw
            # the attempt and not the step that landed. Narrow on purpose:
            # only the codes whose severity varies per request are split,
            # rather than changing how every attack-class rule is
            # rate-limited.
            if f.code in SEVERITY_SPLIT_CODES:
                slot = f"{slot}|{f.severity}"
            allowed, suppressed = self.attack_dedup.allow(
                (f"{slot}|{fl.src}|{fl.dst}", fl.port), now)
            if not allowed:
                self.stats["attacks_suppressed"] += 1
                continue
            if suppressed:
                f.evidence["suppressed_since_last"] = suppressed
                f.evidence["dedup_window_seconds"] = self.attack_dedup.window
            kept.append(f)
        self.stats["findings"] -= len(findings) - len(kept)
        return kept

    def _dedup_leaks(self, findings: List[Finding], fl: Flow,
                     now: float) -> List[Finding]:
        """Rate-limit the per-server posture codes to one per address:port.

        HTTP-048 and HTTP-102 both make a claim about the SERVER rather than
        about one request - that this host leaks session memory, that this
        host offers Web Enrollment over cleartext - so one finding per
        server:port per window is the whole truth and a finding per request
        would bury it. HTTP-102 is deliberately not in ATTACK_CODES: it is
        posture, and the attack dedup keys on the client, which would let
        one CA emit a finding per enrolling host.
        """
        if not any(f.code in POSTURE_DEDUP_CODES for f in findings):
            return findings
        key = (fl.dst, fl.port)
        kept: List[Finding] = []
        for f in findings:
            if f.code not in POSTURE_DEDUP_CODES:
                kept.append(f)
                continue
            allowed, suppressed = self.leak_dedup.allow(
                (f.code,) + key, now)
            if not allowed:
                # Counted per code, not into one bucket. leaks_suppressed
                # keeps meaning HTTP-048 and nothing else: folding
                # HTTP-102's suppressions into it made the lab's HTTP-048
                # assertion read 18 where the rule's own behaviour was
                # still exactly 1, which is a counter that hides the thing
                # it exists to show.
                self.stats["leaks_suppressed" if f.code == "HTTP-048"
                           else "posture_suppressed"] += 1
                continue
            if suppressed:
                f.evidence["suppressed_since_last"] = suppressed
                f.evidence["dedup_window_seconds"] = self.leak_dedup.window
            kept.append(f)
        self.stats["findings"] -= len(findings) - len(kept)
        return kept

    def _php_scan(self, fl: Flow, d: Direction, section: bytes,
                  http_version: Optional[bytes],
                  partial: bool = False) -> List[Finding]:
        """Run R1 over a response header section and report what is new.

        Called on the head still arriving as well as on the complete one, so
        it reports only hits beyond those already reported for this head.
        """
        hits = php_cookie_hits(section, self.cfg.php)
        new = hits[d.php_reported:]
        d.php_reported = len(hits)
        if not new:
            return []
        return php_cookie_findings(
            new, flow_id=fl.flow_id, http_version=http_version,
            upload_progress=fl.upload_progress_seen, partial=partial)

    def join_midstream(self, flow_id: str) -> None:
        """Mark a flow as joined mid-connection.

        An HPACK decoder that did not see the connection's first HEADERS
        frame cannot rebuild the dynamic table. Header-content rules are then
        skipped rather than guessed.
        """
        fl = self.flows.get(flow_id)
        if fl is None:
            return
        fl.joined_midstream = True
        if fl.h2:
            fl.h2.synced = False
            fl.h2.dec_client.synced = False
            fl.h2.dec_server.synced = False

    # -- per-protocol -----------------------------------------------------
    def _feed_h2(self, fl: Flow, d: Direction, from_client: bool,
                 now: float) -> List[Finding]:
        assert fl.h2 is not None
        if from_client and not fl.h2.client_preface_done:
            # The client's connection preface is consumed here rather than
            # at the point the connection became h2c, because on an
            # upgraded connection it has not arrived yet at that point: the
            # client sends POST /grpc, the server answers 101, and only
            # then does the client send the preface. Stripping it eagerly
            # on the 101 therefore strips nothing, and the 24 preface bytes
            # stay at the head of the frame parser, where "PRI * HTTP/2.0"
            # reads as a frame header and every real frame after it is
            # lost. That is exactly what a captured buildx session showed.
            head = bytes(d.buf[:len(H2_PREFACE)])
            if head == H2_PREFACE:
                del d.buf[:len(H2_PREFACE)]
                fl.h2.client_preface_done = True
            elif len(head) >= len(H2_PREFACE) or not H2_PREFACE.startswith(head):
                # Enough bytes to decide, and they are not a preface: this
                # connection was handed over with it already consumed, as
                # the prior-knowledge path does.
                fl.h2.client_preface_done = True
            else:
                # A partial preface. Waiting is the only safe option: half
                # a preface parsed as a frame header desyncs the stream.
                return []
        frames, consumed = parse_frames(bytes(d.buf))
        if consumed:
            del d.buf[:consumed]
        if not frames:
            return []
        self.stats["h2_frames"] += len(frames)
        findings = fl.h2.feed(frames, from_client, now)
        self.stats["findings"] += len(findings)
        return findings

    def _feed_tns(self, fl: Flow, d: Direction, from_client: bool,
                  now: float) -> List[Finding]:
        """Oracle XDB-over-TNS leg: Z2 from CONNECT, Z1 from DATA-wrapped HTTP.

        Peels whole TNS packets off the direction buffer. A CONNECT drives
        the exposure posture (HTTP-132); DATA payloads are the cleartext
        HTTP leg, reconstructed into tns_http and run through the Z1 header
        trigger only. No other HTTP rule is applied to XDB traffic and no
        payload byte is logged - this leg exists to carry Z1 and Z2, not to
        re-home the whole HTTP rule-set onto the database listener.
        """
        findings: List[Finding] = []
        peer = (fl.src, fl.dst, fl.port)
        while True:
            pkt = take_tns_packet(d.buf)
            if pkt is None:
                break
            ptype, packet, consumed = pkt
            del d.buf[:consumed]
            if ptype == TNS_CONNECT and from_client:
                cd = tns_connect_data(packet)
                if cd is not None:
                    findings.extend(check_oracle_xdb_exposure(
                        cd, peer=peer, now=now, flow_id=fl.flow_id))
            elif ptype == TNS_DATA and from_client:
                payload = packet[TNS_DATA_PAYLOAD_OFFSET:]
                if payload:
                    d.tns_http.extend(payload)
                    if len(d.tns_http) > HEAD_BUFFER_CEILING:
                        del d.tns_http[HEAD_BUFFER_CEILING:]
        # Reconstructed HTTP requests: run Z1 once per complete request.
        if from_client and d.tns_http:
            while True:
                raw = bytes(d.tns_http)
                if split_header_section(raw) is None:
                    if len(d.tns_http) > HEAD_BUFFER_CEILING:
                        del d.tns_http[HEAD_BUFFER_CEILING:]
                    break
                msg = parse_message(raw, "request")
                if msg is None or not msg.complete:
                    break
                length = self._message_length(msg, raw)
                if length is None:
                    break                       # body not yet whole; wait
                findings.extend(check_oracle_xdb_auth(
                    msg, flow_id=fl.flow_id, transport="tns-xdb"))
                del d.tns_http[:length]
                if not d.tns_http:
                    break
        self.stats["findings"] += len(findings)
        return findings

    def _feed_http1(self, fl: Flow, d: Direction, from_client: bool,
                    now: float) -> List[Finding]:
        findings: List[Finding] = []
        kind = "request" if from_client else "response"
        while True:
            raw = bytes(d.buf)
            split = split_header_section(raw)
            if split is None:
                # still collecting the head: slow-headers candidate
                elapsed = now - d.first_byte_at
                if self.slow.is_slow(len(raw), elapsed, SLOW_HEADER_GRACE):
                    f = self.slow.record(fl.src, "headers", now, fl.flow_id)
                    if f:
                        findings.append(f)
                # --- HTTP-048 on a head that can no longer complete ---
                # A leak larger than MAX_HEADER_SECTION never produces a
                # terminated header section, so a rule that waited for one
                # would miss exactly the largest leaks. Below that cap the
                # head still has every chance of completing, and the
                # complete-head scan measures the real length instead of a
                # floor - so the early scan deliberately starts only once
                # the head is already past the cap. The scan is throttled to
                # once per PHP_SCAN_GROWTH bytes and stops at
                # PHP_SCAN_CEILING, which bounds the work on a head that
                # never terminates at all.
                if (not from_client
                        and MAX_HEADER_SECTION < len(raw) <= PHP_SCAN_CEILING
                        and len(raw) - d.php_scanned_len >= PHP_SCAN_GROWTH):
                    d.php_scanned_len = len(raw)
                    findings.extend(
                        self._php_scan(fl, d, raw, None, partial=True))
                if len(d.buf) > HEAD_BUFFER_CEILING:
                    # This head will never complete. Stop growing the buffer,
                    # keeping the prefix so nothing is re-anchored partway
                    # through a stream; the flow leaves on the idle timer.
                    del d.buf[HEAD_BUFFER_CEILING:]
                break
            msg = parse_message(raw, kind)
            if msg is None or not msg.complete:
                break
            self.stats["http1_messages"] += 1

            if from_client and not fl.upload_progress_seen:
                # Annotation source for HTTP-048, never a gate: PHP's
                # upload-progress field must precede the file part, so the
                # head of the body is where it is if it is anywhere.
                ctype = (msg.get(b"content-type") or b"").lower()
                if ctype.startswith(b"multipart/form-data"):
                    window = raw[msg.body_offset:
                                 msg.body_offset + UPLOAD_PROGRESS_WINDOW]
                    if PHP_UPLOAD_PROGRESS_FIELD in window:
                        fl.upload_progress_seen = True

            if not from_client:
                findings.extend(self._php_scan(
                    fl, d, raw[:msg.body_offset], msg.version))
                banner = msg.get(b"server")
                if banner:
                    fl.server_banner = banner
                # h2c upgrade: 101 hands this flow to the Tier D parser
                if msg.status == 101 and b"h2c" in (
                        msg.get(b"upgrade") or b"").lower():
                    consumed = msg.body_offset
                    del d.buf[:consumed]
                    fl.protocol = "h2c"
                    fl.h2 = H2ConnectionState(
                        fl.flow_id, synced=True, cfg=self.cfg,
                        buildkit_armory=self.buildkit_armory,
                        server_key=docker_server_key(fl.dst, fl.port),
                        peer=(fl.src, fl.dst, fl.port),
                        connectwise_armory=self.connectwise_armory,
                        automate_dedup=self.automate_dedup,
                        shortname_watch=self.shortname_watch,
                        exchange_watch=self.exchange_watch,
                        patheq_watch=self.patheq_watch)
                    # The preface is NOT stripped here. It usually has
                    # not arrived yet - the client sends it after this 101 -
                    # so _feed_h2 owns it for both orderings.
                    break

            consumed = self._message_length(msg, raw)
            if consumed is None:
                # The message is not yet whole. Analysing now would report a
                # half-seen message, and re-analysing on every segment would
                # report it many times over, so do it once and only once the
                # buffer is clearly stuck.
                elapsed = now - d.first_byte_at
                declared, _ = parse_content_length(msg.get_all(b"content-length"))
                if declared and self.slow.is_slow(
                        len(raw) - msg.body_offset, elapsed, SLOW_BODY_GRACE):
                    f = self.slow.record(fl.src, "body", now, fl.flow_id)
                    if f:
                        findings.append(f)
                # A chunk grammar violation is visible the moment the
                # chunk line is read, and waiting for a body the attacker
                # never intends to finish would mean never reporting it.
                # Report once, now, rather than holding out for a message
                # that will not arrive.
                stuck = len(raw) > MAX_HEADER_SECTION
                early = False
                if not d.head_analysed:
                    te_now = analyse_transfer_encoding(
                        msg.get_all(b"transfer-encoding"))
                    if te_now["chunked"]:
                        sc_now = scan_chunked(raw, msg.body_offset)
                        early = bool(sc_now.defects or sc_now.ext_defects)
                if not d.head_analysed and (stuck or early):
                    d.head_analysed = True
                    if msg.kind == "request":
                        fl.last_request_host = msg.get(b"host") or b""
                        fl.last_request_path = msg.target or b""
                    findings.extend(analyse_http1_message(
                        msg, raw, service=fl.service,
                        server_banner=fl.server_banner, cfg=self.cfg,
                        stats=self.stats,
                        docker_armory=self.docker_armory,
                        server_key=docker_server_key(fl.dst, fl.port),
                        drupal_armory=self.drupal_armory,
                        host_hint=fl.last_request_host,
                        req_path_hint=fl.last_request_path, now=now,
                        peer=(fl.src, fl.dst, fl.port),
                        cpanel_armory=self.cpanel_armory,
                        connectwise_armory=self.connectwise_armory,
                        automate_dedup=self.automate_dedup,
                        shortname_watch=self.shortname_watch,
                        exchange_watch=self.exchange_watch,
                        patheq_watch=self.patheq_watch))
                break

            if not d.head_analysed:
                if msg.kind == "request":
                    fl.last_request_host = msg.get(b"host") or b""
                    fl.last_request_path = msg.target or b""
                msg_findings = analyse_http1_message(
                    msg, raw, service=fl.service,
                    server_banner=fl.server_banner, cfg=self.cfg,
                        stats=self.stats,
                    docker_armory=self.docker_armory,
                    server_key=docker_server_key(fl.dst, fl.port),
                    drupal_armory=self.drupal_armory,
                    host_hint=fl.last_request_host,
                    req_path_hint=fl.last_request_path, now=now,
                    peer=(fl.src, fl.dst, fl.port),
                    cpanel_armory=self.cpanel_armory,
                    connectwise_armory=self.connectwise_armory,
                    automate_dedup=self.automate_dedup,
                    shortname_watch=self.shortname_watch,
                    exchange_watch=self.exchange_watch,
                    patheq_watch=self.patheq_watch)
                findings.extend(msg_findings)
                findings.extend(
                    self._drupal_pathinfo_escalate(fl, msg, msg_findings))
            d.head_analysed = False
            d.php_reported = 0
            d.php_scanned_len = -1
            del d.buf[:consumed]
            if not d.buf:
                break
        self.stats["findings"] += len(findings)
        return findings

    def _drupal_pathinfo_escalate(
            self, fl: Flow, msg: ParsedMessage,
            msg_findings: List[Finding]) -> List[Finding]:
        """HTTP-115's request->response escalation on one flow.

        A request that matched the PATH_INFO bypass is remembered; the
        response that follows it on the same keep-alive flow decides whether
        the file actually ran. A 2xx answer with no X-Generator is a
        non-Drupal file executing - critical. A Drupal page (X-Generator
        present) or a 403/404 means the bypass did not deliver, so the base
        high finding stands alone.
        """
        if msg.kind == "request":
            fl.drupal_pathinfo_pending = (
                msg.target or b"") if any(
                f.code == "HTTP-115" for f in msg_findings) else None
            return []
        # response
        pending = fl.drupal_pathinfo_pending
        fl.drupal_pathinfo_pending = None
        if pending is None:
            return []
        is_drupal_page = msg.get(b"x-generator") is not None
        if not drupal_pathinfo_executed(msg.status, is_drupal_page):
            return []
        ev = {
            "exec_request": pending.decode("latin-1", "replace")[:160],
            "status": msg.status,
            "escalation": "executed",
            "note": "The PATH_INFO-bypass request was answered 2xx with no "
                    "X-Generator: a non-Drupal PHP file ran. This is the "
                    "delivery step landing, not just the attempt.",
        }
        return [make_finding("HTTP-115", ev, severity=CRITICAL)]

    @staticmethod
    def _message_length(msg: ParsedMessage, raw: bytes) -> Optional[int]:
        te = analyse_transfer_encoding(msg.get_all(b"transfer-encoding"))
        cl, _ = parse_content_length(msg.get_all(b"content-length"))
        if te["chunked"]:
            sc = scan_chunked(raw, msg.body_offset)
            if not sc.complete:
                return None
            if cl is not None:
                cl_end = msg.body_offset + cl
                # Both framings must be resolvable at the same moment, or
                # HTTP-009 can never see the bytes the CL framer claims.
                if cl_end > sc.end_offset:
                    if cl_end - sc.end_offset > AMBIGUITY_WINDOW:
                        return sc.end_offset   # bogus CL; do not stall
                    if len(raw) < cl_end:
                        return None            # wait for the window to fill
                return max(cl_end, sc.end_offset)
            return sc.end_offset
        if cl is None:
            return msg.body_offset
        end = msg.body_offset + cl
        return end if end <= len(raw) else None


# ---------------------------------------------------------------------------
# Capture front end
# ---------------------------------------------------------------------------

def emit(record: Dict[str, Any], out=sys.stdout) -> None:
    out.write(json.dumps(record, default=str) + "\n")
    out.flush()


def finding_record(f: Finding, flow: Optional[Flow] = None) -> Dict[str, Any]:
    rec = {
        "module": MODULE,
        "version": __version__,
        "type": "finding",
        "status": "ok",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "findings": [f.to_dict()],
    }
    if flow is not None:
        rec["src"] = flow.src
        rec["dst"] = flow.dst
        rec["service"] = flow.service
    return rec


def dissect_packet(pkt, ports: Sequence[int]) -> Optional[Dict[str, Any]]:
    """Pull the fields httpwatch needs out of one captured packet.

    Returns None when the packet is not TCP payload on a watched port.

    The port decision is made HERE, after dissection, rather than in the
    capture filter, because the IPv6 leg of the filter cannot make it:
    libpcap reads Next Header at a fixed offset and any extension header
    defeats a port-scoped IPv6 term. This function is the only
    address-family-specific code in the module, which is why it is a
    function the tests can call rather than a closure inside run_live().
    """
    from scapy.all import IP as _IP, IPv6 as _IPv6, TCP as _TCP

    if _TCP not in pkt:
        return None
    if _IP in pkt:
        src, dst = pkt[_IP].src, pkt[_IP].dst
        family = "ipv4"
    elif _IPv6 in pkt:
        src, dst = pkt[_IPv6].src, pkt[_IPv6].dst
        family = "ipv6"
    else:
        return None
    tcp = pkt[_TCP]
    sport, dport = int(tcp.sport), int(tcp.dport)
    portset = set(ports)
    if dport in portset:
        from_client, key_port = True, dport
    elif sport in portset:
        from_client, key_port = False, sport
    else:
        return None
    payload = bytes(tcp.payload)
    if not payload:
        return None
    if from_client:
        flow_id = f"{src}:{sport}-{dst}:{dport}"
        a, b = src, dst
    else:
        flow_id = f"{dst}:{dport}-{src}:{sport}"
        a, b = dst, src
    return {"flow_id": flow_id, "src": a, "dst": b, "port": key_port,
            "payload": payload, "from_client": from_client, "family": family}


def php_cfg_from_args(args) -> PhpCookieConfig:
    return php_cookie_config(
        threshold=getattr(args, "php_cookie_max", PHP_COOKIE_MAX),
        extra_names=getattr(args, "php_session_cookie_name", None) or ())


def cfg_from_args(args) -> Tuple[WatchConfig, List[Dict[str, Any]]]:
    """Build the config, and the health records that must be emitted.

    Arming failure is returned as a record rather than swallowed: a Tier G
    that quietly did not arm is the one outcome that must not be possible,
    because it looks exactly like a segment with no attacks on it.
    """
    notices: List[Dict[str, Any]] = []
    probe = None
    if getattr(args, "brotli", False) or getattr(args, "brotli_lib", None):
        try:
            probe = arm_brotli(getattr(args, "brotli_lib", None))
            notices.append({
                "module": MODULE, "version": __version__, "type": "notice",
                "status": "ok", "tier": "G", "code": "HTTP-090",
                "armed": True, "decoder_path": probe.path,
                "decoder_version": probe.version_string,
                "reason": "libbrotli names the block-switch error code, so "
                          "it carries the CVE-2026-111497 fix. The version "
                          "is recorded but is not the test: a distro "
                          "backport keeps its old version string.",
            })
        except BrotliArmingError as exc:
            notices.append({
                "module": MODULE, "version": __version__, "type": "notice",
                "status": "error", "tier": "G", "code": "HTTP-090",
                "armed": False, "reason": str(exc),
            })
    cfg = WatchConfig(
        php=php_cfg_from_args(args),
        log_attack_payload=bool(getattr(args, "log_attack_payload", False)),
        adcs_privileged_templates=adcs_template_config(
            getattr(args, "adcs_privileged_template", None)),
        docker_port_hints=tuple(
            getattr(args, "docker_port_hint", None)
            or WATCH_DEFAULTS.docker_port_hints),
        docker_arm_on_request_schema=not bool(
            getattr(args, "no_docker_request_arming", False)),
        tool_marker_window=float(
            getattr(args, "tool_marker_window", None)
            or TOOL_MARKER_WINDOW),
        tool_marker_allow_src=frozenset(
            docker_canonical_host(a.strip())
            for a in (getattr(args, "tool_marker_allow_src", None) or [])
            if a.strip()),
        adcs_enroll_allow=frozenset(
            a.strip().lower()
            for a in (getattr(args, "adcs_enroll_allow", None) or ())
            if a and a.strip()),
        body_cap=int(getattr(args, "body_cap", WATCH_DEFAULTS.body_cap)),
        internal_cidrs=tuple(getattr(args, "internal_cidr", None) or ()),
        brotli=probe,
        brotli_scan_responses=bool(
            getattr(args, "brotli_scan_responses", False)),
    )
    return cfg, notices


def run_live(args) -> int:
    _cfg, _notices = cfg_from_args(args)
    try:
        from scapy.all import sniff, IP, IPv6, TCP  # noqa: F401
    except ImportError:
        print("scapy is required for live capture; use --selftest or "
              "--replay otherwise", file=sys.stderr)
        return 2

    from scapy.all import IP as _IP, IPv6 as _IPv6, TCP as _TCP

    watch = HttpWatch(tcp_ports=args.tcp_ports, cfg=_cfg)
    bpf = args.bpf or build_bpf(args.tcp_ports)
    ports = set(args.tcp_ports)

    def handle(pkt):
        d = dissect_packet(pkt, ports)
        if d is None:
            return
        findings = watch.feed(d["flow_id"], d["src"], d["dst"], d["port"],
                              d["payload"], d["from_client"])
        flow = watch.flows.get(d["flow_id"])
        for f in findings:
            emit(finding_record(f, flow))

    # systemd stops the unit with SIGTERM. Without this the run summary -
    # packet counts, finding counts, how many duplicate leaks were
    # suppressed - is lost on every normal stop, which is exactly when an
    # operator wants it.
    def _stop(signum, frame):
        raise KeyboardInterrupt
    try:
        import signal
        signal.signal(signal.SIGTERM, _stop)
    except (ImportError, ValueError):
        pass

    emit({"module": MODULE, "version": __version__, "type": "start",
          "status": "ok", "bpf": bpf, "iface": args.iface,
          "tcp_ports": list(args.tcp_ports)})
    for notice in _notices:
        emit(notice)
    try:
        sniff(iface=args.iface, filter=bpf, prn=handle, store=False,
              timeout=args.timeout or None)
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        # Without libpcap the kernel cannot compile a BPF program. Capture
        # still works; every frame simply reaches userspace and is filtered
        # in Python. That is a CPU cost, not a blind spot, so carry on and
        # say so plainly rather than failing closed or pretending the filter
        # was applied.
        if "libpcap" not in str(exc) and "filter" not in str(exc).lower():
            raise
        emit({"module": MODULE, "version": __version__, "type": "notice",
              "status": "degraded", "bpf": None,
              "reason": "libpcap unavailable; kernel BPF not applied, "
                        "filtering in userspace instead (higher CPU)"})
        try:
            sniff(iface=args.iface, prn=handle, store=False,
                  timeout=args.timeout or None)
        except KeyboardInterrupt:
            pass
    emit({"module": MODULE, "version": __version__, "type": "summary",
          "status": "ok", "stats": watch.stats})
    return 0


def run_pcap(args) -> int:
    """Read a capture file through the real filter and the real dissector.

    This is the same code path as live capture: libpcap compiles the same
    BPF program and scapy performs the same dissection; only the packet
    source differs. It is how the IPv6 leg is validated on a host whose
    kernel has no IPv6 stack, and it is useful operationally for triaging
    a capture someone hands you.
    """
    _cfg, _notices = cfg_from_args(args)
    try:
        from scapy.all import sniff
    except ImportError:
        print("scapy is required to read a capture file", file=sys.stderr)
        return 2

    watch = HttpWatch(tcp_ports=args.tcp_ports, cfg=_cfg)
    ports = list(args.tcp_ports)
    bpf = args.bpf or build_bpf(args.tcp_ports)
    seen = {"packets": 0, "dissected": 0, "ipv4": 0, "ipv6": 0}

    def handle(pkt):
        seen["packets"] += 1
        d = dissect_packet(pkt, ports)
        if d is None:
            return
        seen["dissected"] += 1
        seen[d["family"]] += 1
        findings = watch.feed(d["flow_id"], d["src"], d["dst"], d["port"],
                              d["payload"], d["from_client"])
        flow = watch.flows.get(d["flow_id"])
        for f in findings:
            emit(finding_record(f, flow))

    emit({"module": MODULE, "version": __version__, "type": "start",
          "status": "ok", "bpf": bpf, "pcap": args.pcap,
          "tcp_ports": ports})
    for notice in _notices:
        emit(notice)
    try:
        sniff(offline=args.pcap, filter=bpf, prn=handle, store=False)
    except Exception as exc:
        if "libpcap" not in str(exc) and "filter" not in str(exc).lower():
            raise
        emit({"module": MODULE, "version": __version__, "type": "notice",
              "status": "degraded", "bpf": None,
              "reason": "libpcap unavailable; kernel BPF not applied, "
                        "filtering in userspace instead (higher CPU)"})
        sniff(offline=args.pcap, prn=handle, store=False)
    stats = dict(watch.stats)
    stats.update(seen)
    emit({"module": MODULE, "version": __version__, "type": "summary",
          "status": "ok", "stats": stats})
    return 0


def run_replay(path: str) -> int:
    """Replay a raw HTTP conversation from a file (one direction, client)."""
    with open(path, "rb") as fh:
        data = fh.read()
    watch = HttpWatch()
    findings = watch.feed("replay", "127.0.0.1", "127.0.0.1", 80, data, True)
    for f in findings:
        emit(finding_record(f, watch.flows.get("replay")))
    emit({"module": MODULE, "version": __version__, "type": "summary",
          "status": "ok", "stats": watch.stats})
    return 0


def print_registry() -> int:
    for code in finding_codes():
        d = FINDING_REGISTRY[code]
        cves = (" [" + ", ".join(d.cves) + "]") if d.cves else ""
        print(f"{d.code}  {d.name:<34} tier {d.tier}  "
              f"{d.severity:<8} {d.confidence:<9}{cves}")
    print(f"\n{len(FINDING_REGISTRY)} finding codes")
    print(f"{len(DEFERRED_CVES)} deferred CVEs (considered, not detected)")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="httpwatch",
        description="Passive HTTP/1.x, h2c and gRPC observer (Ragnar)")
    p.add_argument("-i", "--iface", default=None, help="capture interface")
    p.add_argument("--tcp-ports", type=lambda s: [int(x) for x in s.split(",")],
                   default=list(DEFAULT_TCP_PORTS),
                   help="comma-separated TCP ports")
    p.add_argument("--bpf", default=None, help="override the capture filter")
    p.add_argument("--timeout", type=int, default=0,
                   help="stop after N seconds (0 = run until interrupted)")
    p.add_argument("--replay", metavar="FILE",
                   help="replay raw bytes from a file instead of capturing")
    p.add_argument("--pcap", metavar="FILE",
                   help="read a capture file through the real BPF filter "
                        "and dissector instead of capturing live")
    p.add_argument("--php-cookie-max", type=int, default=PHP_COOKIE_MAX,
                   metavar="BYTES",
                   help=f"HTTP-048 threshold (default {PHP_COOKIE_MAX}, the "
                        f"RFC 6265 6.1 figure). Values at or below the "
                        f"measured {PHP_COOKIE_NATIVE_CEILING}-byte native "
                        f"generator ceiling are refused")
    p.add_argument("--php-session-cookie-name", action="append", default=None,
                   metavar="NAME",
                   help="additional PHP session cookie name for HTTP-048 "
                        "(a host with session.name changed); repeatable")
    p.add_argument("--log-attack-payload", action="store_true",
                   help="include the attacker-authored value on HTTP-080. "
                        "Off by default: the text is the attacker's own, but "
                        "it carries URLs, tokens and staging hosts an "
                        "operator may not want in syslog")
    p.add_argument("--body-cap", type=int, default=WATCH_DEFAULTS.body_cap,
                   metavar="BYTES",
                   help=f"how much decoded request body the Tier F rules "
                        f"inspect (default {WATCH_DEFAULTS.body_cap})")
    p.add_argument("--internal-cidr", action="append", default=None,
                   metavar="CIDR",
                   help="raise the priority of a Tier E finding whose source "
                        "is inside this range; never gates a finding; "
                        "repeatable")
    p.add_argument("--brotli", action="store_true",
                   help="arm HTTP-090. Refuses unless the decoder it would "
                        "use demonstrably carries the CVE-2026-111497 fix")
    p.add_argument("--brotli-lib", default=None, metavar="PATH",
                   help="pin the libbrotlidec HTTP-090 uses instead of the "
                        "host's own. Only needed when the host library "
                        "fails the arming probe")
    p.add_argument("--brotli-scan-responses", action="store_true",
                   help="also validate br-coded RESPONSE bodies (outbound "
                        "client fetches). Off by default: almost all "
                        "outbound traffic is TLS and invisible here")
    p.add_argument("--adcs-privileged-template", action="append",
                   default=None, metavar="NAME",
                   help="HTTP-101: add a certificate template whose "
                        "issuance is a domain compromise (repeatable). "
                        "Deployments rename the built-ins, so the default "
                        "list is a starting point, not a complete one")
    p.add_argument("--adcs-enroll-allow", action="append", default=None,
                   metavar="ACCOUNT",
                   help="HTTP-100: an account legitimately enrolling over "
                        "HTTP with NTLM, as 'user' or 'DOMAIN\\user' "
                        "(repeatable). Use this instead of disabling the "
                        "rule where a legacy client really does this")
    p.add_argument("--docker-port-hint", action="append", default=None,
                   type=int, metavar="PORT",
                   help="HTTP-103..107: a port where a Docker Engine API is "
                        "expected (repeatable; default 2375 and 4243). A "
                        "hint only - recognition is by grammar, so a daemon "
                        "on any port is still found through its response "
                        "headers")
    p.add_argument("--no-docker-request-arming", action="store_true",
                   help="HTTP-104..107: require a Docker response triad "
                        "before evaluating the request rules. The default "
                        "also arms on a create-schema request body, which is "
                        "what makes a one-way tap usable")
    p.add_argument("--tool-marker-window", type=float, default=None,
                   metavar="SECONDS",
                   help="HTTP-109..112: seconds between repeat findings for "
                        "one (marker, source, destination); the suppressed "
                        "count rides the next one as hits (default 3600)")
    p.add_argument("--tool-marker-allow-src", action="append", default=None,
                   metavar="ADDR",
                   help="HTTP-109..112: a source address whose tool-marker "
                        "hits drop to info - your own sanctioned red-team or "
                        "honeypot host (repeatable). A hit still names the "
                        "tool; this only says you already know")
    p.add_argument("--print-bpf", action="store_true",
                   help="print the generated capture filter and exit")
    p.add_argument("--registry", action="store_true",
                   help="print the finding code registry and exit")
    p.add_argument("--version", action="version",
                   version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    try:
        php_cfg_from_args(args)
    except ValueError as exc:
        print(f"httpwatch: {exc}", file=sys.stderr)
        return 2

    if args.print_bpf:
        print(args.bpf or build_bpf(args.tcp_ports))
        return 0
    if args.registry:
        return print_registry()
    if args.pcap:
        return run_pcap(args)
    if args.replay:
        return run_replay(args.replay)
    return run_live(args)


if __name__ == "__main__":
    sys.exit(main())
