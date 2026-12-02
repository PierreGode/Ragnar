"""
Name watch (DNSD-180..182) -- the tier that judges WHICH NAME was
asked for rather than how the DNS was encoded.

Everything else in this module reads DNS structure: record counts,
rdata shapes, bailiwick, flags. This tier reads one field, the QNAME,
and compares it against name_register.json -- a short list of hostnames
baked into AI-pentest tooling, and of published out-of-band (OAST)
callback services.

WHY THIS IS WORTH A TIER. A blind-exploitation check (blind SQLi,
SSRF, XXE, command injection) cannot see its own output, so it makes
the target resolve a unique name under a service the attacker controls
and then asks that service whether the lookup arrived. That lookup is
the confirmation signal. It happens on the VICTIM's side, in cleartext,
through the victim's own OS resolver -- and it only happens if the
payload executed. There is no cheaper high-fidelity signal in passive
DNS: the detector is a suffix match, and what it catches is the moment
code ran.

The code does not depend on which tool ran the check. nuclei, Burp,
an AI agent and a human with curl all produce the same callback shape,
because the shape is forced by what the technique needs.

WHAT THIS TIER IS NOT. It is not threat intel, and the register is not
an IOC list. Campaign infrastructure, LLM API endpoints and
general-purpose services an attacker happens to use were all
considered and rejected -- a name only earns a place if it is a
tool's compiled-in default or a published callback service, and if its
appearance in a QNAME is not explained by ordinary use of a network.
Nothing here expires, which is exactly why IOCs are excluded: they do.

PASSIVE. Reads captured question sections. Sends nothing, resolves
nothing, and never contacts a register name -- not even to check it
still exists.

DUAL-STACK. The rule keys on the QNAME, which has no address family,
so it is identical over v4 and v6 transport and an AAAA query counts
exactly as an A query does. The only address in play is the querying
source, which appears in the latch key and the evidence; those are
canonicalised through ipaddress so a v6 source cannot latch twice
under two spellings of itself (RFC 5952).
"""
import ipaddress
import json
import os

import netscope
from findings import finding

# The register ships beside the code. Resolved relative to THIS file
# rather than the working directory: the sensor is started from
# systemd and from the lab with different cwds, and a register that
# silently fails to load would disable the tier without a word.
REGISTER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "name_register.json")

# RFC 1035 s2.3.4: a label is at most 63 octets. The correlation label
# is the attacker's own random id and is recorded so an analyst can
# match it against the same string seen elsewhere (an httpwatch hit,
# a web log). Capped at the protocol's own maximum, so a crafted long
# name cannot inflate the finding.
MAX_LABEL = 63

_PROVENANCE = ("tool-default", "named-as-oast")
_CLASSES = ("pentagi", "oast")


class Register:
    """The parsed register, indexed for a suffix lookup that is O(labels
    in the QNAME) rather than O(entries). With a dozen entries a linear
    scan would be fine; the dict is here because the lookup runs on
    every query the sensor sees, and 'fine at today's size' is how a
    per-packet path becomes the hot spot later."""

    __slots__ = ("entries", "by_suffix", "as_of", "version", "path")

    def __init__(self, data, path=REGISTER_PATH):
        self.path = path
        self.version = data.get("version")
        self.as_of = data.get("as_of")
        self.entries = []
        self.by_suffix = {}
        for raw in data.get("suffixes", ()):
            e = dict(raw)
            suf = e["suffix"].strip().rstrip(".").lower()
            if not suf:
                raise ValueError(f"{path}: empty suffix")
            e["suffix"] = suf
            e["labels"] = tuple(suf.split("."))
            e.setdefault("provenance", "named-as-oast")
            e.setdefault("exact_only", False)
            if e["provenance"] not in _PROVENANCE:
                raise ValueError(f"{path}: {suf}: unknown provenance "
                                 f"{e['provenance']!r}")
            if e.get("class") not in _CLASSES:
                raise ValueError(f"{path}: {suf}: unknown class "
                                 f"{e.get('class')!r}")
            if suf in self.by_suffix:
                raise ValueError(f"{path}: duplicate suffix {suf}")
            self.by_suffix[suf] = e
            self.entries.append(e)
        if not self.entries:
            raise ValueError(f"{path}: register is empty")

    @property
    def max_labels(self):
        return max(len(e["labels"]) for e in self.entries)

    def match(self, qname_text):
        """Return (entry, correlation_label, stage) or None.

        THE WHOLE RULE IS HERE, and it is a LABEL-BOUNDARY suffix
        match, never str.endswith. `evil-oast.pro` ends with
        `oast.pro` and is a different domain owned by somebody else;
        treating it as a match would be the str.endswith bug that
        bailiwick.py exists to avoid in this module (LESSON A: the
        same wrong primitive, written twice, shares one blind spot).

        stage is "callback" when at least one label sits in front of
        the suffix, "bare" when the QNAME IS the suffix. The two are
        different events and get different codes.
        """
        name = qname_text.strip().rstrip(".").lower()
        if not name:
            return None
        labels = name.split(".")
        # Walk from the longest candidate suffix down, so a register
        # holding both `a.b.c` and `b.c` matches the longer one.
        for take in range(min(len(labels), self.max_labels), 0, -1):
            cand = ".".join(labels[-take:])
            e = self.by_suffix.get(cand)
            if e is None:
                continue
            front = labels[:-take]
            if not front:
                return (e, None, "bare")
            if e["exact_only"]:
                # A PentAGI endpoint is matched exactly. Anything under
                # it (`x.update.pentagi.com`) is not the install's own
                # traffic and gets no finding, rather than a finding
                # whose claim ("a PentAGI instance runs here") the
                # evidence does not support.
                return None
            return (e, front[-1][:MAX_LABEL], "callback")
        return None


def load_register(path=None):
    """Load the register.

    `path=None` rather than `path=REGISTER_PATH` on purpose: a default
    argument is evaluated ONCE, at import, so the latter silently
    freezes the module constant and makes REGISTER_PATH
    unoverridable at runtime -- which the lab and bite tiers need, and
    which a selftest caught here rather than a tier discovering it
    later as "the mutation did nothing".
    """
    path = path or REGISTER_PATH
    with open(path, "r", encoding="utf-8") as fh:
        return Register(json.load(fh), path)


def _fmt_addr(raw):
    try:
        return str(ipaddress.ip_address(bytes(raw)))
    except (ValueError, TypeError):
        return bytes(raw or b"").hex()


def _family(raw):
    return "ipv6" if raw is not None and len(raw) == 16 else "ipv4"


def _latch_key(code, src_raw, suffix):
    """Latched per (source, suffix), NOT per QNAME.

    One nuclei run fires a callback per template per target, each with
    its own correlation id, so a per-QNAME latch would not latch at
    all -- it would emit hundreds of findings and bury the one an
    operator needs to see. The source is canonicalised first so a v6
    address cannot latch twice under two spellings.
    """
    return (code, _fmt_addr(src_raw), suffix)


# ----------------------------------------------------------------------
# The detector
# ----------------------------------------------------------------------
def handle_name_watch(msg, cfg, register, table, src_raw, now,
                      allow_nets=(), resolver_nets=()):
    """Query-side only. Returns a list of findings (usually empty).

    QUERIES, NOT RESPONSES, and the reason is not symmetry: the
    question section is where the name the host WANTED appears. A
    response only tells us whether that lookup resolved, which is
    recorded as `outcome` on the query's own finding rather than
    emitted again -- a callback that NXDOMAINs still means the payload
    ran, so suppressing on the response would lose the event.
    """
    if not getattr(cfg, "name_watch_enabled", True):
        return []
    if register is None or msg.qr or not msg.questions:
        return []

    # Operator's own engagement window. Checked before the allowlist
    # because it is the blunter instrument: during a booked pentest
    # the querying hosts are the VICTIMS, which is every host on the
    # network, so there is no source list that could cover it.
    until = getattr(cfg, "name_watch_suppress_until", 0.0) or 0.0
    if until and now < until:
        return []

    if netscope.in_any_prefix(src_raw, allow_nets):
        return []

    out = []
    seen_here = set()
    for q in msg.questions:
        try:
            qtext = q["name"].text()
        except Exception:
            continue
        hit = register.match(qtext)
        if hit is None:
            continue
        entry, corr, stage = hit
        if entry["class"] == "pentagi":
            code = "DNSD-180"
        elif stage == "callback":
            code = "DNSD-181"
        else:
            code = "DNSD-182"

        # A single message may repeat the same question (and a QNAME
        # matching twice within one message is one event either way).
        dedupe = (code, entry["suffix"])
        if dedupe in seen_here:
            continue
        seen_here.add(dedupe)

        key = _latch_key(code, src_raw, entry["suffix"])
        window = getattr(cfg, "name_watch_window", 3600.0)
        first, hits, prior = _latch(table, key, now, window)
        if not first:
            continue

        out.append(finding(
            code, entry["suffix"],
            _detail(code, entry, qtext, src_raw),
            {
                "qname": qtext,
                "qtype": q.get("qtype"),
                "suffix": entry["suffix"],
                "class": entry["class"],
                "provenance": entry["provenance"],
                "stage": stage,
                "correlation_label": corr,
                "who": entry.get("who"),
                "source_repo": entry.get("repo"),
                "source_paths": list(entry.get("source") or ()),
                "register_as_of": register.as_of,
                "src": _fmt_addr(src_raw),
                "family": _family(src_raw),
                "vantage": _vantage(resolver_nets, src_raw),
                # 1 on a first sighting, and honestly so: the other
                # callbacks of a scan have not arrived yet. The scale
                # of a burst arrives on the NEXT emission for this
                # (source, suffix) as hits_prior_window.
                "hits": hits,
                "hits_prior_window": prior,
                "window_seconds": window,
                "outcome": "query-seen",
                "blind_spots": ("private OAST servers (self-hosted interactsh) and "
                                "edited tool endpoints are invisible to this rule; "
                                "DoH/DoT hide the QNAME entirely"),
            },
        ))
    return out


def _latch(table, key, now, window):
    """(is_first_in_window, hits_this_window, hits_prior_window).

    Falls back to always-emit if no latch table was supplied, rather
    than silently going quiet -- a missing table is a wiring bug, and
    a tier that answers a wiring bug with silence is the hardest kind
    to notice.
    """
    if table is None:
        return True, 1, 0
    return table.note(key, now, window)


def _vantage(resolver_nets, src_raw):
    """Where the tap sits decides what the source MEANS, and this is
    the finding's biggest caveat rather than a detail.

    On a client-to-resolver segment the source is the exploited host.
    On the resolver's upstream side every callback comes from the
    recursive resolver, so the finding names the resolver and the real
    host has to be found in the resolver's own query log. The detector
    cannot infer which case it is in, so it reports what the operator
    told it via --resolvers and says "unknown" when they told it
    nothing -- never a guess, because a wrong guess here points an
    incident at the wrong machine.
    """
    verdict = netscope.in_any_prefix(src_raw, resolver_nets)
    if verdict is None:
        return "unknown: --resolvers not configured, so the source may be the " \
               "exploited host or a recursive resolver querying on its behalf"
    if verdict:
        return "resolver: the source is a configured recursive resolver, so the " \
               "exploited host is NOT named here -- find the correlation label " \
               "in the resolver's query log"
    return "client: the source is not a configured resolver, so it is most " \
           "likely the exploited host itself"


def _detail(code, entry, qtext, src_raw):
    who = _fmt_addr(src_raw)
    if code == "DNSD-180":
        return (f"{who} queried {qtext}, PentAGI's default "
                f"{'update' if 'update' in entry['suffix'] else 'support'} "
                f"endpoint -- a PentAGI instance is running on or behind this source")
    if code == "DNSD-181":
        hedge = ("" if entry["provenance"] == "tool-default"
                 else " (register provenance: named as an OAST service rather "
                      "than observed as a tool default)")
        return (f"{who} resolved a correlation name under {entry['suffix']}, "
                f"an out-of-band callback service -- a blind-exploitation "
                f"payload executed on the querying host{hedge}")
    return (f"{who} resolved {entry['suffix']} itself, with no correlation "
            f"label -- someone browsing the service or a tool fetching a fresh "
            f"callback domain; not a callback")
