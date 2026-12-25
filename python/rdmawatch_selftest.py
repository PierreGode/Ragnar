"""rdmawatch self-test: every rule fires on its sample in every wrapping, and real traffic stays silent."""
import ast, os, struct, sys, tempfile
import rdmawatch as R
import rdmawatch_samples as S

ROCE = [("v4", 0), ("v6", 0), ("v4", 1), ("v6", 2)]
TCP = [("4", 0), ("6", 0), ("4", 1), ("6", 2)]


def play(frames, filtered=False, linktype=1):
    e = R.Engine()
    last = 0.0
    if filtered:
        import rdmawatch_bpf as B
        prog = R.build_filter()
    for t, f in frames:
        last = max(last, t)
        if filtered:
            n = B.run(prog, f)
            if not n:
                continue
            f = f[:n]
        e.process(f, t, linktype)
    e.finish(last)
    return e


def fc_ok(f):
    e = R.Engine()
    p, _ = R.parse_l3(f, 1)
    p.t, p.via = 1.0, "FCoE"
    e._fcoe(p)
    return p.crc


def codes(e):
    return [f["code"] for f in e.findings if f["class"] == "ATTACK"]


def edges(check):
    """Each rule at its exact boundary, message by message."""
    P, L = S.P, S.le
    q = R.parse_l3(S.wrap(S.first("j_nvme", 0x0A), b"\4\0\xff\xff" + P(">II", 0x11, 5), "v4"), 1)[0]
    q.t, q.via, q.short = 100.0, "TCP", False

    def conn(svc=None, **k):
        c = R.Conn()
        c.svc, c.cli, c.srv = svc, q.src, q.dst
        for a, v in k.items():
            setattr(c, a, v)
        return c

    def run(name, want, fn, *a, e=None):
        e = e or R.Engine()
        n = len(e.findings)
        q.short = True
        try:
            fn(e, *a)
        except (struct.error, IndexError) as x:
            check("edge: %s raised" % name, False, repr(x))
        got = [f["code"][5:] for f in e.findings[n:]]
        check("edge: " + name, got == want, got)
        return e
    # NVMe commands
    nv = lambda c, m, d=b"": lambda e: e._nvme_cmd(q, c, R.Cmd(m), d)
    fab = lambda ft, **k: bytes(S.sq(0x7F)[:4] + bytes([ft]) + S.sq(0x7F)[5:40]) + S.sq(0x7F, **k)[40:]
    logp = lambda page, off, ns=0: L(S.sq(2, nsid=ns, c10=page), 48, off, 8)
    a = lambda **k: conn("nvme", tcp=True, **{"qid": 0, **k})
    for n, c, off, ns, want in (("log offset 1 MiB", a(), 1 << 20, 0, ["114"]), ("log offset below 1 MiB", a(), (1 << 20) - 4, 0, []),
                                ("log offset at the end", a(numrec=3), 4096, 0, ["114"]), ("log offset in the last entry", a(numrec=3), 4092, 0, []),
                                ("log offset, queue unknown", a(qid=None), 1 << 20, 0xFFFFFFFF, ["114"]), ("disk read, queue unknown", a(qid=None), 1 << 20, 1, []),
                                ("disk read on an I/O queue", a(qid=3), 1 << 20, 0, [])):
        run(n, want, nv(c, logp(0x70, off, ns)))
    e = run("log of unknown size", ["114"], nv(a(), logp(0x70, 1 << 30)))
    check("edge: unknown log size is said", "an unknown number of" in e.findings[0]["evidence"]["detail"])
    e = run("log of known size", ["114"], nv(a(numrec=3), logp(0x70, 1 << 30)))
    check("edge: known log size is said", "4096 bytes" in e.findings[0]["evidence"]["detail"])
    run("another log, far offset", [], nv(a(), logp(2, 1 << 30)))
    con = lambda kato=0, qid=0, size=32: L(L(L(fab(1), 48, kato), 42, qid, 2), 44, size, 2)
    run("Connect with the largest keep-alive", [], nv(a(), con(R.KATO_MAX)))
    run("Connect one over", ["333"], nv(a(), con(R.KATO_MAX + 1)))
    run("Connect with cut data", [], nv(a(), con(), b"\0" * 100))
    run("Connect over RDMA with data", [], nv(conn("nvme"), con(), b"\0" * 1024))
    for n, c, want in (("enable, no authentication sent", a(areq=True), ["327"]), ("enable over TCP, two messages sent", a(areq=True, asend=2), ["327"]),
                       ("enable over TCP, authenticated", a(areq=True, aok=True), []), ("enable over RDMA, two messages sent", conn("nvme", qid=0, areq=True, asend=2), []),
                       ("enable over RDMA, one message sent", conn("nvme", qid=0, areq=True, asend=1), ["327"]), ("enable, not asked", a(), []),
                       ("enable on an I/O queue", a(qid=1, areq=True), []), ("enable after packet loss", a(areq=True, clean=False), [])):
        run(n, want, nv(c, L(L(fab(0), 44, 0x14), 48, 0x460001)))
    for al, k, want in ((0, {}, []), (15, {}, ["322"]), (16, {}, []), (16, {"step": "neg"}, ["322"]), (47, {"step": "neg"}, ["322"]), (48, {"step": "neg"}, []),
                        (16, {"step": "neg", "clean": False}, []), (40, {"asend": 1}, ["322"]), (40, {"asend": 2}, []), (40, {"step": "rep", "asend": 1}, [])):
        run("authentication buffer %d %s" % (al, k), want, nv(a(**k), L(fab(6), 44, al)))
    ident = lambda cns, csi=0, op=6: S.sq(op, nsid=1, c10=cns, c11=csi << 24)

    def wait(c, m, heard=None, answered=False, after=6):
        def go(e):
            cmd = R.Cmd(m)
            c.cid[m[2:4]] = cmd
            e._nvme_cmd(q, c, cmd, b"")
            if heard is not None:
                c.srvt = q.t + heard
            if answered:
                c.cid.clear()
            e.tick(q.t + after)
        return go
    for n, c, m, k, want in (("Identify 7, silence", a(), ident(7), {}, ["332"]), ("Identify 5 set 2, silence", a(), ident(5, 2), {}, ["331"]),
                             ("Identify 5 set 0, silence", a(), ident(5), {}, []), ("Identify 6, silence", a(), ident(6), {}, []), ("Identify 2 set 2, silence", a(), ident(2, 2), {}, []),
                             ("Identify 7 on an I/O queue", a(qid=1), ident(7), {}, []), ("write to block 7", a(), ident(7, op=1), {}, []),
                             ("Identify 7, answered", a(), ident(7), {"answered": True}, []), ("Identify 7, target alive", a(), ident(7), {"heard": 1}, []),
                             ("Identify 7, target heard at that moment", a(), ident(7), {"heard": 0}, []), ("Identify 7, too early", a(), ident(7), {"after": 4}, []),
                             ("Identify 7, packets lost", a(clean=False), ident(7), {}, [])):
        run(n, want, wait(c, m, **k))
    # controller numbers
    pay = lambda ctl: b"\0" * 16 + P("<H", ctl) + b"\0" * 1006

    def door(known, ctl, heard=None, **k):
        def go(e):
            if known is not None:
                e._ctl[(q.src, q.dst)] = known
            c = a(**k)
            e._nvme_cmd(q, c, R.Cmd(con(qid=1)), pay(ctl))
            if heard is not None:
                c.srvt = q.t + heard
            e.tick(q.t + 6)
        return go
    for n, w, args, k in (("reserved controller", ["336"], ({1: 1}, 0xFFF0), {}), ("largest real controller, silence", ["336"], ({1: 1}, 0xFFEF), {}),
                          ("open controller, silence", [], ({1: 1}, 1), {}), ("no controller open, silence", ["336"], ({}, 1), {}), ("nothing known, silence", [], (None, 7), {}),
                          ("unknown controller, heard at that moment", [], ({1: 1}, 7, 0), {}), ("unknown controller, packets lost", [], ({1: 1}, 7), {"clean": False})):
        run(n, w, door(*args, **k))

    def grant(status=0, qid=0, ctl=None, **k):
        def go(e):
            cmd = R.Cmd(con(qid=qid))
            cmd.ctl = ctl
            e._nvme_done(q, a(qid=qid, **k), cmd, 5, status)
            go.known = e._ctl.get((q.src, q.dst))
        return go
    for n, k, want in (("granted", {}, {5: 1}), ("refused", {"status": 0x182}, None), ("I/O queue", {"qid": 1}, None), ("I/O queue, number seen", {"qid": 1, "ctl": 5}, None),
                       ("client unknown", {"cli": None}, None)):
        g = grant(**k)
        run("controller " + n, [], g)
        check("edge: controller %s is recorded" % n, g.known == want, g.known)
    ref = lambda st, res, ctl=9: lambda e: e._nvme_done(q, a(qid=1), type("C", (), dict(sqe=con(qid=1), op=0x7F, ctl=ctl, data=None, nqn=b""))(), res, st)
    for n, st, res, want in (("controller refused", 0x2182, 0x10010, ["336"]), ("other field refused", 0x2182, 0x10100, []), ("other status", 0x2181, 0x10010, []), ("command field refused", 0x2182, 0x10, [])):
        run(n, want, ref(st, res))
    # was authentication asked for?
    for n, res, reqs, want in (("admin queue open to all", 0, 0, ["002"]), ("admin queue wanted authentication", 0x20000, 0, []), ("I/O queue wanted it", 0, 0x40000, []), ("admin queue not seen", None, 0, [])):
        e = R.Engine()
        for qid, r in ((0, res), (1, reqs)):
            if r is not None:
                cmd = R.Cmd(con(qid=qid))
                cmd.nqn = b"n"
                e._nvme_done(q, conn("nvme", qid=qid, cli=q.src, srv=q.dst), cmd, r, 0)
        check("edge: " + n, [f["code"][5:] for f in e.findings] == want, e.findings)

    # answers with data
    def reply(m, d, c=None, status=0):
        def go(e):
            go.c, cmd = c or a(), R.Cmd(m)
            cmd.data = bytearray(d)
            e._nvme_done(q, go.c, cmd, 0, status)
        return go
    for n, m, d, attr, want in (("discovery header", logp(0x70, 0), P("<QQ", 1, 7), "numrec", 7), ("discovery header cut", logp(0x70, 0), P("<QQ", 1, 7)[:15], "numrec", None),
                                ("later part of the log", logp(0x70, 1024), P("<QQ", 1, 7), "numrec", None), ("authentication passed", fab(6), b"\1\3", "aok", True),
                                ("authentication, other message", fab(6), b"\1\1", "aok", False), ("authentication, cut", fab(6), b"\1", "aok", False)):
        g = reply(m, d)
        run(n, [], g)
        check("edge: %s is understood" % n, getattr(g.c, attr) == want, getattr(g.c, attr))
    for n, m, d, c, want in (("placement log of 8 bytes", logp(0x20, 0), P("<HBBI", 0, 0, 0, 8), a(), ["334"]), ("placement log of 7 bytes", logp(0x20, 0), P("<HBBI", 0, 0, 0, 8)[:7], a(), []),
                             ("disk block that looks like one", logp(0x20, 0, 1), P("<HBBI", 0, 0, 0, 8), a(qid=1), []), ("placement log, refused", logp(0x20, 0), b"", a(), [])):
        run(n, want, reply(m, d, c))

    def types(old, new, size=1024, op=6, cns=1):
        def go(e):
            for t in (old, new):
                reply(S.sq(op, nsid=0, c10=cns), (b"\0" * 111 + bytes([t]) + b"\0" * 656 + b"n" * 256)[:size])(e)
        return go
    for n, args, want in (("type changed", (1, 3), ["335"]), ("type kept", (1, 1), []), ("type unknown before", (0, 3), []), ("type unknown now", (1, 0), []), ("identify cut", (1, 3, 1023), []),
                          ("another Identify", (1, 3, 1024, 6, 2), []), ("another command", (1, 3, 1024, 5), [])):
        run("controller " + n, want, types(*args))
    # NFS over RDMA
    rpc = lambda ver=3, proc=1, prog=100003, typ=0, flavor=6, n=40: (P(">IIIIIIIIII", 9, typ, 2, prog, ver, proc, flavor, 0, 0, 0) + b"\0" * n)[:n]
    seg = lambda n, k=1: P(">II", 1, k) + P(">IIQ", 1, n, 0) * k
    nfs = lambda body, r=(), w=(), y=None, ver=1, proc=0: P(">IIII", 9, ver, 32, proc) + b"".join(P(">IIIIQ", 1, *x, 0) for x in r) + b"\0" * 4 + \
        b"".join(seg(*x) for x in w) + b"\0" * 4 + (seg(*y) if y else b"\0" * 4) + body
    f = lambda m, c=None, d="c2s": lambda e: e._m_nfs(q, c or conn("nfs"), d, m, None)
    read3 = lambda n: rpc(3, 6) + P(">I", 4) + b"\0" * 4 + P(">QI", 0, n)
    for n, m, want in (("28-byte call", nfs(b""), []), ("call of another version", nfs(rpc(flavor=1), ver=2), []), ("error message", nfs(rpc(flavor=1), proc=4), []),
                       ("call by AUTH_SYS", nfs(rpc(flavor=1)), ["004"]), ("call by Kerberos", nfs(rpc()), []), ("AUTH_SYS to another program", nfs(rpc(prog=100005, flavor=1)), []),
                       ("reply with AUTH_SYS shape", nfs(rpc(typ=1, flavor=1)), []), ("AUTH_SYS cut before its type", nfs(rpc(flavor=1, n=24)), []), ("AUTH_SYS, 28 bytes", nfs(rpc(flavor=1, n=28)), ["004"]),
                       ("Read list of exactly the most", nfs(rpc(), [(40, 1, 4 << 20)]), []), ("Read list one over", nfs(rpc(), [(40, 1, (4 << 20) + 1)]), ["123"]),
                       ("Read chunk at the end", nfs(rpc(), [(40, 1, 8)]), []), ("Read chunk past the end", nfs(rpc(), [(41, 1, 8)]), ["121"]),
                       ("Read chunks back to back", nfs(rpc(), [(20, 1, 8), (28, 2, 8)]), ["129"]), ("Read chunks overlapping", nfs(rpc(), [(20, 1, 9), (28, 2, 8)]), ["121"]),
                       ("Read chunk past a call sent by chunk", nfs(b"", [(0, 1, 40), (44, 2, 8)], proc=1), ["121"]), ("call by chunk, two Read chunks", nfs(b"", [(0, 1, 1000), (4, 2, 8), (100, 3, 8)], proc=1), []),
                       ("second Read chunk past the end", nfs(rpc(), [(20, 1, 8), (80, 2, 8)]), ["121"]),
                       ("read of 4096 inline", nfs(read3(4096)), []), ("read of 4097 inline", nfs(read3(4097)), ["125"]),
                       ("2^28 segments", nfs(rpc(), w=[(9, 1)])[:24] + P(">I", 1 << 28) + b"\0" * 60, ["130"]), ("2^28 - 1 segments", nfs(rpc(), w=[(9, 1)])[:24] + P(">I", (1 << 28) - 1) + b"\0" * 60, []),
                       ("2^28 reply segments", nfs(rpc(), y=(9, 1))[:28] + P(">I", 1 << 28) + b"\0" * 60, ["130"]), ("2^28 - 1 reply segments", nfs(rpc(), y=(9, 1))[:28] + P(">I", (1 << 28) - 1) + b"\0" * 60, [])):
        run(n, want, f(m))
    run("read of 8192 with a larger limit", [], f(nfs(read3(8192)), conn("nfs", inline=8192)))
    run("read of 8193 with a larger limit", ["125"], f(nfs(read3(8193)), conn("nfs", inline=8192)))
    e = run("AUTH_SYS, server unknown", ["004"], f(nfs(rpc(flavor=1)), conn("nfs", srv=None)))
    check("edge: server taken from the packet", e.findings[0]["src"] == e.findings[0]["dst"] == R.ntop(q.dst))
    e = run("AUTH_SYS, server known", ["004"], f(nfs(rpc(flavor=1)), conn("nfs", srv=q.src)))
    check("edge: server taken from the connection", e.findings[0]["src"] == e.findings[0]["dst"] == R.ntop(q.src))
    for n, want in ((19, []), (20, [3])):
        c = conn("nfs")
        run("version from %d bytes" % n, [], f(nfs(rpc(n=n)), c))
        check("edge: version from %d bytes is noted" % n, sorted(c.nfs) == want, c.nfs)
    for n, prog, typ in (("another program", 100005, 0), ("a reply", 100003, 1)):
        c = conn("nfs")
        run("version from " + n, [], f(nfs(rpc(prog=prog, typ=typ)), c))
        check("edge: version from %s is ignored" % n, not c.nfs, c.nfs)
    back = P(">IIII", 9, 1, 32, 0) + b"\0" * 12 + P(">II", 9, 0) + b"\0" * 20
    for n, m, v, want in (("call to v3", back, {3}, ["120"]), ("call to v3 and v4", back, {3, 4}, []), ("call before any version", back, set(), []), ("reply to v3", S.be(back, 32, 1), {3}, []),
                          ("other transaction", S.be(back, 28, 8), {3}, []), ("36-byte call to v3", back[:36], {3}, ["120"]),
                          ("15-byte reply", back[:15], {3}, ["126"]), ("16-byte error reply", P(">IIII", 9, 1, 32, 4), {3}, []), ("35-byte reply", back[:35], {3}, ["127"]), ("36-byte reply", S.be(back, 32, 1)[:36], {3}, [])):
        run("server " + n, want, f(m, conn("nfs", nfs=v), "s2c"))
    # SMB Direct
    sd = lambda left, off, ln, body=b"": P("<HHHHIIII", 9, 0, 0, 0, left, off, ln, 0) + body
    s = lambda m, c=None, d="c2s": lambda e: e._m_smbd(q, c or conn("smbd", neg=True), d, m, None)
    for n, m, d, want in (("credits only", sd(0, 0, 0)[:20], "c2s", []), ("20 bytes, offset past the end", sd(0, 21, 0)[:20], "c2s", ["155"]), ("20 bytes, offset at the end", sd(0, 20, 0)[:20], "c2s", []),
                          ("19 bytes", sd(0, 99, 9)[:19], "c2s", []), ("16 MiB announced", sd(1 << 24, 0, 0), "c2s", []), ("over 16 MiB announced", sd((1 << 24) + 1, 0, 0), "c2s", ["156"]),
                          ("server over 16 MiB", sd((1 << 24) + 1, 0, 0), "s2c", ["157"]), ("cut at the message limit", sd(0, 24, 1 << 20, b"\0" * (R.MAX_MSG - 24)), "c2s", []),
                          ("just under the message limit", sd(0, 24, 1 << 20, b"\0" * (R.MAX_MSG - 25)), "c2s", ["155"])):
        run("SMB Direct " + n, want, s(m, None, d))
    ng = lambda a, b: b"\0\1\0\1\0\0\xff\0" + P("<III", a, b, 1 << 20)
    run("SMB Direct negotiate, start of the connection lost", [], s(ng(1364, 1364), conn("smbd", late=True)))
    run("SMB Direct bad data, start of the connection lost", ["155"], s(sd(0, 24, 9), conn("smbd", late=True)))
    for n, a1, b1, want in (("sizes just fit", (1 << 31) - 1, (1 << 31) - 1, []), ("send size 2^31", 1 << 31, 1, ["151"]), ("receive size 2^31", 1, 1 << 31, ["151"])):
        run("SMB Direct negotiate, " + n, want, s(ng(a1, b1), conn("smbd")))

    def smb(cmd, want, rest, lens, ch=1, co=64 + 48, cl=None, magic=b"\xfeSMB", cut=0):
        cl = 16 * len(lens) if cl is None else cl
        b = bytearray(48)
        b[4:8] = P("<I", want)
        o = (32, 40, 42) if cmd == 9 else (36, 44, 46)
        if cmd == 9:
            b[36:40] = P("<I", rest)
        b[o[0]:o[0] + 4], b[o[1]:o[1] + 2], b[o[2]:o[2] + 2] = P("<I", ch), P("<H", co), P("<H", cl)
        x = magic + b"\0" * 8 + P("<H", cmd) + b"\0" * 50 + bytes(b) + b"".join(P("<QII", 0, 1, n) for n in lens)
        x = x[:len(x) - cut]
        return sd(0, 24, len(x), x)
    for n, args, k, want in (("read, first fills it", (8, 100, 0, (100, 8)), {}, []), ("read, first is over", (8, 100, 0, (101, 8)), {}, ["154"]), ("write, size elsewhere", (9, 0, 100, (100, 8)), {}, []),
                             ("write, over the other size", (9, 0, 100, (101, 8)), {}, ["154"]), ("write, both sizes", (9, 200, 100, (150, 8)), {}, []), ("another command", (5, 100, 0, (101, 8)), {}, []),
                             ("no channel", (8, 100, 0, (101, 8)), {"ch": 0}, []), ("one descriptor", (8, 100, 0, (101,)), {}, []), ("descriptors past the end", (8, 100, 0, (101, 8)), {"cl": 48}, []),
                             ("descriptors in the header", (8, 100, 0, (101, 8)), {"co": 48}, []), ("not SMB", (8, 100, 0, (101, 8)), {"magic": b"\xfdSMB"}, []), ("body cut", (8, 0, 0, (101, 8)), {"cut": 33}, [])):
        run("SMB " + n, want, s(smb(*args, **k)))
    # RoCE packets that only look like a wrapped address
    w = S.first("j_nvme", 0x0A)
    for op in (4, 0, 1, 0x64, 0x0F):
        e = play([(1.0, S.wrap(w, bytes([op, 0, 255, 255]) + P(">II", 0x99, 5) + b"\xff" * 60, "v4"))])
        check("edge: opcode %#x full of ones" % op, not [c for c in codes(e)], codes(e))
    fr = S.wrap(w, bytes([0x13, 0, 255, 255]) + P(">II", 0x99, 5) + P(">QIQQ", 2**64 - 4, 1, 1, 1), "v4")
    o = len(fr) - 4 - 28
    check("edge: atomic captured to its address", codes(play([(1.0, fr[:o + 8])])) == ["RDMA-101"] and codes(play([(1.0, fr[:o + 7])])) == [])
    # iWARP setup
    H, C = True, S.icon()
    up = lambda *ev: codes(play(S.tcp([S.Con(C.cli, C.srv, C.port, [(1 + i * 1e-3, h, x, {}) for i, (h, x) in enumerate(ev)])])))
    for n, ev, want in (("32 bytes of NVMe data", [(H, S.mpa(True, b"\0" * 32))], []), ("31 bytes of NVMe data", [(H, S.mpa(True, b"\0" * 31))], ["RDMA-176"]), ("no private data", [(H, S.mpa(True))], []),
                        ("enhanced with 4 bytes", [(H, S.mpa(True, v2=b"\0" * 4))], []), ("enhanced with 3 bytes", [(H, S.mpa(True, v2=b"\0" * 3))], ["RDMA-174"]),
                        ("revision 1 with 3 bytes", [(H, S.mpa(True, b"\0" * 3, bits=0x5001, v2=b""))], ["RDMA-176"]), ("256 bytes", [(H, S.mpa(True, b"\0" * 252))], []), ("257 bytes", [(H, S.mpa(True, b"\0" * 253))], ["RDMA-174"]),
                        ("reply without private data", [(H, S.mpa(True, b"\0" * 32)), (False, S.mpa(False, v2=b""))], []), ("request refused, then more", [(H, S.mpa(True, b"\0" * 32)), (False, S.mpa(False, bits=0x6001)), (H, b"\0" * 80)], []),
                        ("reply that is not one", [(H, S.mpa(True, b"\0" * 32)), (False, b"MPA ID Rep Fram\0" + b"\0" * 30)], [])):
        check("edge: iWARP " + n, up(*ev) == want, up(*ev))
    # NVMe/TCP framing
    CID, TAG = S.CID, S.TAG

    def tcp(kind, *xs, **o):
        c = S.con(kind)
        i = S.setup(c)
        return codes(play(S.tcp([S.cutat(S.ins(c, i, *xs), i + len(xs))])))
    big = lambda n, **k: ((H, S.capsule(S.sq(2, CID, n, c12=n // 512 - 1), dig=3)), (False, S.c2h(CID, 0, b"B" * n, dig=3, **k)))
    wr = lambda n: (H, S.capsule(S.sq(1, CID, n, c12=127)))
    one = b"\0" * 512
    for n, kind, xs, want in (("digest at the size limit", "dio", big((1 << 20) - 32), []), ("bad digest at the size limit", "dio", big((1 << 20) - 32, bad=True), ["RDMA-316"]),
                              ("read answered with no length", "io", ((H, S.capsule(S.sq(2, CID, 0))), (False, S.c2h(CID, 0, one))), ["RDMA-313"]),
                              ("data before the padding", "io", (wr(512), (False, S.r2t(CID, TAG, 0, 512)), (H, S.be(S.h2c(CID, TAG, 0, b"\0" * 8 + one, n=512), 3, 32, 1))), []),
                              ("data with a wrong length and offset", "io", (wr(512), (False, S.r2t(CID, TAG, 0, 512)), (H, S.h2c(CID, TAG, 0, b"\0" * 8 + one, n=512))), ["RDMA-303"]),
                              ("three allowed, three asked", "io", (wr(4096),) + tuple((False, S.r2t(CID, P("<H", k), k * 512, 512)) for k in range(1)), []),
                              ("request for an unknown command", "io", ((False, S.r2t(b"\x55\0", TAG, 0, 512)), (False, S.r2t(b"\x55\0", TAG, 0, 512))), [])):
        check("edge: NVMe/TCP " + n, tcp(kind, *xs) == want, tcp(kind, *xs))
    for allow, asks, want in ((0, 1, []), (0, 2, ["RDMA-318"]), (2, 3, []), (2, 4, ["RDMA-318"])):
        c = S.allow(S.con("io"), allow)
        i = S.setup(c)
        got = codes(play(S.tcp([S.cutat(S.ins(c, i, wr(4096), *[(False, S.r2t(CID, P("<H", k), k * 512, 512)) for k in range(asks)]), i + 1 + asks)])))
        check("edge: host allows %d more, target asks %d" % (allow, asks), got == want, got)
    c = S.con("io")
    check("edge: second connection request without digests", codes(play(S.tcp([S.cutat(S.ins(c, 2, (H, c.ev[0][2])), 3)]))) == [])
    # closing and reopening
    a1 = S.upto(S.con("adm"))[0]
    t = a1.ev[-1][0]
    for n, tail, want in (("open", [], {1: 1}), ("closed by the host", [(t + 1, H, b"", {"fin": 1}), (t + 1.1, False, b"", {"fin": 1})], {}), ("reset by the target", [(t + 1, False, b"", {"rst": 1})], {})):
        e = play(S.tcp([S.Con(a1.cli, a1.srv, a1.port, a1.ev + tail)]))
        check("edge: controller %s" % n, list(e._ctl.values()) == [want] and len(e._tcp) == (n == "open"), (e._ctl, len(e._tcp)))
    b1 = S.con("adm")
    b1.ev = [(x + 1, *y) for x, *y in b1.ev[:8]]
    e = play(S.tcp([S.Con(a1.cli, a1.srv, a1.port, a1.ev + [(t + 5, H, b"", {"rst": 1})]), b1]))
    check("edge: one of two sharing a number closes", list(e._ctl.values()) == [{1: 1}], e._ctl)

    # iSER, SRP, RDS
    ise = lambda n, op=3, dl=0, flags=0x10, f1=0: (bytes([flags]) + b"\0" * 27 + bytes([op, f1]) + b"\0" * 3 + dl.to_bytes(3, "big") + b"\0" * 400)[:n]
    g = lambda fn, m, c, d="c2s", inv=None: lambda e: getattr(e, "_m_" + fn)(q, c, d, m, inv)
    i1 = lambda **k: conn("iser", **k)
    for n, m, c, d, want in (("login of 76 bytes", ise(76), i1(), "c2s", []), ("login of 75 bytes", ise(75), i1(), "c2s", ["141"]), ("login with all its data", ise(86, dl=10), i1(), "c2s", []),
                             ("login one byte short", ise(85, dl=10), i1(), "c2s", ["142"]), ("PDU with all its data", ise(86, 1, 10), i1(login=False), "c2s", []), ("PDU one byte short", ise(85, 1, 10), i1(login=False), "c2s", ["143"]),
                             ("PDU of 36 bytes", ise(36, 1, 1), i1(login=False), "c2s", ["143"]), ("PDU of 76 bytes, no data", ise(76, 1), i1(login=False), "c2s", []),
                             ("login done", ise(76, 0x23, f1=0x83), i1(), "s2c", ["003"]), ("login done with CHAP", ise(76, 0x23, f1=0x83), i1(chap=True), "s2c", []), ("login done, start not seen", ise(76, 0x23, f1=0x83), i1(late=True), "s2c", [])):
        run("iSER " + n, want, g("iser", m, c, d))
    srp = lambda fmt, tail, cnt=0, op=2: bytes([op, 0, 0, 0, 0, fmt, cnt >> 1, cnt - (cnt >> 1)]) + b"\0" * 40 + tail
    imm = lambda n: P(">I", n)
    drc = lambda n: b"\0" * 12 + P(">I", n)
    tab = lambda nb, lens: b"\0" * 12 + P(">II", nb * 16, 64) + b"".join(b"\0" * 12 + P(">I", x) for x in lens)
    rs = lambda fl, sl, rl, extra, tag=0: bytes([0xC1]) + b"\0" * 7 + bytes([tag]) + b"\0" * 9 + bytes([fl, 0]) + b"\0" * 8 + P(">II", sl, rl) + b"\0" * extra
    s1 = lambda **k: conn("srp", **k)
    for n, m, c, d, want in (("immediate data just fits", srp(0x30, imm(2**32 - 1 - 52)), s1(), "c2s", []), ("immediate data wraps by one", srp(0x30, imm(2**32 - 52)), s1(), "c2s", ["131"]),
                             ("negotiated offset just fits", srp(0x30, imm(2**32 - 1 - 80)), s1(immoff=80), "c2s", []), ("negotiated offset wraps", srp(0x30, imm(2**32 - 80)), s1(immoff=80), "c2s", ["131"]),
                             ("another message type", srp(0x30, imm(2**32 - 1), op=5), s1(), "c2s", []), ("command of 47 bytes", srp(0x30, b"")[:47], s1(), "c2s", []), ("direct descriptor", srp(0x10, drc(1)), s1(), "c2s", []),
                             ("direct descriptor, empty", srp(0x10, drc(0)), s1(), "c2s", ["132"]), ("no descriptor format", srp(0, tab(1, [0])), s1(), "c2s", []), ("table with an empty entry", srp(0x20, tab(2, [8, 0]), 2), s1(), "c2s", ["132"]),
                             ("table that fits", srp(0x20, tab(2, [8, 8]), 2), s1(), "c2s", []), ("table one short", srp(0x20, tab(2, [8]), 2), s1(), "c2s", ["134"]), ("table of 20 bytes, none here", srp(0x20, tab(5, []), 2), s1(), "c2s", []),
                             ("table of 20 bytes, promised", srp(0x20, tab(2, []), 2), s1(), "c2s", ["134"]), ("255 descriptors", srp(0x20, tab(999, [8]), 255), s1(), "c2s", []), ("256 descriptors", srp(0x20, tab(999, [8]), 256), s1(), "c2s", ["133"]),
                             ("response of 36 bytes", rs(0, 0, 0, 0), s1(), "s2c", []), ("response of 35 bytes", rs(0, 0, 0, 0)[:35], s1(), "s2c", ["136"]), ("sense data fits", rs(2, 8, 0, 8), s1(), "s2c", []), ("sense data one over", rs(2, 9, 0, 8), s1(), "s2c", ["135"]),
                             ("task answer of 40 bytes", rs(1, 0, 4, 4, 0x80), s1(), "s2c", []), ("task answer cut", rs(1, 0, 4, 3, 0x80), s1(), "s2c", ["136"]), ("task answer with no data", rs(1, 0, 3, 0, 0x80), s1(), "s2c", []),
                             ("credit request of 16", b"\x81" + b"\0" * 15, s1(), "s2c", []), ("credit request of 15", b"\x81" + b"\0" * 14, s1(), "s2c", ["136"]), ("event of 36", b"\x82" + b"\0" * 35, s1(), "s2c", []),
                             ("event of 35", b"\x82" + b"\0" * 34, s1(), "s2c", ["136"]), ("logout of 8", b"\x80" + b"\0" * 7, s1(), "s2c", [])):
        run("SRP " + n, want, g("srp", m, c, d))
    rds = lambda ext, a=1, b=0: b"\0" * 20 + P(">HH", a, b) + b"\0" * 8 + ext.ljust(16, b"\0")
    for n, m, want in (("probe with paths", rds(b"\5\0\1"), ["162"]), ("answer with paths", rds(b"\5\0\1", 0, 1), ["162"]), ("ordinary ports", rds(b"\5\0\1", 7, 9), []), ("probe of 47 bytes", rds(b"\5\0\1")[:47], []),
                       ("paths after the end mark", rds(b"\0\5\0\1"), []), ("paths after a version", rds(b"\1\0\0\0\0\6"), ["162"]), ("paths in the last byte", rds(b"\2" + b"\0" * 12 + b"\0"), []), ("full list", rds(b"\2" + b"\0" * 12 + b"\5\0\1"), ["162"]),
                       ("list to its last byte", rds(b"\7" * 16), [])):
        run("RDS " + n, want, g("rds", m, conn("rds")))
    # NVMe over RDMA, in-capsule data
    inc = lambda off, ln, n=64: L(L(S.sq(1, n=ln, ty=1), 24, off, 8), 32, ln) + b"\0" * (n - 64)
    for n, m, want in (("data ends below the top", inc(2**64 - 9, 8), ["112"]), ("data ends at the top", inc(2**64 - 8, 8), ["111"]), ("data starts at one page", inc(4096, 8), []), ("data starts one past", inc(4097, 8), ["112"])):
        run("capsule " + n, want, g("nvme", m, conn("nvme")))
    for n, key, inv, want in (("own key", 7, 7, []), ("own key, swapped", 7, 0x07000000, []), ("other key", 7, 8, ["115"]), ("key never given", None, 7, ["115"])):
        c = conn("nvme")
        c.cid[S.CID] = cmd = R.Cmd(S.sq(2))
        cmd.key = key
        e = run("reply cancels " + n, want, g("nvme", b"\0" * 12 + S.CID + b"\0\0", c, "s2c", inv))
        check("edge: %s is described" % n, not want or ("none" in e.findings[0]["evidence"]["detail"]) == (key is None))
    # NVMe authentication messages
    neg = lambda h=1, d=1, n=80: (b"\0\0" + b"\0" * 8 + bytes([h, d]) + b"\0" * 80)[:n]
    rep = lambda hl, dh, n: (b"\1\2" + b"\0" * 4 + bytes([hl]) + b"\0" * 3 + P("<H", dh) + b"\0" * 400)[:n]
    snd = lambda d, tl=None, ty=1: (L(L(fab(5), 39, ty, 1), 44, len(d) if tl is None else tl), d)
    for n, (m, d), want in (("30 hashes and groups", snd(neg(30, 30)), []), ("31 hashes", snd(neg(31, 1)), ["323"]), ("31 groups", snd(neg(1, 31)), ["323"]), ("negotiate of 72", snd(neg(n=72)), []), ("negotiate of 71", snd(neg(n=71)), ["323"]),
                            ("negotiate of 11", snd(neg(n=11)), ["323"]), ("negotiate of 10", snd(neg(n=10)), ["323"]), ("negotiate cut in transit", snd(neg()[:11], 80), []), ("negotiate, contents elsewhere", snd(neg(31, 31), ty=0x5A), []), ("two bytes", snd(b"\0\xf0"), []),
                            ("length 1", snd(b"\0", 1), ["325"]), ("length 0", snd(b"", 0), []), ("one byte of many", snd(b"\0", 80), []), ("reply that fits", snd(rep(32, 0, 80)), []), ("reply one short", snd(rep(32, 0, 79)), ["321"]),
                            ("reply with its key", snd(rep(32, 256, 336)), []), ("reply with its key, one short", snd(rep(32, 256, 335)), ["321"]), ("reply of 12 bytes", snd(rep(0, 1, 12)), ["321"]), ("reply of 6 bytes", snd(rep(9, 0, 6)), ["321"]),
                            ("reply of 7 bytes", snd(rep(9, 0, 7)), ["321"]), ("second success", snd(b"\1\4" + b"\0" * 14), []), ("other family", snd(b"\2\2" + b"\0" * 14), [])):
        e = run("authentication " + n, want, nv(a(), m, d))
        if want and len(d) in (10, 11, 6, 7):
            w1 = {10: "0 hashes, 0 groups", 11: "1 hashes, 0 groups", 6: "a 0-byte hash", 7: "a 9-byte hash"}[len(d)]
            check("edge: %s is described" % n, w1 in e.findings[0]["evidence"]["detail"], e.findings[0]["evidence"])
    for n, k, gap, want in (("ten negotiations", 10, 1, ["326"]), ("nine negotiations", 9, 1, []), ("ten in exactly 60 s", 10, 60 / 9, ["326"]), ("ten in 61 s", 10, 61 / 9, [])):
        def many(e, c=a()):
            for x in range(k):
                q.t = 100 + round(x * gap, 9)
                e._nvme_cmd(q, c, R.Cmd(snd(neg())[0]), neg())
            q.t = 100.0
        run(n, want, many)
    # placement log
    for n, d, want in (("16-byte header", S.fdplog(1, 80, [64]), []), ("of 15", S.fdplog(1, 15, [64]), ["334"]), ("of 16, one promised", S.fdplog(1, 16, [64]), ["334"]), ("ends exactly", S.fdplog(2, 144, [64, 64]), []), ("second does not fit", S.fdplog(2, 143, [64, 64]), ["334"]),
                       ("entry of 63", S.fdplog(1, 200, [63]), ["334"]), ("entry one over", S.fdplog(1, 79, [64]), ["334"]), ("entry past the end", S.fdplog(1, 90, [75]), ["334"]), ("cut after an entry's size", S.fdplog(1, 200, [63])[:18], ["334"]), ("cut inside an entry's size", S.fdplog(1, 200, [63])[:17], [])):
        run("placement log " + n, want, lambda e, d=d: e._fdp(q, d))
    # sliding windows
    e = R.Engine()
    check("edge: window of 10 s", [e.burst("x", 1, t, 10, 2) for t in (0, 10)] == [False, True] and [e.burst("x", 2, t, 10, 2) for t in (0, 10.1)] == [False, False])
    w_ = w
    # RTRS, message by message
    grp = lambda: [{}, S.R.OrderedDict()]

    def path(**k):
        w = R.Path(2, grp())
        w.seen.update((0, 1))
        w.depth, w.chunk, w.bits = 8, 8192, 13
        for a_, v in k.items():
            setattr(w, a_, v)
        return w
    rq = lambda pay, imm, w=None, va=None, bits=27: lambda e: (setattr(q, "pay", pay), e._rtrs_request(q, conn("rtrs", path=w, bits=bits), w, imm, va))
    rd = lambda usr=b"", ul=None, ln=4096, sg=1, extra=b"": usr + P("<HHHH", 3, len(usr) if ul is None else ul, 1, sg) + (P("<QII", 0, 1, ln) * sg) + extra
    wq = lambda usr=b"", ul=None, ty=2: usr + P("<HH", ty, len(usr) if ul is None else ul)
    b0 = {"base": [1 << 20, 2 << 20], "per": 2}
    for n, fn, want in (("header at offset 0", rq(wq(), 0, path()), []), ("header at offset 0, 1 byte before it", rq(wq(ul=1), 0, path()), ["163"]),
                        ("second buffer, offset 0", rq(wq(ul=1), 1 << 13, path()), ["163"]), ("last byte of the buffer", rq(wq(ul=8191), 8191, path()), []),
                        ("read of one buffer", rq(rd(ln=8192), 0, path()), []), ("read of one over", rq(rd(ln=8193), 0, path()), ["164"]), ("read with no descriptor", rq(rd(sg=0), 0, path()), []),
                        ("read with two descriptors", rq(rd(ln=8193, sg=2), 0, path()), []), ("write with a read's size", rq(wq(b"\0" * 20), 99, path()), []), ("read, buffer size unknown", rq(rd(ln=1 << 30), 0, path(chunk=None)), []),
                        ("read, late, size bound", rq(rd(ln=8193), 0, bits=13), ["164"]), ("read, late, at the bound", rq(rd(ln=8192), 0, bits=13), []), ("unknown request", rq(wq(ul=1, ty=4), 0, path()), []),
                        ("exact place, buffer 1", rq(wq(ul=1) + b"x" * 9, 1 << 13, path(**b0), (1 << 20) + 8192), ["163"]), ("exact place, buffer 3", rq(b"abcd" + wq(ul=9) + b"x" * 9, 3 << 13 | 8, path(**b0), (2 << 20) + 8196), ["163"]),
                        ("exact place, buffer past the list", rq(wq(ul=1), 4 << 13, path(**b0), 5), ["163"]), ("exact place, outside this packet", rq(wq(ul=1), 0, path(**b0), (1 << 20) + 1), []),
                        ("exact place, one byte cut", rq(wq(ul=1)[:3], 0, path(**b0), 1 << 20), []), ("header of 3 bytes", rq(b"\2\0\1", 0, path()), []), ("read descriptor cut", rq(rd(ln=9999)[:23], 0, path(**b0), 1 << 20), [])):
        run("RTRS " + n, want, fn)
    opn = lambda name: P("<HHBB", 2, 0, 1, 0) + name.ljust(255, b"\0") + b"\0" * 3
    cls = lambda i, n=8: P("<HHI", 5, 0, i)[:n]
    seq = lambda *u, w=None: lambda e: [rq(wq(x), 4000, w or seq.w)(e) for x in u]
    for n, u, want in (("closed twice", (cls(3), cls(3)), ["166"]), ("two closed", (cls(3), cls(4)), []), ("closed, opened, closed", (cls(3), opn(b"a"), cls(3)), []), ("7-byte close", (cls(3, 7), cls(3, 7)), []),
                       ("two spellings", (opn(b"a/b"), opn(b"/a/./b/")), ["167"]), ("two devices", (opn(b"a/b"), opn(b"a/c")), []), ("spelling after a close", (opn(b"a"), cls(1), opn(b"./a")), []), ("name to its last byte", (opn(b"a" * 254 + b"b"), opn(b"a" * 254 + b"c")), [])):
        seq.w = path()
        run("RNBD " + n, want, seq(*u))
    w1, w2 = path(), path()
    w2.group = w1.group
    run("RNBD close repeated on another path", [], lambda e: (seq(cls(3), w=w1)(e), seq(cls(3), w=w2)(e)))
    run("RNBD closed twice, packets lost between", [], lambda e: (seq(cls(3), w=w1)(e), w1.forget(), seq(cls(3), w=w1)(e)))

    def info(w, m=b"\0" * 272, cid=0, answer=None, late=2.5, more=None):
        def go(e):
            c = conn("rtrs", path=w, cidn=cid)
            e._m_rtrs(q, c, "c2s", m, None)
            if answer:
                e._m_rtrs(q, c, "s2c", answer, None)
            if more is not None:
                w.seen.add(more)
            e.tick(q.t + late)
        return go
    irsp = lambda n=2, ln=16384: P("<HHI", 1, n, 0) + b"".join(P("<QII", (k + 1) << 20, 7, ln) for k in range(n))
    for n, a_, k, want in (("all connections open", (path(),), {}, []), ("one missing", (path(seen={0}),), {}, ["165"]), ("one missing, answered", (path(seen={0}),), {"answer": irsp()}, []),
                           ("one missing, seen later", (path(seen={0}),), {"more": 1}, []), ("one missing, too early", (path(seen={0}),), {"late": 1.9}, []), ("one missing, on another connection", (path(seen={0}),), {"cid": 1}, []),
                           ("another message", (path(seen={0}), b"\1" + b"\0" * 271), {}, []), ("7 bytes", (path(seen={0}), b"\0" * 7), {}, []), ("path unknown", (None,), {}, [])):
        run("RTRS session start, " + n, want, info(*a_, **k))
    for n, m, d, cid, want in (("answer", irsp(), "s2c", 0, (True, 2, [1 << 20, 2 << 20])), ("answer cut", irsp()[:-1], "s2c", 0, (True, 0, None)), ("answer from the client", irsp(), "c2s", 0, (False, 0, None)),
                               ("answer on another connection", irsp(), "s2c", 1, (False, 0, None)), ("answer with no buffers", irsp(0), "s2c", 0, (True, 0, None))):
        w = path()
        run("RTRS " + n, [], lambda e: e._m_rtrs(q, conn("rtrs", path=w, cidn=cid), d, m, None))
        check("edge: RTRS %s is understood" % n, (w.rsp, w.per, w.base) == want, (w.rsp, w.per, w.base))
    rp = lambda err=0, depth=8, io=4096, hd=4096, mg=b"\xbd\x1b": mg + P("<HHHIII", 0x200, err, depth, io, hd, 1) + b"\0" * 36
    for n, r, cid, want, svc, size in (("accepted", rp(), 0, ["006"], "rtrs", (8, 8192, 25)), ("refused", rp(err=5), 0, [], None, (0, None, 27)), ("other magic", rp(mg=b"\xbd\x1c"), 0, [], None, (0, None, 27)), ("19 bytes", rp()[:19], 0, [], None, (0, None, 27)),
                                       ("20 bytes", rp()[:20], 0, ["006"], "rtrs", (8, 8192, 25)), ("no queue", rp(depth=0), 0, ["006", "169"], "rtrs", (0, None, 27)), ("no queue, second connection", rp(depth=0), 1, ["006"], "rtrs", (0, None, 27)),
                                       ("queue of 512", rp(depth=512), 0, ["006"], "rtrs", (512, 8192, 19)), ("queue of 513", rp(depth=513), 0, ["006"], "rtrs", (513, 8192, 18)), ("odd buffer size", rp(io=4097), 0, ["006"], "rtrs", (8, None, 25)), ("small buffer", rp(io=0), 0, ["006"], "rtrs", (8, None, 25))):
        w, c = R.Path(2, grp()), conn("rtrs", rep=r, cidn=cid)
        c.path = w
        run("RTRS reply, " + n, want, lambda e: e._rtrs_rep(q, c))
        check("edge: RTRS reply, %s is understood" % n, (c.svc, (w.depth, w.chunk, w.bits)) == (svc, size), (c.svc, w.depth, w.chunk, w.bits))
    # RTRS packets: numbering, writes in pieces, answers
    def pkt(op, psn, imm=None, va=None, ln=0, pay=b""):
        x = bytes([op, 0, 255, 255]) + P(">II", 0x99, psn & 0xFFFFFF) + (P(">QII", va, 1, ln) if va is not None else b"") + (P(">I", imm) if imm is not None else b"") + pay
        z = R.parse_l3(S.wrap(S.first("j_nvme", 0x0A), x, "v4"), 1)[0]
        R.decode_roce(z, 2)
        z.t, z.via = 100.0, "RoCEv2"
        return z

    def imms(want, *pk, d="c2s", nxt=None, w=None, cid=0, name="", then=None, psn=None):
        e, w = R.Engine(verify=False), w or path(**b0)
        c = conn("rtrs", path=w, cidn=cid, psn=psn)
        fl = R.Flow(c, d)
        fl.next = nxt
        for z in pk:
            e._flow(z, fl)
        got = [f["code"][5:] for f in e.findings]
        check("edge: RTRS packets, " + name, got == want and (then is None or then(w, fl, e)), (got, e.stats))
    W = 0x0B
    ok1 = pkt(W, 5, 0, 1 << 20, 4, wq())
    imms([], ok1, name="ordinary")
    imms(["163"], pkt(W, 5, 0, 1 << 20, 4, wq(ul=1)), name="bad")
    imms([], pkt(W, 5, 1 << 28, 1 << 20, 4, wq(ul=1)), name="bad shape in a heartbeat")
    imms([], pkt(5, 5, 0, pay=wq(ul=1)), name="bad shape in a message")
    parts = lambda gap=0, first=5: (pkt(6, first, va=1 << 20, ln=2048 + 4, pay=b"d" * 1024), pkt(9, first + 2 + gap, 2048, pay=wq(ul=2049) + b"zz"))
    imms(["163"], *parts(), name="a write in pieces, header not last")
    imms([], *parts(1), name="a write in pieces, packets lost")
    imms(["163"], *parts(first=0xFFFFFF), name="a write in pieces, numbers wrap")
    imms([], parts()[1], name="a write whose start was lost")
    imms([], pkt(7, 6, pay=b"\2\0\1\0"), pkt(8, 7, pay=b"\2\0\1\0"), name="middle packets")
    c1, c2 = pkt(W, 5, 8, 1 << 20, 12, wq(cls(3))), pkt(W, 6, 8, 1 << 20, 12, wq(cls(3)))
    full = lambda w, fl, e: len(w.group[1]) == 1
    imms(["166"], c1, c2, name="closed twice")
    imms([], c1, c1, name="closed once, sent twice", then=full)
    imms([], c1, pkt(W, 7, 8, 1 << 20, 12, wq(cls(3))), name="closed twice, one packet lost between", then=full)
    imms(["166"], c1, pkt(4, 6, pay=b"\x09" * 8), pkt(W, 7, 8, 1 << 20, 12, wq(cls(3))), name="closed twice, a message between")
    empty = lambda w, fl, e: not w.group[1]
    imms([], c1, pkt(4, 7, pay=b"\x09" * 8), name="close, then a message after a loss", then=empty)
    imms([], c1, pkt(6, 6, va=1 << 20, ln=2052, pay=b"d" * 1024), name="close, then a write begins", then=full)
    imms([], c1, pkt(6, 6, va=1 << 20, ln=2052, pay=b"d" * 1024), pkt(6, 9, va=1 << 20, ln=2052, pay=b"d" * 1024), name="close, then a write is cut off", then=empty)
    imms([], c1, pkt(W, 6 + 0x7FFFFF, 8, 1 << 20, 12, wq(cls(3))), name="closed twice, just under half the range between", then=lambda w, fl, e: fl.done == 6 + 0x7FFFFF)
    imms([], c1, pkt(W, 6 + 0x800000, 8, 1 << 20, 12, wq(cls(3))), name="closed twice, half the range back", then=lambda w, fl, e: fl.done == 5)
    imms([], c1, pkt(6, 6 + 0x800000, va=1 << 20, ln=2052, pay=b"d" * 1024), name="close, then a write half the range back", then=lambda w, fl, e: full(w, fl, e) and fl.w is None)
    imms([], c1, pkt(6, 2, va=1 << 20, ln=2052, pay=b"d" * 1024), name="close, then an old write", then=lambda w, fl, e: full(w, fl, e) and fl.w is None)
    an = lambda op, k, ty=2, psn=5: pkt(op, psn, ty << 28 | k, *((1, 0) if op == W else ()))
    for n, z, want in (("last request", an(5, 7), []), ("one past", an(5, 8), ["168"]), ("one past, type 1", an(5, 8, 1), ["168"]), ("one past, by write", an(W, 8, 1), ["168"]), ("heartbeat", an(W, 8, 8), []), ("error number set", an(5, 0x7F << 19 | 7), []), ("type 3", an(5, 8, 3), [])):
        imms(want, z, d="s2c", name="answer, " + n)
    imms([], an(5, 8), d="s2c", w=path(depth=0), name="answer, queue unknown")
    hb = lambda **k: dict(d="s2c", nxt=5, psn=5, w=path(info=True), **k)
    imms(["169"], an(W, 0, 8), name="write before the session answer", **hb())
    imms([], an(W, 0, 8), name="write before it, another connection", **hb(cid=1))
    imms([], an(5, 0, 8), name="message before it", **hb())
    imms([], an(W, 0, 8, 6), name="write before it, a packet lost", **hb())
    imms([], an(W, 0, 8), d="s2c", w=path(info=True), name="write before it, numbering unknown")
    imms([], an(W, 0, 8), d="s2c", nxt=5, psn=5, name="write before the session starts")
    imms([], an(W, 0, 8), d="s2c", nxt=5, psn=5, w=path(info=True, rsp=True), name="write after the answer")
    went = lambda want: lambda w, fl, e: w.rsp is want
    for n, z, want in (("first part of the answer", pkt(0, 5, pay=b"\1\0" * 9), True), ("a later write", an(W, 0, 8, 6), True), ("a write in its place", an(W, 0, 8), False)):
        imms([] if want else ["169"], z, name="session went on, " + n, then=went(want), **hb())
    imms([], ok1, w=path(info=True), name="session went on, only the client talks", then=went(False))
    imms([], pkt(0, 5, pay=b"\1\0" * 9), d="s2c", w=path(), name="session went on, never asked", then=went(False))
    zc = pkt(W, 5, 0, 1 << 20, 4, wq(ul=1))
    zc.data = zc.data[:31]
    zs = pkt(9, 5, 0, pay=b"\0" * 9)
    zs.data = zs.data[:15]
    imms([], zs, name="short write cut before its immediate value", then=lambda w, fl, e: fl.done is None and not e.stats.get("unreadable"))
    imms([], zc, name="cut before the immediate value", then=lambda w, fl, e: fl.done is None and not e.stats.get("unreadable"))
    # joined late: the buffer size is bounded from ordinary disk requests
    io = lambda size, read=False, k=4: P("<HHIQII", k, 0, 0, 0, 0, size) + b"\0" * 8 + (P("<HHHHQII", 3, 32, 1, 1, 0, 1, size) if read else P("<HH", 2, 32))
    for n, m, imm, want in (("write", io(4096), 4096 + 32, 27), ("read", io(4096, True), 4096 + 32, 27), ("buffer 1 of 8192", io(4096), 1 << 13 | 4128, 13), ("buffer 1 of 4096", io(512), 1 << 12 | 544, None), ("message kind", io(512, k=2), 544, None),
                            ("empty", io(0), 32, None), ("answer", io(512), 1 << 28 | 544, None), ("offset elsewhere", io(512), 545, None), ("35 bytes", io(512)[1:], 544, None), ("read, sizes differ", io(512, True)[:-4] + P("<I", 513), 544, None), ("data in front", b"d" * 512 + io(512), 544, 27)):
        check("edge: buffer bound, " + n, R.rnbd_bits(m, imm) == want, R.rnbd_bits(m, imm))
    e = R.Engine(verify=False)
    for k in range(9):
        if k in (R.LATE - 1, R.LATE):
            check("edge: labelled after %d requests" % k, bool(e.stats.get("late_rtrs")) == (k == R.LATE), e.stats)
        e._roce(pkt(W, 5 + k, (k & 1) << 17 | 4128, 1, 4132, io(4096)))
    fl = list(e._flows.values())[0]
    check("edge: labelled, with its bound", e.stats.get("late_rtrs") == 1 and fl.conn.bits == 17 and fl.dir == "c2s" and not e.findings, (e.stats, fl.conn.bits))
    # SMC-R link messages
    g1, g2 = R.V4MAP + b"\x0a\1\1\1", R.V4MAP + b"\x0a\1\1\2"
    m1 = lambda m, d=None: lambda e: e._m_smc(q, conn("smc"), d, m, None)
    for n, m, want in (("9 keys in 44 bytes", S.delk(9), []), ("10 keys in 44 bytes", S.delk(10), ["191"]), ("10 keys in 48 bytes", S.delk(10, 10), []), ("43 bytes", S.delk(255)[:43], []), ("answer", S.delk(255, fl=0x80), []), ("answer, other flags", S.delk(255, fl=0x7F), ["191"]),
                       ("offer of 71 bytes", S.addl(9, 0)[:71], []), ("offer of 72 bytes, one key", S.addl(1, 0), ["191"]), ("offer with its key", S.addl(1, 1), []), ("refusal", S.addl(9, 0, fl=0x40), []), ("version 1 offer", b"\2" + S.addl(9, 0)[1:], [])):
        run("SMC " + n, want, m1(m))
    e = R.Engine()
    m1(S.addl(0, 0, qp=0x77))(e)
    m1(S.addl(0, 0, fl=0x40, qp=0x78))(e)
    m1(S.addl(0, 0, qp=1))(e)
    m1(b"\2" + S.addl(0, 0, qp=0x79)[1:44])(e)
    check("edge: SMC links offered are followed", sorted(k[1] for k in e._flows) == [0x77, 0x79], list(e._flows))
    # which queue pairs the handshake may label
    for n, svc, dreq, new, want in (("unknown", None, None, False, "smc"), ("known", "smc", None, False, "same"), ("known, first contact", "smc", None, True, "smc"), ("in use by NVMe", "nvme", None, True, "same"), ("closed by NVMe", "nvme", (1, 1), True, "smc")):
        e, c = R.Engine(), conn(svc, dreq=dreq)
        e._flows[(g1, 9)] = R.Flow(c, None)
        got = e._smc_link(g1, 9, "c2s", None, new)
        now = e._flows[(g1, 9)].conn
        check("edge: SMC label over a queue pair, " + n, (now is c and got is c) if want == "same" else now is not c and now.svc == "smc", now.svc)
    # SMC handshakes
    t1 = lambda m, a_=(g1, 5), b_=(g2, 6), sq_=7: lambda e: e._clc(q, a_, b_, sq_, m)
    pr, ac = S._prop(S.clcs()[0][0][2], {}), S.clcs()[0][1][2]
    for n, m, want in (("8 bytes, too long", S.be(pr, 5, 653, 2)[:8], ["195"]), ("7 bytes", S.be(pr, 5, 653, 2)[:7], []), ("kind 0", S.be(S.be(pr, 5, 653, 2), 4, 0, 1), []), ("kind 5", S.be(S.be(pr, 5, 653, 2), 4, 5, 1), []), ("kind 4, too long", S.be(S.be(pr, 5, 653, 2), 4, 4, 1), ["195"]),
                       ("version 0", S.be(S.be(pr, 5, 653, 2), 7, 0x0F, 1), []), ("39 bytes", S.be(pr, 38, 41, 2)[:39], []), ("40 bytes", S.be(pr, 38, 41, 2)[:40], ["192"]), ("prefix count, last byte cut", S.prop1(9)[:47], []), ("prefix count, last byte", S.prop1(9)[:48], ["192"]),
                       ("extension offset, 51 bytes", S.be(pr, 50, 999, 2)[:51], []), ("extension offset, 52 bytes", S.be(pr, 50, 999, 2)[:52], ["193"]), ("no extension", S.be(S.be(pr, 50, 0, 2), 52, 0xFFFF, 2), []), ("version 1 with version 2 fields", S.be(S.be(pr, 50, 999, 2), 7, 0x1E, 1), []),
                       ("extension of 7 bytes", S.be(pr, 80, 99, 1)[:87], []), ("extension of 8 bytes", S.be(pr, 80, 99, 1)[:88], ["193"]), ("first version 2 value", S.be(S.be(pr, 80, 99, 1), 7, 0x20, 1), ["193"]), ("SMC-R only, device IDs", S.be(pr, 81, 99, 1)[:7] + b"\x22" + S.be(pr, 81, 99, 1)[8:], [])):
        run("SMC handshake, " + n, want, t1(m))
    e = R.Engine()
    t1(pr)(e)
    t1(ac, (g2, 6), (g1, 5))(e)
    t1(S.be(ac, 4, 3, 1))(e)
    k = (ac[16:32], R.U32(ac, 37)[0] & 0xFFFFFF)
    check("edge: SMC links from a handshake", list(e._flows) == [k] and e._flows[k].dir == "s2c" and e._flows[k].conn.svc == "smc", e._flows)
    c_ = R.Engine()
    t1(pr)(c_)
    t1(ac[:41], (g2, 6), (g1, 5))(c_)
    t1(S.be(S.be(ac, 4, 3, 1), 37, 0x1100FF02, 4))(c_)
    fs = list(c_._flows.values())
    check("edge: both ends of an SMC link share a connection", len(fs) == 2 and fs[0].conn is fs[1].conn and [f_.dir for f_ in fs] == ["c2s", "s2c"], c_._flows)
    e = R.Engine()
    e._smc_link(g1, 2, None)
    e._smc_link(g1, 1, None)
    check("edge: management queue is never labelled", list(e._flows) == [(g1, 2)], e._flows)
    for n, m in (("SMC-D", R.CLC_D + ac[4:]), ("cut", ac[:40])):
        e = run("SMC accept, " + n, [], t1(m, (g2, 6), (g1, 5)))
        check("edge: SMC accept, %s labels nothing" % n, not e._flows)
    e = R.Engine()
    t1(pr)(e)
    ak = R.U32(q.raw, q.l4 + 8)[0]
    for n, sq_, bits, want in (("first bytes", ak, 2, ["196"]), ("first bytes, plain", ak, 1, []), ("later bytes", ak + 1, 2, [])):
        run("SMC refusal, " + n, want, t1(S.decl(bits), (g2, 6), (g1, 5), sq_), e=e)
    w = w_
    # RoCE message numbering
    def stream(*pk):
        e = R.Engine(verify=False)
        for x in pk:
            e.process(S.wrap(w, bytes([x[0], 0, 255, 255]) + P(">II", 0x99, x[1] & 0xFFFFFF) + (x[2] if len(x) > 2 else b"\0" * 8), "v4"), 1.0)
        return e, list(e._flows.values())[0]
    for n, pk, nxt, gaps in (("in order", ((4, 5), (4, 6)), 7, None), ("one missing", ((4, 5), (4, 7)), 8, 1), ("repeated", ((4, 5), (4, 5)), 6, None), ("half the range back", ((4, 5), (4, 6 + 0x800000)), 6, None),
                             ("just under half ahead", ((4, 5), (4, 6 + 0x7FFFFF)), 6 + 0x800000 & 0xFFFFFF, 1), ("a write takes its packets", ((4, 5), (0x0A, 6, P(">QII", 0, 1, 3000) + b"\0" * 8)), 9, None),
                             ("an atomic write takes one", ((4, 5), (0x1D, 6, P(">QII", 0, 1, 8) + b"\0" * 8)), 7, None)):
        e, fl = stream(*pk)
        check("edge: numbering " + n, fl.next == nxt and e.stats.get("roce_gaps") == gaps, (fl.next, e.stats))
    e, fl = stream((0, 5, b"a" * 1024), (1, 6, b"b" * 1024))
    check("edge: message pieces are joined", bytes(fl.buf) == b"a" * 1024 + b"b" * 1024)
    big1 = [(0, 5, b"a" * 1024)] + [(1, 5 + k, b"b" * 1024) for k in range(1, 70)]
    check("edge: a long message stops growing", len(stream(*big1)[1].buf) == R.MAX_MSG)
    # TCP: repeats, overlaps, odd segments and late starts change nothing
    V6 = "46"
    for name, tab_ in (("22998 for a read", S.T), ("23112 offset", S.T), ("38264 repeated", S.T), ("48686 data digest", S.T), ("64268", S.I), ("23242 opcode", S.I), ("50136", S.I)):
        code, _, fn = tab_[name]
        for m in V6:
            fr = S.tcp(fn(), m)
            twice = [x for t, f in fr for x in ((t, f), (t, f))]
            again = [x for k, (t, f) in enumerate(fr) for x in ([(t, f)] + ([(t, fr[k - 3][1])] if k > 3 else []))]
            for n, x in (("every packet twice", twice), ("old packets again", again)):
                e = play(x)
                check("edge: %s, %s v%s" % (name, n, m), codes(e) == [code] and not e.stats.get("tcp_gaps"), (codes(e), e.stats))
    A6, B6 = S.to4(b"\0" * 15 + b"\x09"), S.to4(b"\0" * 15 + b"\x01")
    ic, wrd = S.con("io").ev[0][2], S.con("io")
    def segs(port, *x, syn=True, sp=5000):
        e = R.Engine()
        if syn:
            e.process(S.tcpseg(A6, B6, sp, port, 99, 0, 2, b""), 1.0)
            e.process(S.tcpseg(B6, A6, port, sp, 499, 100, 0x12, b""), 1.0)
        for k, (seq, fl, pay) in enumerate(x):
            e.process(S.tcpseg(A6, B6, sp, port, seq, 500, fl, pay), 1.1 + k * .01)
        return e, next(iter(e._tcp.values()), None)
    e, t = segs(4420, (100, 0x18, ic[:60]), (100, 0x18, ic), (160, 0x18, ic[60:128]))
    check("edge: overlapping segments", t.mode == "nvme" and t.ic and not t.c2s.buf and t.c2s.next == 228 and t.c2s.maxseg == 68, (t.mode, t.c2s.next, t.c2s.maxseg))
    e, t = segs(4420, (100, 0x18, ic), (228, 0x11, b""), (228, 0x11, b""))
    check("edge: repeated close", t.closed and t.c2s.next == 229, t.c2s.next)
    e, t = segs(4420, (100, 0x18, ic), (100, 0x19, ic))
    check("edge: old data with a close", t.closed)
    e, t = segs(4420, (100, 0x18, ic), (100, 0x19, ic[:50]))
    check("edge: older data with a close is a repeat", not t.closed)
    e, t = segs(4420, (99, 2, b""), (100, 0x18, ic), (99, 2, b""))
    check("edge: repeated opening", t.ic and len(e._tcp) == 1)
    e, t = segs(4420, (100, 0x18, ic), (7000, 2, b""))
    check("edge: port used again", not t.ic and t.c2s.next == 7001)
    for n, port, x, syn, want in (("port not watched", 9999, ((100, 0x18, b"x" * 40),), True, 0), ("bare acknowledgement", 4420, ((100, 0x10, b""),), False, 0), ("data before an opening", 4420, ((100, 0x18, b"x" * 40),), False, 1),
                                  ("iWARP on any port", 9999, ((100, 0x18, S.mpa(True, b"\0" * 32)),), False, 1), ("other data on any port", 9999, ((100, 0x18, b"x" * 40),), False, 0)):
        e, t = segs(port, *x, syn=syn)
        check("edge: " + n, len(e._tcp) == want and (port == 9999 and want == 1) == (port in e.mpa_ports), (len(e._tcp), e.mpa_ports))
    e, t = segs(9999, (100, 0x18, S.mpa(True, b"\0" * 32)), syn=False)
    e.process(S.tcpseg(A6, B6, 5001, 9999, 99, 0, 2, b""), 2.0)
    check("edge: a learned port is watched from then on", len(e._tcp) == 2)
    e = R.Engine()
    e.process(S.tcpseg(B6, A6, 4420, 5000, 1, 0, 0x18, b"x" * 40), 1.0)
    t = next(iter(e._tcp.values()))
    check("edge: server side known by its port", t.srv[1] == 4420 and not t.conn.clean and t.conn.late)
    f1 = S.tcpseg(A6, B6, 5000, 4420, 100, 0, 0x18, b"")
    for n, x in (("header cut", f1[:14 + 20 + 19]), ("20-byte header", f1[:14 + 20 + 12] + b"\x40" + f1[14 + 20 + 13:]), ("length field too small", f1[:14 + 20 + 12] + b"\x10" + f1[14 + 20 + 13:]), ("header longer than the packet", f1[:14 + 20 + 12] + b"\xf0" + f1[14 + 20 + 13:])):
        e = play([(1.0, x)])
        check("edge: TCP " + n, not e._tcp and not e.stats.get("unreadable"), e.stats)
    f2 = S.tcpseg(A6, B6, 5000, 4420, 100, 0, 2, b"")
    f2 = f2[:14 + 2] + P(">H", 40) + f2[14 + 4:14 + 20 + 12] + b"\x50" + f2[14 + 20 + 13:14 + 40]
    check("edge: TCP opening with the shortest header", len(play([(1.0, f2)])._tcp) == 1)
    check("edge: TCP opening, header cut", not play([(1.0, f2[:-1])])._tcp)
    # iWARP frames
    ctl = (H, S.mpa(True, b"\0" * 32)), (False, S.mpa(False))
    sv = lambda *x: tuple((H, y) for y in x)
    hdr3 = P(">IIII", 0, 0, 1, 0)
    cmdm = bytes(S.sq(0, S.CID))
    def iw(*x, port=None):
        e = play(S.tcp([S.Con(C.cli, C.srv, port or C.port, [(1 + k * 1e-3, h, y, {}) for k, (h, y) in enumerate(ctl + x)])]))
        return e
    for n, x, want, msgs in (("whole message", sv(S.fpdu(3, hdr3, cmdm)), [], 1), ("message in two frames", sv(S.fpdu(3, hdr3, cmdm[:32], False), S.fpdu(3, P(">IIII", 0, 0, 1, 32), cmdm[32:])), [], 1),
                             ("second frame at the wrong place", sv(S.fpdu(3, hdr3, cmdm[:32], False), S.fpdu(3, P(">IIII", 0, 0, 1, 31), cmdm[32:])), [], None), ("second frame alone", sv(S.fpdu(3, P(">IIII", 0, 0, 1, 32), cmdm[32:])), [], None),
                             ("empty message", sv(S.fpdu(3, hdr3)), [], None), ("shortest valid length", sv(S.fpdu(3, hdr3, ln=18)), [], None), ("one byte shorter", sv(S.fpdu(3, hdr3, ln=17)), ["RDMA-171"], None)):
        e = iw(*x)
        check("edge: iWARP " + n, codes(e) == want and (msgs is None or e.stats.get("msg_nvme") == msgs), (codes(e), e.stats))


def run(verbose=False, fast=False, part=None):
    """fast: one wrapping per address family, for the bite test."""
    ok, bad = 0, []
    roce, tcp = (ROCE[:2], TCP[:2]) if fast else (ROCE, TCP)
    filts = (False,) if fast else (False, True)

    def check(name, cond, info=""):
        nonlocal ok
        if cond:
            ok += 1
            if verbose:
                print("ok  ", name)
        else:
            bad.append((name, info))
            print("FAIL", name, info)
            if fast:
                sys.exit(1)
    hitcodes = set()
    # FCoE: samples and legal look-alikes, untagged and with one or two tags
    for vids in ((), (1002,)) if fast else ((), (1002,), (100, 1002)):
        for name, (code, _) in S.F.items():
            fr = S.fcoe(name, vids)
            for filt in filts:
                got = codes(play(fr, filt))
                check("FCoE: %s %s%s" % (name, vids, " filtered" if filt else ""), got == ([code] if code else []), got)
            hitcodes.add(code)
            for t, f in fr:                                                  # any truncation must be survivable
                e = play([(t, f[:k]) for k in range(12, len(f), 3)])
                check("FCoE truncated: " + name, not e.stats.get("unreadable"), e.stats)
        for f in ("f_fcoe", "f_fabric"):
            for filt in filts:
                fr = S.fclean(f, vids)
                e = play(fr, filt)
                check("clean %s %s" % (f, vids), not codes(e) and e.stats["fcoe"] > 25, (codes(e), e.stats))
                check("FC checksums %s" % f, filt or all(fc_ok(x) for _, x in fr if x[12 + 4 * len(vids):][:2] == b"\x89\x06"))
    # two fabrics on two VLANs of one trunk are normal; on one VLAN they are not
    two = [(t, S.tagf(S.adv(m, *n), (v,))) for t in range(0, 40, 8) for m, n, v in
           ((S.SWITCH, (), 1002), (S.EVIL, (b"\x20\1" + b"\x77" * 6, b"\x20\1" + b"\x88" * 6), 1003))]
    check("two fabrics on two VLANs", not codes(play(two)))
    t, f = S.F["address not granted"][1][0]
    got = play([(t, f[:-8] + bytes([f[-8] ^ 1]) + f[-7:])]).findings
    check("bad FC checksum is labelled", [x["confidence"] for x in got] == ["bad-checksum"] and got[0]["src"] == "0e:fc:00:64:00:20", got)
    f = S.cmd()
    check("cut frame has no checksum verdict", fc_ok(f) is True and all(fc_ok(f[:k]) is None for k in range(40, len(f))))
    # the outer tag, handed over separately by the kernel, goes back in place
    import struct as st
    aux = lambda s, tci, tpid: [(263, 8, st.pack("IIIHHHH", s, 0, 0, 0, 0, tci, tpid))]
    f = S.adv()
    check("retag", R.retag(f, aux(0x51, 1002, 0x8100)) == S.tagf(f, (1002,)) and R.retag(f, aux(1, 0, 0)) == f and R.retag(f, []) == f)
    if part == "fcoe":
        print("rdmawatch self-test (FCoE part): %d/%d passed" % (ok, ok + len(bad)))
        return 1 if bad else 0
    edges(check)
    def sessions():
        """RTRS and SMC-R sessions, each rule with its just-under-the-line twins."""
        for name, (code, mk) in S.Z.items():
            for mode, tags in roce + [("v1", 0)]:
                fr = mk(mode, tags)
                for filt in filts:
                    got = codes(play(fr, filt))
                    check("%s %s+%d%s" % (name, mode, tags, " filtered" if filt else ""), got == ([code] if code else []), got)
            hitcodes.add(code)
        for f in ("x_rtrs", "x_rtrs2"):
            e = play(S.roce(f))
            n = sum(1 for p in S.rec(f).pk.values() if S.C2S(p) and p.op in (9, 0x0B) and p.pay)
            check("every request in %s is read" % f, not codes(e) and e.stats["rtrs_requests"] == n > 40, (n, e.stats))
        e = play(S.roce("x_clc"))
        check("clean SMC handshakes", not e.findings and e.stats["smc_handshake"] == len(S.roce("x_clc")) and len(e._flows) == 2, (e.findings, e.stats))
    if part == "sessions":
        sessions()
        print("rdmawatch self-test (RTRS and SMC-R part): %d/%d passed" % (ok, ok + len(bad)))
        return 1 if bad else 0
    # 1. RoCE samples, in each wrapping, whole and through the capture filter
    for name, (code, f, layer, _) in S.CASES.items():
        for mode, tags in roce + ([("v1", 0)] if layer == "svc" else []):
            if layer == "xport6" and mode != "v6":
                continue
            fr = S.build(name, mode, tags)[0]
            for filt in filts:
                got = codes(play(fr, filt))
                check("%s %s+%d%s" % (name, mode, tags, " filtered" if filt else ""), got == [code], got)
        hitcodes.add(code)
    for name, (_, f, layer, _) in S.L.items():
        for mode, tags in roce + ([("v1", 0)] if layer == "svc" else []):
            for filt in filts:
                got = codes(play(S.build(name, mode, tags)[0], filt))
                check("legal: %s %s+%d%s" % (name, mode, tags, " filtered" if filt else ""), not got, got)
        if layer == "svc":
            for mode in "46":
                got = codes(play(S.iwarp(S.build(name, "v" + mode)[0], mode)))
                check("legal: %s iWARP %s" % (name, mode), not got, got)
    # 2. the same service samples over iWARP
    for name, (code, f, layer, _) in S.CASES.items():
        if not S.iwarp_ok(name):
            continue
        for mode, tags in TCP[:2]:
            fr = S.iwarp(S.build(name, "v" + mode)[0], mode, tags)
            got = [c for c in codes(play(fr)) if c != "RDMA-178"]
            check("%s iWARP %s" % (name, mode), got == [code], got)
    # 3. iWARP and NVMe over TCP samples
    for table in (S.I, S.T):
        for name, (code, also, fn) in table.items():
            for mode, tags in tcp:
                fr = S.tcp(fn(), mode, tags)
                for filt in filts:
                    got = codes(play(fr, filt))
                    check("%s %s+%d%s" % (name, mode, tags, " filtered" if filt else ""), got == [code], got)
            hitcodes.add(code)
    # 4. abuse, with its just-under-the-line twins
    for mode, tags in roce + [("v1", 0)]:
        for name, (code, fr) in S.abuse(mode, tags).items():
            got = codes(play(fr))
            check("%s %s+%d" % (name, mode, tags), got == ([code] if code else []), got)
            hitcodes.add(code)
    for name, fn in S.N.items():
        for mode, tags in tcp:
            got = codes(play(S.tcp(fn(), mode, tags)))
            check("legal: %s %s+%d" % (name, mode, tags), not got, got)
    sessions()
    # iWARP with MPA markers: the same messages come out
    for f in ("w_nvme", "w_nfs"):
        c = S.streams(f)[-1]
        a, b = play(S.tcp([c], "6")), play(S.tcp([S.marked(c)], "6"))
        check("markers " + f, a.stats == b.stats and a.stats and not codes(b), (a.stats, b.stats))
    # RoCE edge values, one packet each
    P, w = S.P, S.first("j_nvme", 0x0A)
    hdr = lambda op, qp=0x11, pad=0: bytes([op, pad << 4, 255, 255]) + P(">II", qp, 5)
    reth = lambda va, ln: P(">QII", va, 1, ln)
    ate = lambda va: P(">QIQQ", va, 1, 1, 1)
    edge = [("opcode %#x" % o, hdr(o) + b"\0" * 60, "RDMA-103" if u else None) for o, u in
            ((0x3F, 1), (0x9F, 1), (0xA0, 0), (0xB7, 0), (0xB8, 1), (0xBF, 1), (0xC0, 0), (0xFF, 0), (0x81, 0))]
    edge += [("opcode %#x multicast" % o, hdr(o, 0xFFFFFF) + b"\0" * 60, None if o == 0x81 else "RDMA-103") for o in (0xA0, 0xC0, 0x81)]
    edge += [("atomic write exact", hdr(0x1D) + reth(4096, 8) + b"\0" * 8, None),
             ("atomic write, wrong length field", hdr(0x1D) + reth(4096, 16) + b"\0" * 8, "RDMA-105"),
             ("atomic write, wrong payload", hdr(0x1D) + reth(4096, 8) + b"\0" * 16, "RDMA-105"),
             ("atomic at the top", hdr(0x13) + ate((1 << 64) - 8), "RDMA-101"), ("atomic below the top", hdr(0x13) + ate((1 << 64) - 9), None),
             ("write at the top", hdr(0x0A) + reth((1 << 64) - 8, 8) + b"\0" * 8, "RDMA-101"), ("write below the top", hdr(0x0A) + reth((1 << 64) - 9, 8) + b"\0" * 8, None),
             ("header only", hdr(0x04), None), ("write, header only", hdr(0x0A) + reth(4096, 0), None),
             ("datagram to another queue", hdr(0x64, 0x55) + b"\0" * 8 + b"\x01\x07" + b"\0" * 262, None),
             ("send to the management queue", hdr(0x04, 1) + b"\0" * 256, None)]
    for mode in ("v4", "v6", "v1"):
        for name, data, code in edge:
            e = play([(1.0, S.wrap(w, data, mode))])
            want = [code] if code and mode != "v1" else []
            check("edge: %s %s" % (name, mode), codes(e) == want and not e.stats.get("unreadable"), (codes(e), e.stats))
            flow = data[0] in R.SENDS and data[4:8] != P(">I", 1)
            check("edge flow: %s %s" % (name, mode), bool(e._flows) == flow, len(e._flows))
        got = codes(play([(1.0, S.wrap(w, b"\0" * 4, mode))]))
        check("4-byte datagram " + mode, got == (["RDMA-104"] if mode == "v6" else []), got)
        fr1 = S.wrap(w, hdr(0x0A) + reth((1 << 64) - 8, 8) + b"\0" * 8, mode)
        cutf = play([(1.0, fr1[:len(fr1) - 4 - 8 - (16 - 16)])])                # captured exactly to the end of its headers
        check("captured to the header's end " + mode, codes(cutf) == ([] if mode == "v1" else ["RDMA-101"]), codes(cutf))
        # responses never move a flow's numbering
        for op in (0x0D, 0x12):
            e = R.Engine(verify=False)
            for d in (hdr(4) + b"\0" * 64, bytes([op]) + hdr(4)[1:8] + P(">I", 900) + b"\0" * (4 if op == 0x0D else 12)):
                e.process(S.wrap(w, d, mode), 1.0)
            check("response %#x %s" % (op, mode), [f.next for f in e._flows.values()] == [6] and not e.stats.get("roce_gaps"), e.stats)
    # after a disconnect request, only its sender counts: the other side may still have data in flight
    fr = S.abuse("v4")["forged disconnect"][1]
    r = S.record(fr)
    k = next(q for q in r.cms if R.U16(q.pay, 16)[0] == 0x15)
    one = [x for i, x in enumerate(fr, 1) if i <= k.n or i not in r.pk or r.pk[i].src != k.src]
    check("peer data after a disconnect", not codes(play(one)), codes(play(one)))
    # captures cut short by a snap length: headers are judged, missing payload is not
    for f, (kind, _) in S.fixtures().items():
        fr = S.rewrap(f, "v4") if kind == 0 else S.tcp(S.streams(f)[-1:], "4")
        for snap in (128, 256) if not fast else (160,):
            got = codes(play([(t, x[:snap]) for t, x in fr]))
            check("snap length %d %s" % (snap, f), not got, got)
    # what the server's accept says
    e, c = R.Engine(), R.Conn()
    q = R.parse_l3(S.wrap(w, hdr(4), "v4"), 1)[0]
    q.t, q.via, q.short = 1.0, "TCP", False
    for svc, rep, inline in (("nfs", b"\xf6\xab\x0e\x18\1\0\x07\0", 8192), ("nfs", b"\xf6\xab\x0e\x18\1\0", None), ("nfs", b"\0" * 8, None), ("iser", b"\xf6\xab\x0e\x18\1\0\x07\0", None)):
        c.svc, c.rep, c.inline = svc, rep, None
        e._accepted(q, c)
        check("inline limit %s %d" % (svc, len(rep)), c.inline == inline, c.inline)
    for port, o in ((18634, 8), (16385, 32)):
        for ver, code in ((b"\3\0", ["RDMA-161"]), (b"\3\1", []), (b"\4\1", []), (b"\3", []), (b"\0\0", [])):
            e, c.svc, c.port, c.rep = R.Engine(), "rds", port, b"\x0a" * o + ver
            e._accepted(q, c)
            check("RDS reply version %s %d" % (ver, port), codes(e) == code, codes(e))
    c.svc, c.rep, e = "iser", b"\x0a" * 8 + b"\3\0", R.Engine()
    e._accepted(q, c)
    check("only RDS replies have a version", not codes(e))
    # 5. real traffic: no CVE or abuse finding, in any wrapping
    seen = set()
    for f, (kind, _) in S.fixtures().items():
        if kind == 0:
            for mode, tags in roce + [("v1", 0)]:
                e = play(S.rewrap(f, mode, tags))
                check("clean %s %s+%d" % (f, mode, tags), not codes(e), codes(e))
                seen |= {x["code"] for x in e.findings}
            for mode in "46":
                e = play(S.iwarp(S.rewrap(f, "v" + mode), mode))
                check("clean %s iWARP %s" % (f, mode), not [c for c in codes(e) if c != "RDMA-178"], codes(e))
        else:
            for mode, tags in tcp:
                for mss in (1448,) if fast else (1448, 536, 8948):
                    e = play(S.tcp(S.streams(f), mode, tags, mss))
                    check("clean %s %s+%d mss %d" % (f, mode, tags, mss), not codes(e), codes(e))
                    seen |= {x["code"] for x in e.findings}
    hitcodes |= seen
    # 6. registry and plumbing
    check("every code has a sample", hitcodes - {None} == set(R.REGISTRY), set(R.REGISTRY) ^ (hitcodes - {None}))
    cves = {c for v in R.REGISTRY.values() for c in v[2].split()}
    check("every CVE has fixed versions", cves == set(R.FIXED), cves ^ set(R.FIXED))
    check("severities", all(v[0] in ("LOW", "MEDIUM", "HIGH", "CRITICAL") for v in R.REGISTRY.values()))
    check("CRC32C vector", R.crc32c(b"123456789") == 0xE3069283)
    # cooldown, and repeat after it
    fr = S.build("46133", "v4")[0]
    e = R.Engine()
    for k in range(3):
        for t, f in fr:
            e.process(f, t + k * 30)
    check("cooldown", codes(e) == ["RDMA-103"] * 2 or codes(e) == ["RDMA-103"], codes(e))
    # broken checksum is reported as such
    t, f = [x for x in fr][next(i for i, x in enumerate(fr) if codes(play([x])))]
    e = play([(t, f[:-1] + bytes([f[-1] ^ 1]))])
    check("bad checksum is labelled", e.findings and e.findings[0]["confidence"] == "bad-checksum")
    # garbage and truncation never raise
    e, n = R.Engine(), 0
    for name in ("99858", "89533", "53176"):
        for t, f in S.build(name, "v6", 1)[0][:60]:
            for cut in (0, 1, 13, 17, 40, 60, 75, 90, 120, len(f) - 1):
                e.process(f[:cut], t)
                n += 1
    for t, f in S.tcp(S.T["64319"][2](), "6", 2)[:60]:
        for cut in range(0, len(f), 9):
            e.process(f[:cut], t)
    check("truncated frames", True)
    # a flood of new connections must not push out a busy one, and buffered data stays capped
    e = R.Engine(max_conns=100, max_buffer=50000)
    fr2 = S.tcp(S.T["89481"][2](), "4")
    for i, (t, f) in enumerate(fr2):
        for k in range(20):
            e.process(S.tcpseg(S.to4(b"\0" * 15 + b"\x09"), S.to4(b"\0" * 15 + b"\x01"), 1024 + (i * 20 + k) % 60000, 4420, 1, 0, 2, b""), t)
        e.process(f, t)
    check("busy connection survives a flood", codes(e) == ["RDMA-311"], codes(e))
    for k in range(400):
        a, b = S.to4(b"\0" * 15 + b"\x09"), S.to4(b"\0" * 15 + b"\x01")
        e.process(S.tcpseg(a, b, 2000 + k, 4420, 1, 0, 2, b""), t + 1 + k * .05)
        e.process(S.tcpseg(a, b, 2000 + k, 4420, 2, 0, 0x10, S.con("io").ev[0][2]), t + 1 + k * .05)
        e.process(S.tcpseg(a, b, 2000 + k, 4420, 130, 0, 0x10, S.pdu(4, S.sq(1, n=60000, ty=1), b"A" * 1400, plen=60072)), t + 1 + k * .05)
    held = sum(len(x.c2s.buf) for x in e._tcp.values())
    check("buffered data is capped", 0 < held <= 50000 + 50 * 1500 and e.stats.get("evicted"), (held, e.stats))
    # capture formats
    p = os.path.join(tempfile.mkdtemp(), "x.pcap")
    S.write(p, fr)
    check("pcap round trip", codes(play([(t, f) for t, lt, f in R.read_pcap(p)])) == ["RDMA-103"])
    # passive: nothing in the module can transmit
    src = open(R.__file__).read()
    names = {n.attr for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Attribute)} | \
            {a.name for n in ast.walk(ast.parse(src)) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    check("receive only", not names & {"send", "sendto", "sendall", "sendmsg", "sendfile", "connect_ex", "scapy", "ctypes", "subprocess"},
          names & {"send", "sendto", "sendall", "sendmsg"})
    print("rdmawatch self-test: %d/%d passed" % (ok, ok + len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(run("-v" in sys.argv, "--fast" in sys.argv, "fcoe" if "--fcoe" in sys.argv else "sessions" if "--sessions" in sys.argv else None))
