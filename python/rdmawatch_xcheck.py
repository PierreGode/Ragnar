"""Cross-check: rdmawatch's reading of iWARP, NVMe/TCP and RoCE traffic against tshark's, field by field."""
import os, struct, subprocess, sys, tempfile, collections
import rdmawatch as R, rdmawatch_samples as S
class Tap(R.Engine):
    def __init__(s): super().__init__(); s.seen=[]
    def _eat(s,side,total): s.seen.append((s.mode,bytes(side.buf[:48]),total)); super()._eat(side,total)
    def _nvme_pdus(s,t,side,h): s.mode='nvme'; super()._nvme_pdus(t,side,h)
    def _fpdus(s,t,side,h,n): s.mode='fpdu'; super()._fpdus(t,side,h,n)
    def _mpa(s,t,side,h): s.mode='mpa'; super()._mpa(t,side,h)
def ts(path,filt,fields,*opt):
    r=subprocess.run(['tshark','-r',path,*opt,'-Y',filt,'-T','fields','-E','aggregator=;']+[x for f in fields for x in ('-e',f)],capture_output=True,text=True)
    return [l.split('\t') for l in r.stdout.splitlines()]
def col(rows,i): return [int(v,0) for r in rows if len(r)>i and r[i] for v in r[i].split(';')]
def mine(path):
    e=Tap(); last=0
    for t,l,f in R.read_pcap(path): e.process(f,t,l); last=t
    e.finish(last); return e
C=collections.Counter
bad=0; total=0
def same(name,a,b):
    global bad,total
    part=name.find('markers')>0                                   # tshark loses frames whose marker comes first (it reads the marker as a zero length)
    if part: b=[v for v in b if v or 'length' not in name]
    total+=1; ok=not C(b)-C(a) and len(b)>len(a)//2 if part else C(a)==C(b); bad+=not ok
    print('%-4s %-46s %d values%s'%('ok' if ok else 'DIFF',name,len(a),', all %d that tshark could read agree'%len(b) if ok and part else '' if ok else ' tshark %d, only here %s, only tshark %s'%(len(b),list((C(a)-C(b)).items())[:4],list((C(b)-C(a)).items())[:4])))
def nvme(name,path):
    s=[x for x in mine(path).seen if x[0]=='nvme']; o=('-d','tcp.port==4420,nvme-tcp')
    g=lambda f,flt='nvme-tcp': col(ts(path,flt,[f],*o),0)
    same(name+' PDU type',[x[1][0] for x in s],g('nvme-tcp.type')); same(name+' PDU length',[x[2] for x in s],g('nvme-tcp.plen'))
    same(name+' flags',[x[1][1] for x in s],g('nvme-tcp.flags')); same(name+' header length',[x[1][2] for x in s],g('nvme-tcp.hlen'))
    same(name+' data offset',[struct.unpack('<I',x[1][12:16])[0] for x in s if x[1][0] in (6,7)],g('nvme-tcp.data.offset'))
    same(name+' data length',[struct.unpack('<I',x[1][16:20])[0] for x in s if x[1][0] in (6,7)],g('nvme-tcp.data.length'))
    same(name+' R2T offset',[struct.unpack('<I',x[1][12:16])[0] for x in s if x[1][0]==9],g('nvme-tcp.r2t.offset')); same(name+' R2T length',[struct.unpack('<I',x[1][16:20])[0] for x in s if x[1][0]==9],g('nvme-tcp.r2t.length'))
def iwarp(name,path):
    s=[x for x in mine(path).seen if x[0]=='fpdu']; o=('--disable-protocol','nvme-tcp','-o','tcp.try_heuristic_first:TRUE')
    g=lambda f: col(ts(path,'iwarp_mpa.fpdu',[f],*o),0); u=lambda b,o: struct.unpack('>I',b[o:o+4])[0]
    same(name+' FPDU length',[struct.unpack('>H',x[1][:2])[0] for x in s],g('iwarp_mpa.ulpdulength'))
    same(name+' opcode',[x[1][3]&15 for x in s],g('iwarp_rdma.opcode')); same(name+' message offset',[u(x[1],16) for x in s if x[1][3]&15 not in (0,2)],g('iwarp_ddp.mo'))
    same(name+' queue number',[u(x[1],8) for x in s if x[1][3]&15 not in (0,2)],g('iwarp_ddp.qn')); same(name+' key',[u(x[1],4) for x in s if x[1][3]&15 in (0,2)],g('iwarp_ddp.stag'))
    same(name+' read size',[u(x[1],32) for x in s if x[1][3]&15==1],g('iwarp_rdma.rdmardsz'))
def walk(x,o):
    pos,end=o+10,o+10+4*R.U16(x,o+6)[0]
    while pos+2<=end and x[pos+1]: yield x[pos],x[pos+1]*4; pos+=x[pos+1]*4
def main():
    d=tempfile.mkdtemp(); p=lambda n,fr:(S.write(os.path.join(d,n),fr),os.path.join(d,n))[1]
    for f in ('w_ntcp','w_nauth'):
        for m in '46': nvme(f+' v'+m,p(f+m,S.tcp(S.streams(f),m)))
    for f in ('w_nvme','w_nfs'):
        for m in '46': iwarp(f+' v'+m,p(f+m,S.tcp(S.streams(f),m)))
    for f in ('w_nvme','w_nfs'): iwarp(f+' with markers',p(f+'m',S.tcp([S.marked(c) for c in S.streams(f)[-1:]],'4')))
    for f in ('f_fcoe','f_fabric'):
        fr=S.fclean(f,(1002,)); q=p(f,fr); rd=[(R.parse_l3(x,1),x) for _,x in fr]; C1=[(c,x) for (c,k),x in rd if k=='fcoe']; I1=[(c,x) for (c,k),x in rd if k=='fip']
        h=lambda flt,fld: [int(v.replace('.','').replace(':','').replace('0x',''),16) for r in ts(q,flt,[fld]) if r and r[0] for v in r[0].split(';')[:1]]
        at=lambda o,n: [int.from_bytes(x[c.l4+o:c.l4+o+n],'big') for c,x in C1]
        same(f+' FC destination',at(15,3),h('fcoe','fc.d_id')); same(f+' FC source',at(19,3),h('fcoe','fc.s_id')); same(f+' FC type',at(22,1),h('fcoe','fc.type')); same(f+' exchange',at(30,2),h('fcoe','fc.ox_id'))
        same(f+' FIP operation',[R.U16(x,c.l4+2)[0] for c,x in I1],col(ts(q,'fip',['fip.opcode']),0)); same(f+' FIP fields',[k[0] for c,x in I1 for k in walk(x,c.l4)],col(ts(q,'fip',['fip.desc_type']),0))
        same(f+' VLAN',[c.vlan[0] for (c,k),x in rd],col(ts(q,'fip or fcoe',['vlan.id']),0))
    for m in ('v4','v6'):                                         # SMB Direct sizes, as the rules read them
        fr=S.rewrap('t_smb',m); q=p('smb'+m,fr); w=[x for x in S.rec('t_smb').msgs]; neg=lambda d,x: d=='c2s' and len(x)==20 and x[:4]==b'\0\1\0\1' or d=='s2c' and len(x)==32 and x[:6]==b'\0\1'*3
        g=lambda f: col(ts(q,'smb_direct',['smb_direct.'+f]),0); L=lambda x,o: struct.unpack('<I',x[o:o+4])[0]
        same('SMB Direct '+m+' largest message',[L(x,28 if d=='s2c' else 16) for _,c,d,x,i,l in w if neg(d,x)],g('max_fragmented_size'))
        for f,o in (('remaining_length',8),('data_offset',12),('data_length',16)): same('SMB Direct %s %s'%(m,f),[L(x,o) for _,c,d,x,i,l in w if not neg(d,x)],g(f))
    same('NVMe/TCP requests allowed at once',[struct.unpack('<I',c.ev[0][2][12:16])[0] for c in S.streams('w_ntcp')],col(ts(p('mr',S.tcp(S.streams('w_ntcp'),'6')),'nvme-tcp',['nvme-tcp.icreq.maxr2t'],'-d','tcp.port==4420,nvme-tcp'),0))
    # SMC handshakes and RTRS requests, at the places the rules read
    q=p('clc',S.roce('x_clc')); ev=[m for v in (False,True) for c in S.clcs(v) for _,_,m in c]; pr=[m for m in ev if m[4]==1]; U=lambda ms,o,n: [int.from_bytes(m[o:o+n],'big') for m in ms]
    g=lambda f: col(ts(q,'smc',['smc.'+f]),0)
    same('SMC message length',U(ev,5,2),g('length'))
    for f,o,n in (('smcv2_ext_offset',50,2),('eid.count',80,1),('ismv2_gid_count',81,1),('smcdv2_ext_offset',86,2)): same('SMC proposal '+f,U(pr,o,n),g('proposal.'+f))
    same('SMC accept queue pair',[R.U32(m,37)[0]&0xffffff for m in ev if m[4]==2],g('accept.server.qp.number')); same('SMC confirm queue pair',[R.U32(m,37)[0]&0xffffff for m in ev if m[4]==3],g('confirm.client.qp.number'))
    q=p('clc1',S.Z['legal: SMC proposal with 8 prefixes'][1]('v4',0)); same('SMC proposal prefix count',[8],col(ts(q,'smc',['smc.proposal.ipv6.prefix.count']),0)); same('SMC proposal address area',[40],col(ts(q,'smc',['smc.proposal.smcv1_subnet_ext_offset']),0))
    lm=lambda m: m[:1]+m[1:3][::-1]+m[3:]                         # the length in network order, as the specification has it
    ms=[lm(S.delk(9)),lm(S.delk(200,200)),lm(S.addl(3,3,big=True)),lm(S.addl(1,1,big=True))]; k=S.first('x_smc',4); q=p('llc',[(1+i,S.wrap(k,S.bump(k.data[:12],i)+m,'v4')) for i,m in enumerate(ms)])
    same('SMC deleted key count',[m[4] for m in ms if m[0]==0x29],col(ts(q,'smc',['smc.delete.rkey.count']),0)); same('SMC offered key count',[max(m[70],m[71]) for m in ms if m[0]==0x22],col(ts(q,'smc',['smc.add.link.rkey_count']),0))
    same('SMC offered queue pair',[R.U32(m,27)[0]&0xffffff for m in ms if m[0]==0x22],col(ts(q,'smc',['smc.add.link.sender.qp.number']),0))
    for f in ('x_rtrs','x_rtrs2'):
        fr=S.roce(f); q=p(f,fr); ps=[x for x in S.rec(f).pk.values()]
        same(f+' packet number',[x.psn for x in ps],col(ts(q,'infiniband',['infiniband.bth.psn']),0)); same(f+' immediate value',[R.U32(x.data,28 if x.op==0xb else 12)[0] for x in ps if x.op in (3,5,9,0xb)],[int(v,16) for r in ts(q,'infiniband',['infiniband.immdt']) if r and r[0] for v in r[0].split(';')[:1]])
        same(f+' write address',[R.U64(x.data,12)[0] for x in ps if x.op in (6,0xa,0xb)],col(ts(q,'infiniband',['infiniband.reth.va']),0))
    # checksum verdicts: ours against tshark's
    fr=S.tcp(S.streams('w_ntcp'),'4'); q=p('dig',fr)
    st=C(col(ts(q,'nvme-tcp',['nvme-tcp.ddgst.status'],'-o','nvme-tcp.check_ddgst:TRUE','-d','tcp.port==4420,nvme-tcp'),0)); print('     tshark data digest verdicts (1 = good):',dict(st))
    globals()['total']+=1; globals()['bad']+=0 if set(st)=={1} else 1
    q=p('badd',S.tcp(S.T['64535 write data'][2](),'4')); st=C(col(ts(q,'nvme-tcp',['nvme-tcp.ddgst.status'],'-o','nvme-tcp.check_ddgst:TRUE','-d','tcp.port==4420,nvme-tcp'),0))
    ours=sum(x['code']=='RDMA-305' for x in mine(q).findings); globals()['total']+=1; globals()['bad']+=not(ours==1 and st[0]==1); print('     bad digest sample: ours %d, tshark %d'%(ours,st[0]))
    print('rdmawatch cross-check: %d/%d agree'%(total-bad,total)); return bad>0
if __name__=='__main__': sys.exit(main())
