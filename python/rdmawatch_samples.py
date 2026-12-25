"""Sample traffic for rdmawatch: real lab captures (rdmawatch_fixtures.xz), and malformed variants built from them.
Shared by the self-test, conformance, cross-check, bite and live-lab tiers. Never loaded by the sensor."""
import lzma, os, struct, zlib
import rdmawatch as R
from rdmawatch import U16, U32, U64, L16, L32, L64, V4MAP, crc32c
P=struct.pack
SEND_FIRST,SEND_MID,SEND_LAST,SEND_LAST_IMM,SEND_ONLY,SEND_ONLY_IMM,SEND_LAST_INV,SEND_ONLY_INV=0,1,2,3,4,5,0x16,0x17
_raw={}; _fc={}
def fixtures():
    if not _raw:
        b=lzma.decompress(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'rdmawatch_fixtures.xz'),'rb').read()); o=0
        while o<len(b):
            n,k,l=struct.unpack_from('<16sBI',b,o); o+=21; (_fc if k==2 else _raw)[n.rstrip(b'\0').decode()]=(k,b[o:o+l]); o+=l
    return _raw
def roce(name):
    fixtures(); b=(_fc if name in _fc else _raw)[name][1]; o=0; out=[]
    while o<len(b): t,l=struct.unpack_from('<dI',b,o); o+=12; out.append((t,b[o:o+l])); o+=l
    return out
def streams(name):
    """[Con]: every TCP connection of a capture as whole PDUs."""
    b=fixtures()[name][1]; o=0; out=[]
    while o<len(b):
        c,s,p,n=struct.unpack_from('<16s16sHI',b,o); o+=38; ev=[]
        for _ in range(n): t,h,l=struct.unpack_from('<dBI',b,o); o+=13; ev.append((t,bool(h),b[o:o+l],{})); o+=l
        out.append(Con(c,s,p,ev))
    return out
class Con:
    def __init__(s,cli,srv,port,ev): s.cli,s.srv,s.port,s.ev=cli,srv,port,ev
def csum(b):
    s=sum(struct.unpack('>%dH'%(len(b)//2),b)); s=(s>>16)+(s&0xffff); s+=s>>16; return ~s&0xffff
def to6(a): return bytes.fromhex('fd000009'+'00'*10)+b'\0'+a[-1:] if a[:12]==V4MAP else a
def to4(a): return a if a[:12]==V4MAP else V4MAP+bytes([10,9,0,a[-1]])
def wrap(p,data,mode,tags=0):
    """data = BTH..payload+pad, no checksum. Returns a full Ethernet frame with a correct invariant CRC."""
    if mode in ('v4','v6') and len(data)>=20+24+88 and data[0]==0x64 and data[21]==7 and data[36:38]==b'\0\x10':
        o=20+24; g=to4 if mode=='v4' else to6                             # addresses carried inside the handshake
        data=data[:o+56]+g(data[o+56:o+72])+g(data[o+72:o+88])+data[o+88:]
    eth=p.raw[:12]; tag=b''.join(P('>HH',0x8100 if i==tags-1 else 0x88a8,(3<<13)|(100+i)) for i in range(tags))
    n=len(data)+4; sp=p.sport or 0xc123
    if mode=='v4':
        s,d=to4(p.src),to4(p.dst); h=bytearray(P('>BBHHHBBH',0x45,0,20+8+n,0x1234,0x4000,64,17,0)+s[12:]+d[12:]); h[10:12]=P('>H',csum(bytes(h))); h+=P('>HHHH',sp,4791,8+n,0); ty=0x0800
    elif mode=='v6':
        s,d=to6(p.src),to6(p.dst); h=bytearray(P('>IHBB',0x60000000|0x6c8,8+n,17,64)+s+d+P('>HHHH',sp,4791,8+n,0)); ty=0x86dd
    else:
        s,d=p.src,p.dst; h=bytearray(P('>IHBB',0x60000000,n,0x1b,64)+s+d); ty=0x8915
    raw=eth+tag+P('>H',ty)+bytes(h)+data+b'\0'*4
    if len(data)>=12:
        r=len(eth)+len(tag)+2; hh=bytearray(h)
        if mode=='v4': hh[1]=hh[8]=hh[10]=hh[11]=0xff; u=20; hh[u+6]=hh[u+7]=0xff
        else:
            hh[0]|=15; hh[1]=hh[2]=hh[3]=hh[7]=0xff
            if mode=='v6': hh[46]=hh[47]=0xff
        b=bytearray(data); b[4]=0xff
        raw=raw[:-4]+zlib.crc32(bytes(b),zlib.crc32(bytes(hh),zlib.crc32(b'\xff'*8))).to_bytes(4,'little')
    return raw
def send(p,msg,op=SEND_ONLY,inv=None):
    pad=-len(msg)&3; d=bytearray(p.data[:12]); d[0]=op; d[1]=d[1]&0xcf|pad<<4
    return bytes(d)+(P('>I',inv) if inv is not None else b'')+msg+b'\0'*pad
class Rec(R.Engine):
    """Records every single-packet SEND, handshake and message of a RoCE capture."""
    def __init__(s): super().__init__(verify=False); s.msgs=[]; s.pk={}; s.cms=[]; s.all=[]; s.n=0
    def _roce(s,p): p.n=s.n; s.pk[s.n]=p; super()._roce(p)
    def _cm(s,p): s.cms.append(p); super()._cm(p)
    def _flow(s,p,f):
        if p.op in (0x06,0x0a) and f.dir=='s2c' and len(p.pay)>=16: s.all.append((p.t,f.conn,False,None,(U32(p.data,20)[0],p.pay)))
        super()._flow(p,f)
    def _deliver(s,p,c,f,msg,inv):
        if f.dir and c.hs: s.all.append((p.t,c,f.dir=='c2s',msg,inv)); s.msgs.append((p,c,f.dir,msg,inv,c.login))
        super()._deliver(p,c,f,msg,inv)
class Pk(R.Ctx): __slots__=('n',)
R_Ctx=R.Ctx
def record(frames):
    r=Rec(); R.Ctx=Pk; r.frames=[]
    try:
        for n,(t,raw) in enumerate(frames,1): r.n=n; r.frames.append((n,t,raw,0)); r.process(raw,t)
    finally: R.Ctx=R_Ctx
    return r
_cache={}
def rec(f):
    if f not in _cache: _cache[f]=record(roce(f))
    return _cache[f]
def write(path,frames):
    with open(path,'wb') as f:
        f.write(P('<IHHiIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for t,raw in frames: f.write(P('<IIII',int(t),int(t%1*1e6),len(raw),len(raw))+raw)
def be(m,o,v,n=4): return m[:o]+v.to_bytes(n,'big')+m[o+n:]
def le(m,o,v,n=4): return m[:o]+v.to_bytes(n,'little')+m[o+n:]
def pick(f,fn):
    for x in rec(f).msgs:
        if x[0].op in (SEND_ONLY,SEND_ONLY_INV) and fn(*x): return x
    raise LookupError(f)
CASES={}
def case(name,code,f,layer='svc'):
    def d(fn): CASES[name]=(code,f,layer,fn); return fn
    return d
def first(f,op): return next(p for p in rec(f).pk.values() if p.op==op and p.dqp>1)
# ---- transport (Soft-RoCE)
@case('98365 write','RDMA-101','j_nvme','xport')
def _(f): p=first(f,0x0a); d=p.data[:-4]; return p,d[:12]+P('>Q',2**64-8)+d[20:24]+P('>I',8)+d[28:36]
@case('98365 read','RDMA-101','j_nvme','xport')
def _(f): p=first(f,0x0c); d=p.data[:-4]; return p,d[:12]+P('>Q',2**64-4096)+d[20:24]+P('>I',4096)
@case('98365 atomic','RDMA-101','t1','xport')
def _(f): p=next(p for p in rec(f).pk.values() if p.op in (0x13,0x14)); d=p.data[:-4]; return p,d[:12]+P('>Q',2**64-4)+d[20:]
@case('46043','RDMA-102','j_nvme','xport')
def _(f): p=first(f,0x0a); d=bytearray(p.data[:28]); d[1]|=0x30; return p,bytes(d[:24])
@case('46133','RDMA-103','j_nvme','xport')
def _(f): p=first(f,0x04); d=bytearray(p.data[:40]); d[0]=0x3f; d[5:8]=b'\xff\xff\xff'; return p,bytes(d)
@case('139288','RDMA-104','j_nvme','xport6')
def _(f): return first(f,0x04),b'\0'*4
@case('46114','RDMA-105','j_nvme','xport')
def _(f): p=first(f,0x0a); d=bytearray(p.data[:28]); d[0]=0x1d; d[1]&=0xcf; d[24:28]=P('>I',0); return p,bytes(d)
# ---- iSER
@case('53176','RDMA-141','j_iser')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='c2s' and l); return p,send(p,m[:40])
@case('90413','RDMA-142','j_iser')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='c2s' and l); return p,send(p,be(m,33,8193,3))
@case('90414','RDMA-143','j_iser')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='c2s' and not l and m[28]&63==1); return p,send(p,be(m,33,65536,3))
@case('98358','RDMA-144','j_iser')
def _(f):
    r=rec(f); q=[x for x in r.msgs if x[2]=='c2s' and not x[5] and x[3][28]&63==1 and not x[3][0]&12]; tags={x[3][44:48] for x in q}
    p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='s2c' and m[28]&63==0x21 and i is None and m[44:48] in tags); return p,send(p,m,SEND_ONLY_INV,0x1234)
# ---- SRP
srpcmd=lambda fmt:(lambda p,c,d,m,i,l:d=='c2s' and m[0]==2 and m[5]==fmt)
@case('74394','RDMA-131','j_srp')
def _(f): p,c,d,m,i,l=pick(f,srpcmd(0x10)); return p,send(p,m[:5]+b'\x30'+m[6:48]+b'\xff'*4+b'\0'*12)
@case('143552 direct','RDMA-132','j_srp')
def _(f): p,c,d,m,i,l=pick(f,srpcmd(0x01)); return p,send(p,be(m,60,0))
def ind(m,out,inn,nb,room,lens=4096):
    t=b''.join(P('>QII',0x1000*i,0x99,lens if i!=1 else (lens if room!='zero' else 0)) for i in range(nb if not isinstance(room,int) else room))
    return m[:5]+b'\x02'+bytes([out,inn])+m[8:48]+P('>QII',0,0,nb*16)+P('>I',nb*lens)+t
@case('143552 indirect','RDMA-132','j_srp')
def _(f): p,c,d,m,i,l=pick(f,srpcmd(0x01)); return p,send(p,ind(m,0,3,3,'zero'))
@case('143551','RDMA-133','j_srp')
def _(f): p,c,d,m,i,l=pick(f,srpcmd(0x01)); return p,send(p,ind(m,128,128,200,200))
@case('143553','RDMA-134','j_srp')
def _(f): p,c,d,m,i,l=pick(f,srpcmd(0x01)); return p,send(p,ind(m,0,64,64,4))
@case('53186','RDMA-135','j_srp')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='s2c' and m[0]==0xc1); m=m[:18]+b'\x02\x02'+m[20:]; return p,send(p,be(be(m,28,18),32,0xfffffff0))
@case('90307 credit','RDMA-136','j_srp')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='s2c' and m[0]==0xc1); return p,send(p,b'\x81\0\0\0\0\0\0\1')
@case('90307 event','RDMA-136','j_srp')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='s2c' and m[0]==0xc1); return p,send(p,b'\x82\0\0\0\0\0\0\1'+b'\0'*8)
# ---- NVMe
conn=lambda p,c,d,m,i,l:d=='c2s' and m[0]==0x7f and m[4]==1
def firstseg(f):
    """First packet of a real multi-packet in-capsule write."""
    r=rec(f); q={x[0].dqp for x in r.msgs if x[2]=='c2s'}
    return next(p for p in r.pk.values() if p.op==SEND_FIRST and p.dqp in q and p.pay[39]==1 and p.pay[0]!=0x7f)
@case('99858','RDMA-111','j_nvme')
def _(f): p=firstseg(f); d=p.data[:-4]; return p,d[:12]+le(d[12:],24,2**64-512,8)
@case('72129','RDMA-112','t1')
def _(f): p=firstseg(f); d=p.data[:-4]; return p,d[:12]+le(d[12:],24,8192,8)
@case('139149','RDMA-113','j_nvme')
def _(f): p,c,d,m,i,l=pick(f,conn); return p,send(p,le(m,44,0,2))
@case('64320 near','RDMA-114','j_nvme')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='c2s' and m[0]==2 and m[40]==0x70 and L64(m,48)[0]==1024); return p,send(p,le(m,48,3072,8))
@case('64320 far','RDMA-114','j_nvme')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='c2s' and m[0]==2 and m[40]==0x70); return p,send(p,le(m,48,0x7fffffff0000,8))
@case('138816','RDMA-115','j_nvme')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='s2c' and i is not None); return p,send(p,m,SEND_ONLY_INV,(i+0x100)&0xffffffff)
# ---- NFS/RDMA
def split(m):
    o=16; r=[]
    while U32(m,o)[0]: r.append(struct.unpack('>IIIQ',m[o+4:o+24])); o+=24
    o+=4; w=[]
    while U32(m,o)[0]: n=U32(m,o+4)[0]; w.append(m[o+4:o+8+16*n]); o+=8+16*n
    o+=4; y=None
    if U32(m,o)[0]: n=U32(m,o+4)[0]; y=m[o+4:o+8+16*n]; o+=8+16*n
    else: o+=4
    return r,w,y,m[o:]
def join(m,r,w,y,b,proc=0): return m[:12]+P('>I',proc)+b''.join(P('>IIIIQ',1,*x) for x in r)+b'\0'*4+b''.join(P('>I',1)+x for x in w)+b'\0'*4+(P('>I',1)+y if y else b'\0'*4)+b
call=lambda p,c,d,m,i,l:d=='c2s' and U32(m,12)[0]==0
hasr=lambda p,c,d,m,i,l:call(p,c,d,m,i,l) and split(m)[0]
hasw=lambda p,c,d,m,i,l:call(p,c,d,m,i,l) and split(m)[1]
hasy=lambda p,c,d,m,i,l:call(p,c,d,m,i,l) and split(m)[2]
bare=lambda p,c,d,m,i,l:call(p,c,d,m,i,l) and not split(m)[0] and not split(m)[1] and not split(m)[2]
@case('89526 past end','RDMA-121','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasr); r,w,y,b=split(m); return p,send(p,join(m,[(len(b)+400&~3,)+r[0][1:]],w,y,b))
@case('89526 overlap','RDMA-121','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasr); r,w,y,b=split(m); return p,send(p,join(m,[(40,1,4096,0),(80,2,64,0)],w,y,b))
@case('93228 write','RDMA-122','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasw); r,w,y,b=split(m); return p,send(p,join(m,r,[b'\0'*4],y,b))
@case('93228 reply','RDMA-122','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasy); r,w,y,b=split(m); return p,send(p,join(m,r,w,b'\0'*4,b))
@case('89528','RDMA-123','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasr); r,w,y,b=split(m); pos=r[0][0]; return p,send(p,join(m,[(pos,k,1<<20,0) for k in range(5)],w,y,b))
@case('89529','RDMA-123','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasr); r,w,y,b=split(m); return p,send(p,join(m,[(r[0][0],1,0xfffff000,0)],w,y,b))
@case('89533','RDMA-124','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,bare); return p,send(p,join(m,[(0,1,1000,0),(0,2,1000,0),(1000,3,64,0),(1164,4,64,0)],[],None,b'',1))
@case('89530 v4','RDMA-125','j_nfs')
def _(f):
    def big(p,c,d,m,i,l):
        if not hasw(p,c,d,m,i,l): return False
        return (R.nfs_want(split(m)[3],0) or 0)>65536
    p,c,d,m,i,l=pick(f,big); r,w,y,b=split(m); return p,send(p,join(m,r,[],None,b))
@case('72464 short','RDMA-126','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='s2c'); return p,send(p,m[:12])
@case('72464 version','RDMA-126','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='s2c'); return p,send(p,be(m,4,7))
@case('72466','RDMA-127','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='s2c' and U32(m,12)[0]==0); return p,send(p,m[:28])
# ---- SMB Direct
neg=lambda p,c,d,m,i,l:d=='c2s' and len(m)==20
@case('43185 send','RDMA-151','t_smbd')
def _(f): p,c,d,m,i,l=pick(f,neg); return p,send(p,le(m,8,0x80000000))
@case('43185 receive','RDMA-151','t_smbd')
def _(f): p,c,d,m,i,l=pick(f,neg); return p,send(p,le(m,12,0xffffffff))
@case('139231','RDMA-152','t_smb')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='c2s' and len(m)>=88); d=bytearray(p.data[:12]); d[0]=0x0b; return p,bytes(d)+P('>QII',0,0,0)+P('>I',1)
@case('99388 write','RDMA-154','t_smb')
def _(f):   # a real SMB WRITE whose one descriptor becomes two, the first larger than the request
    def w(p,c,d,m,i,l): return d=='c2s' and len(m)>=24+64+48 and m[24:28]==b'\xfeSMB' and L16(m,36)[0]==9 and L32(m,24+64+32)[0]==2
    p,c,d,m,i,l=pick(f,w); q=m[24:]; co=L16(q,64+40)[0]; want=L32(q,64+36)[0]; de=q[co:co+16]; e=le(de,12,want+4096)+le(de,12,4096)
    q=le(q[:co],64+42,32,2)+e; return p,send(p,le(m[:24],16,len(q))+q)
@case('99388 read','RDMA-154','t_smb')
def _(f):
    def w(p,c,d,m,i,l): return d=='c2s' and len(m)>=24+64+48 and m[24:28]==b'\xfeSMB' and L16(m,36)[0]==8 and L32(m,24+64+36)[0]==2
    p,c,d,m,i,l=pick(f,w); q=m[24:]; co=L16(q,64+44)[0]; want=L32(q,64+4)[0]; de=q[co:co+16]; e=le(de,12,want+4096)+le(de,12,4096)
    q=le(q[:co],64+46,32,2)+e; return p,send(p,le(m[:24],16,len(q))+q)
# ---- RDS
@case('100051','RDMA-162','t_rds')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:len(m)>=48); m=m[:20]+P('>HH',1,0)+m[24:32]+b'\x05\0\x08\x06\0\0\0\x01'+b'\0'*8+m[48:]; return p,send(p,m)
def _rds(f):
    p=next(q for q in rec(f).cms if U16(q.pay,16)[0]==0x10); d=bytearray(p.data[:-4]); o=12+8+24+140+36
    return p,d,o
@case('98257','RDMA-161','t_rds')
def _(f): p,d,o=_rds(f); assert d[o+8:o+10]==b'\x03\x01' or d[o+8]==4,d[o:o+16].hex(); d[o+8]=3; d[o+9]=0; return p,bytes(d)
# ---- added in 0.3.0: older kernel flaws
L={}                                            # legal RoCE messages at the edge of a rule
def legal(name,f,layer='svc'):
    def d(fn): L[name]=(None,f,layer,fn); return fn
    return d
def qp1(f,n):
    p=next(p for p in rec(f).pk.values() if p.op==0x64 and p.dqp==1); d=p.data[:-4]; return p,(d+b'\0'*4096)[:20+n]
@case('40992','RDMA-106','j_nfs','xport')
def _(f): return qp1(f,260)
@legal('management datagram of 256','j_nfs','xport')
def _(f): return qp1(f,256)
nver=lambda b:U32(b,16)[0]
def nread(v): return lambda p,c,d,m,i,l:hasw(p,c,d,m,i,l) and len(split(m)[3])>20 and nver(split(m)[3])==v and (R.nfs_want(split(m)[3],0) or 0)>8
def wsize(x,n): return P('>I',1)+x[4:8]+P('>I',n)+x[12:20]                  # one segment of n bytes
def wread(f,k,v=3,n=0): p,c,d,m,i,l=pick(f,nread(v)); r,w,y,b=split(m); return p,send(p,join(m,r,[wsize(w[0],R.nfs_want(b,0)//(n or 1)+k)],y,b))
@case('49356 v3','RDMA-128','j_nfs')
def _(f): return wread(f,-1)
@case('49356 v4','RDMA-128','j_nfs')
def _(f): return wread(f,-1,4)
@legal('read with exactly enough room','j_nfs')
def _(f): return wread(f,0)
@legal('read with its room in two segments','j_nfs')
def _(f):
    p,c,d,m,i,l=pick(f,nread(3)); r,w,y,b=split(m); n=R.nfs_want(b,0); x=w[0]; return p,send(p,join(m,r,[P('>I',2)+x[4:8]+P('>I',n-8)+x[12:20]+x[4:8]+P('>I',8)+x[12:20]],y,b))
@legal('read answered through a reply chunk','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,nread(3)); r,w,y,b=split(m); return p,send(p,join(m,r,[],wsize(w[0],R.nfs_want(b,0)),b))
@case('49356 reply chunk','RDMA-128','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,nread(3)); r,w,y,b=split(m); return p,send(p,join(m,r,[],wsize(w[0],R.nfs_want(b,0)-1),b))
@case('68811','RDMA-129','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasr); r,w,y,b=split(m); return p,send(p,join(m,[(40,1,8,0),(60,2,8,0)],w,y,b))
@legal('two Read segments at one position','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasr); r,w,y,b=split(m); q=r[0][0]; return p,send(p,join(m,[(q,1,4096,0),(q,2,64,0)],w,y,b))
@case('71068','RDMA-123','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasr); r,w,y,b=split(m); return p,send(p,join(m,[(40,1,3<<20,0),((3<<20)+60,2,3<<20,0)],w,y,b))
@case('53151 write','RDMA-130','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasw); r,w,y,b=split(m); return p,send(p,join(m,r,[P('>I',1<<28)+w[0][4:]],y,b))
@case('53151 reply','RDMA-130','j_nfs')
def _(f): p,c,d,m,i,l=pick(f,hasy); r,w,y,b=split(m); return p,send(p,join(m,r,w,P('>I',1<<28)+y[4:],b))
def srvcall(f,vers):
    r=rec(f); seen={}                             # versions used on each connection before this message
    for p,c,d,m,i,l in r.msgs:
        if d=='c2s' and U32(m,12)[0]==0:
            try: b=split(m)[3]
            except struct.error: continue
            if len(b)>=20 and U32(b,4)[0]==0 and U32(b,12)[0]==100003: seen.setdefault(id(c),set()).add(nver(b))
        if d=='s2c' and len(m)>60 and m[12:28]==b'\0'*16 and seen.get(id(c))==vers: return p,send(p,be(m,32,0))
    raise LookupError(vers)
@case('49321','RDMA-120','j_nfs')
def _(f): return srvcall(f,{3})
@legal('server call to an NFSv4 client','j_nfs')
def _(f): return srvcall(f,{4})
sdata=lambda s:lambda p,c,d,m,i,l:d==s and len(m)>=88 and m[24:28]==b'\xfeSMB'
def sput(f,s,*kv):
    p,c,d,m,i,l=pick(f,sdata(s))
    for o,v in kv: m=le(m,o,v)
    return p,send(p,m)
def slim(f,s): return next(L32(m,28 if s=='c2s' else 16)[0] for p,c,d,m,i,l in rec(f).msgs if d!=s and len(m)==(32 if s=='c2s' else 20))
def sfull(f,s,k): p,c,d,m,i,l=pick(f,sdata(s)); return p,send(p,le(m,8,slim(f,s)-L32(m,16)[0]+k))
@case('39943 offset','RDMA-155','t_smb')
def _(f): return sput(f,'c2s',(12,0xffffff00))
@case('39943 length','RDMA-155','t_smb')
def _(f): p,c,d,m,i,l=pick(f,sdata('c2s')); return p,send(p,le(m,16,len(m)-24+1))
@case('39942','RDMA-156','t_smb')
def _(f): return sfull(f,'c2s',1)
@case('39933 length','RDMA-157','t_smb')
def _(f): p,c,d,m,i,l=pick(f,sdata('s2c')); return p,send(p,le(m,16,len(m)-24+1))
@case('39933 remaining','RDMA-157','t_smb')
def _(f): return sfull(f,'s2c',1)
@legal('client message of exactly the largest size','t_smb')
def _(f): return sfull(f,'c2s',0)
@legal('server message of exactly the largest size','t_smb')
def _(f): return sfull(f,'s2c',0)
@legal('SMB Direct credits only','t_smb')
def _(f): p,c,d,m,i,l=pick(f,sdata('c2s')); return p,send(p,m[:8]+b'\0'*12)
@legal('SMB Direct negotiation refused','t_smb')
def _(f): p,c,d,m,i,l=pick(f,lambda p,c,d,m,i,l:d=='s2c' and len(m)==32); return p,send(p,m[:12]+P('<I',0xc00000bb)+b'\0'*16)
def fixrds(p,data,mode):
    """RDS on IPv6 uses its own port and 32 address bytes; convert an IPv4 handshake. RDS captures only."""
    if mode!='v6' or p.src[:12]!=V4MAP or len(data)<12+8+256 or data[0]!=0x64: return data
    at=U16(data,20+16)[0]
    if at not in (0x10,0x13): return data
    o=20+24+(140+36 if at==0x10 else 36); b=bytearray(data); end=len(b)
    if b[o:o+2]!=b'\x0a\x09' or b[o+8] not in (3,4): return data          # not an RDS handshake
    body=bytes(b[o+8:o+8+20])
    new=to6(V4MAP+bytes(b[o:o+4]))+to6(V4MAP+bytes(b[o+4:o+8]))+body; b[o:o+len(new)]=new
    if at==0x10: b[20+24+14:20+24+16]=P('>H',16385)
    return bytes(b[:end])
def unrds(p,data,mode):
    """The reverse, for wrapping a real IPv6 RDS handshake as IPv4."""
    if mode!='v4' or p.src[:12]==V4MAP or len(data)<12+8+256 or data[0]!=0x64: return data
    at=U16(data,20+16)[0]
    if at not in (0x10,0x13): return data
    o=20+24+(140+36 if at==0x10 else 36); b=bytearray(data)
    if b[o]!=0xfd or b[o+32] not in (3,4): return data
    body=bytes(b[o+32:o+52]); b[o:o+52]=to4(bytes(b[o:o+16]))[12:]+to4(bytes(b[o+16:o+32]))[12:]+body+b'\0'*24
    if at==0x10: b[20+24+14:20+24+16]=P('>H',18634)
    return bytes(b)
def rds(f,p,data,mode): return unrds(p,fixrds(p,data,mode),mode) if f in ('t_rds','t_rds2','j_mix') and (f!='j_mix' or True) else data
def build(name,mode,tags=0,clean=False):
    code,f,layer,fn=CASES.get(name) or L[name]; r=rec(f); res=fn(f); p,data=res[0],res[1]; after=len(res)>2
    out=[]
    for n,t,raw,o in r.frames:
        q=r.pk.get(n)
        if q is None: 
            out.append((t,raw)); continue
        d0=q.data[:-4]
        d0=rds(f,q,d0,mode)
        if n==p.n:
            x=rds(f,p,data,mode)
            if after: out.append((t,wrap(q,d0,mode,tags)))
            out.append((t,wrap(p,x,mode,tags)))
        else: out.append((t,wrap(q,d0,mode,tags)))
    return out,p
def exhaust(mode,n=5,tags=0):
    """n SMB Direct connections that close before negotiating (CVE-2026-99563)."""
    r=rec('t_smbd'); out=[]; cm={U16(p.pay,16)[0]:p for p in r.cms}
    for k in range(n):
        for at in (0x10,0x13,0x14,0x15):
            q=cm.get(at)
            if q is None: q=cm[0x14]; 
            d=bytearray(q.data[:-4]); b=20+24
            d[20+16:20+18]=P('>H',at)
            if at in (0x10,0x14,0x15): d[b]=0x40+k
            if at==0x13: d[b+4]=0x40+k; d[b]=0x60+k
            if at in (0x14,0x15): d[b+4]=0x60+k
            out.append((r.frames[0][1]+k+at/100,wrap(q,bytes(d),mode,tags)))
    return out

def rewrap(f,mode,tags=0):
    """A whole RoCE capture in another wrapping."""
    r=rec(f); return [(t,wrap(r.pk[n],rds(f,r.pk[n],r.pk[n].data[:-4],mode),mode,tags) if n in r.pk else raw) for n,t,raw,o in r.frames]
class _Q: pass
def abuse(mode,tags=0):
    """{name: (code or None, frames)}: abuse that spans several packets, each with a just-under-the-line twin."""
    r=rec('j_nvme'); base=rewrap('j_nvme',mode,tags); W=lambda p,d:wrap(p,bytes(d),mode,tags); out={}
    nakp=next((p for p in r.pk.values() if p.op==0x11),None) or next(p for p in r.pk.values() if p.op==4 and p.src==r.cms[0].dst)
    req=next(p for p in r.cms if U16(p.pay,16)[0]==0x10); k=next(p for p in r.cms if U16(p.pay,16)[0]==0x15)
    nak=b'\x11'+nakp.data[1:12]+P('>I',0x62000001); t0=base[-1][0]
    out['key guessing']=('RDMA-201',base+[(t0+i,W(nakp,nak)) for i in range(3)]); out['key errors, slow']=(None,base+[(t0+i*40,W(nakp,nak)) for i in range(6)])
    fl=[]
    for i in range(20):
        d=bytearray(req.data[:-4]); d[44]=0x50+i; fl.append((t0+i,W(req,d))); e=bytearray(d); e[36:38]=P('>H',0x12); e[48]=0x50+i; e[49:52]=d[45:48]
        q=_Q(); q.raw,q.sport,q.src,q.dst=req.raw,req.sport,req.dst,req.src; fl.append((t0+i+.01,W(q,e)))
    out['refused flood']=('RDMA-202',base+fl); out['19 refusals']=(None,base+fl[:38])
    alive=[p for p in r.pk.values() if p.n<k.n and p.dqp>1 and p.src==k.src and p.op in (4,0x0a,0x0c)]; j=next(i for i,x in enumerate(r.frames) if x[0]==alive[len(alive)//2].n)
    sh=[(t+(1 if i>=j else 0),raw) for i,(t,raw) in enumerate(base)]
    out['forged disconnect']=('RDMA-203',sh[:j]+[(sh[j-1][0]+.01,W(k,k.data[:-4]))]+sh[j:])
    # wrap() rewrites the address inside a handshake to match, so spoof it with the checksum redone by hand
    d=bytearray(req.data[:-4]); d[112:116]=b'\x0a\x09\0\x63'; keep=wrap.__globals__['to4'],wrap.__globals__['to6']
    out['spoofed handshake']=('RDMA-204',[(1,W(req,d))])
    out['99563']=('RDMA-153',exhaust(mode,5,tags)); out['99563, 4 only']=(None,exhaust(mode,4,tags))
    return out

# ================================================================ TCP: NVMe/TCP and iWARP
def tcpseg(src,dst,sp,dp,seq,ack,fl,pay,tags=0,ext=b''):
    v4=src[:12]==V4MAP; seq&=0xffffffff; ack&=0xffffffff
    h=P('>HHIIBBHHH',sp,dp,seq,ack,0x80,fl,2000,0,0)+b'\1\1\x08\x0a'+b'\0'*8+pay
    if v4: ip=bytearray(P('>BBHHHBBH',0x45,0,20+len(h),1,0x4000,64,6,0)+src[12:]+dst[12:]); ip[10:12]=P('>H',csum(bytes(ip))); ps=src[12:]+dst[12:]+P('>HH',6,len(h)); ty=0x0800
    else: ip=P('>IHBB',0x60000000,len(ext)+len(h),ext and 0 or 6,64)+src+dst+ext; ps=src+dst+P('>II',len(h),6); ty=0x86dd
    x=ps+h+b'\0'*(len(h)&1); c=csum(x); h=h[:16]+P('>H',c)+h[18:]
    tag=b''.join(P('>HH',0x8100 if i==tags-1 else 0x88a8,100+i) for i in range(tags))
    return b'\x52\x54\0\0\0\x01\x52\x54\0\0\0\x02'+tag+P('>H',ty)+bytes(ip)+h
def tcp(cons,mode='4',tags=0,mss=1448,base=40000):
    """Play whole PDUs as TCP connections. Event options: lag = peer bytes not yet acknowledged; seg = segment sizes;
    fin / rst = close by that side; nosyn = connection already open."""
    g=to4 if mode[-1]=='4' else to6; out=[]
    for k,c in enumerate(cons):
        a,b=g(c.cli),g(c.srv); sp=base+k; q={True:1000+k*7919,False:77000+k*104729}; t0=c.ev[0][0]-0.003
        def put(t,h,fl,pay=b'',ack=None):
            s,d=(a,b) if h else (b,a); x,y=(sp,c.port) if h else (c.port,sp)
            out.append((t,len(out),tcpseg(s,d,x,y,q[h],q[not h] if ack is None else ack,fl,pay,tags)))
        if not getattr(c,'nosyn',False):
            put(t0,True,2,ack=0); q[True]+=1; put(t0+0.001,False,0x12); q[False]+=1; put(t0+0.002,True,0x10)
        last=0
        for t,h,x,o in c.ev:
            t=last=max(t,last)
            if o.get('fin') or o.get('rst'): put(t,h,0x11 if o.get('fin') else 0x14,ack=q[not h]-o.get('lag',0)); q[h]+=1; continue
            sizes=list(o.get('seg',())); i=0; ack=q[not h]-o.get('lag',0)
            while i<len(x):
                n=sizes.pop(0) if sizes else mss; put(t,h,0x18,x[i:i+n],ack); q[h]+=len(x[i:i+n]); i+=n
    out.sort(); return [(t,f) for t,_,f in out]
# ---- NVMe/TCP PDUs, with digests when the connection negotiated them
def pdu(ty,head,data=b'',fl=0,dig=0,bad=False,plen=None):
    hl=8+len(head); hd=4 if dig&1 and ty>3 else 0; dd=4 if dig&2 and data else 0; fl|=(1 if hd else 0)|(2 if dd else 0)
    h=P('<BBBBI',ty,fl,hl,hl+hd if data else 0,plen if plen is not None else hl+hd+len(data)+dd)+head
    return h+(P('<I',crc32c(h)) if hd else b'')+data+(P('<I',crc32c(data)^(1 if bad else 0)) if dd else b'')
def capsule(sqe,data=b'',**k): return pdu(4,sqe,data,**k)
def cqe(cid,status=0,result=0,**k): return pdu(5,P('<IIHH',result,0,0,0)+cid+P('<H',status<<1),**k)
def h2c(cid,tag,off,data,n=None,**k): return pdu(6,cid+tag+P('<II',off,len(data) if n is None else n)+b'\0'*4,data,fl=4,**k)
def c2h(cid,off,data,ok=False,**k): return pdu(7,cid+b'\0\0'+P('<II',off,len(data))+b'\0'*4,data,fl=4|(8 if ok else 0),**k)
def r2t(cid,tag,off,n,**k): return pdu(9,cid+tag+P('<II',off,n)+b'\0'*4,**k)
def cap(x): return x[8:72],x[76 if x[1]&1 else 72:len(x)-(4 if x[1]&2 else 0)]
def sq(op,cid=b'\x77\0',n=0,ty=0x5a,nsid=1,**dw):
    """An NVMe command; dw = {'10': value, ...} sets command dwords."""
    m=bytearray(64); m[0]=op; m[1]=0x40; m[2:4]=cid; m[4:8]=P('<I',nsid); m[32:36]=P('<I',n); m[39]=ty if n else 0x5a
    for k,v in dw.items(): m[int(k[1:])*4:int(k[1:])*4+4]=P('<I',v)
    return bytes(m)
def info(c):
    """(queue number, digests, is discovery, authenticated)"""
    qid=dig=None; disc=auth=False
    for t,h,x,o in c.ev:
        if x[0]==0: dig=x[11]
        if x[0]==4:
            m,d=cap(x)
            if m[0]==0x7f and m[4]==1: qid=L16(m,42)[0]; disc=d[256:512].startswith(R_DISC)
            if m[0]==0x7f and m[4]==5: auth=True
    return qid,dig,disc,auth
R_DISC=b'nqn.2014-08.org.nvmexpress.discovery'
KIND={'io':('w_ntcp',lambda q,d,x,a:q and q>0 and not d),'dio':('w_ntcp',lambda q,d,x,a:q and q>0 and d==3),
      'adm':('w_ntcp',lambda q,d,x,a:q==0 and not d and not x),'dadm':('w_ntcp',lambda q,d,x,a:q==0 and d==3 and not x),
      'disc':('w_ntcp',lambda q,d,x,a:q==0 and x),'auth':('w_nauth',lambda q,d,x,a:q==0 and a)}
_kc={}
def con(kind):
    if kind not in _kc:
        f,fn=KIND[kind]; _kc[kind]=next(c for c in streams(f) if fn(*info(c)))
    c=_kc[kind]; return Con(c.cli,c.srv,c.port,list(c.ev))
def cmds(c,fn):
    """Indexes of commands that satisfy fn(sqe, data)."""
    return [i for i,(t,h,x,o) in enumerate(c.ev) if h and x[0]==4 and fn(*cap(x))]
def after(c,i,cid=None): return next(j for j in range(i+1,len(c.ev)) if not c.ev[j][1] and c.ev[j][2][0]==5 and c.ev[j][2][20:22]==(cid or cap(c.ev[i][2])[0][2:4]))
def ins(c,i,*xs,**o):
    """Insert PDUs before event i. A pair is (from host, bytes) or (from host, bytes, options)."""
    t=c.ev[i-1][0]; c.ev[i:i]=[(t+1e-6*(k+1),x[0],x[1],x[2] if len(x)>2 else {}) for k,x in enumerate(xs)]; return c
def cutat(c,i): c.ev=c.ev[:i]; return c
def setup(c): return next(i for i,(t,h,x,o) in enumerate(c.ev) if h and x[0]==4 and x[8]!=0x7f)      # first ordinary command
T={}
def tcase(name,code,also=()):
    def d(fn): T[name]=(code,set(also),fn); return fn
    return d
H,S=True,False; CID,TAG=b'\x77\0',b'\x05\0'
@tcase('22998 before connect','RDMA-301')
def _(): c=con('io'); return [cutat(ins(c,2,(H,h2c(b'\0\0',b'\0\0',0,b'A'*512))),3)]
@tcase('22998 for a read','RDMA-301')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(2,CID,4096,c12=7))),(H,h2c(CID,TAG,0,b'A'*512))),i+2)]
@tcase('22998 unknown tag','RDMA-301')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,h2c(b'\x99\0',b'\x99\0',0,b'A'*512))),i+1)]
@tcase('89968 no request','RDMA-302')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(1,CID,65536,c12=127))),(H,h2c(CID,TAG,0,b'A'*1024))),i+2)]
@tcase('89968 crossed on the wire','RDMA-302')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(1,CID,65536,c12=127))),(S,r2t(CID,TAG,0,65536)),(H,h2c(CID,TAG,0,b'A'*1024),{'lag':24})),i+3)]
def _w(*xs,kind='io',**k): c=con(kind); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(1,CID,65536,c12=127),**k)),(S,r2t(CID,TAG,0,65536,**k)),*xs),i+2+len(xs))]
@tcase('23112 offset','RDMA-303')
def _(): return _w((H,h2c(CID,TAG,0x100000,b'A'*1024)))
@tcase('52989 length','RDMA-303')
def _(): return _w((H,h2c(CID,TAG,0,b'A'*70000)))
@tcase('23112 zero length','RDMA-303')
def _(): return _w((H,h2c(CID,TAG,0,b'')))
@tcase('23112 length mismatch','RDMA-303')
def _(): return _w((H,h2c(CID,TAG,0,b'A'*1024,n=60000)))
@tcase('89969','RDMA-304')
def _(): c=con('dio'); return [cutat(ins(c,2,(H,c.ev[0][2])),3)]
@tcase('64535 write data','RDMA-305')
def _(): return _w((H,h2c(CID,TAG,0,b'A'*1024,dig=3,bad=True)),kind='dio',dig=3)
@tcase('64534 in capsule','RDMA-305')
def _(): c=con('dio'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(1,CID,512,1),b'A'*512,dig=3,bad=True))),i+1)]
def many(kind,n,gap,ev):
    out=[]
    for k in range(n):
        c=con(kind); t=c.ev[0][0]+k*gap; c.ev=[(t+j*1e-3,h,x,o) for j,(h,x,o) in enumerate(ev(c))]; out.append(c)
    return out
@tcase('46135','RDMA-306')
def _(): return many('io',4,1,lambda c:[(H,c.ev[0][2],{}),(H,b'',{'fin':1}),(S,b'',{'fin':1})])
@tcase('46135 reset','RDMA-306')
def _(): return many('io',4,1,lambda c:[(H,c.ev[0][2],{}),(H,b'',{'rst':1})])
@tcase('80789','RDMA-307')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(1,CID,0xffffffff,c12=127)))),i+1)]
@tcase('80788','RDMA-307')
def _(): c=con('adm'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(6,CID,0x80000000,c10=1)))),i+1)]
@tcase('143284','RDMA-308')
def _(): return many('io',60,0.05,lambda c:[(H,b'',{'fin':1}),(S,b'',{'fin':1})])
@tcase('89481','RDMA-311')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(2,CID,4096,c12=7))),(S,r2t(CID,TAG,0,4096))),i+2)]
@tcase('89973','RDMA-312')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(1,CID,65536,c12=127))),(S,c2h(CID,0,b'B'*512))),i+2)]
@tcase('89482','RDMA-313')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(8,CID,0,c12=7))),(S,c2h(CID,0,b'B'*512))),i+2)]
@tcase('89480 completion','RDMA-314')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(2,CID,4096,c12=7))),(S,c2h(CID,0,b'B'*512)),(S,cqe(CID))),i+3)]
@tcase('89480 success flag','RDMA-314')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(2,CID,4096,c12=7))),(S,c2h(CID,0,b'B'*512,ok=True))),i+2)]
@tcase('146326','RDMA-315')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(1,CID,65536,c12=127))),(S,r2t(CID,TAG,0,0xfffff000))),i+2)]
def asend(data,tl=None,cid=CID): m=bytearray(sq(0x7f,cid,len(data) if tl is None else tl,1)); m[4]=5; m[41:44]=b'\1\1\xe9'; m[44:48]=P('<I',len(data) if tl is None else tl); return capsule(bytes(m),data)
def arecv(al,cid=CID): m=bytearray(sq(0x7f,cid,al)); m[4]=6; m[41:44]=b'\1\1\xe9'; m[44:48]=P('<I',al); return capsule(bytes(m))
def auth(ft,n=0):
    """Authenticated connection, and the index of its n-th message of that type."""
    c=con('auth'); return c,[i for i in cmds(c,lambda m,d:m[0]==0x7f and m[4]==ft)][n]
def amsg(c,i): return cap(c.ev[i][2])[1]
@tcase('64319','RDMA-321')
def _(): c,i=auth(5,1); d=amsg(c,i); return [cutat(ins(c,i,(H,asend(d[:10]+P('<H',512)+d[12:16]+d[16:48]))),i+1)]
@tcase('72130','RDMA-322')
def _(): c,i=auth(6,1); return [cutat(ins(c,i,(H,arecv(1))),i+1)]
@tcase('98725','RDMA-322')
def _(): c,i=auth(6,0); return [cutat(ins(c,i,(H,arecv(40))),i+1)]
@tcase('90230 short','RDMA-323')
def _(): c,i=auth(5,0); d=amsg(c,i); return [cutat(ins(c,i,(H,asend(d[:12]))),i+1)]
@tcase('90230 lists','RDMA-323')
def _(): c,i=auth(5,0); d=amsg(c,i); return [cutat(ins(c,i,(H,asend(d[:10]+b'\xff\xff'+d[12:]))),i+1)]
@tcase('139155','RDMA-324')
def _(): c,i=auth(5,1); return [cutat(ins(c,i,(H,asend(b'\0\2'+amsg(c,i)[2:]))),i+1)]
@tcase('139401','RDMA-325')
def _(): c,i=auth(5,0); return [cutat(ins(c,i,(H,asend(b'\1'))),i+1)]
@tcase('99851','RDMA-326')
def _():
    c,i=auth(5,0); d=amsg(c,i); xs=[]
    for k in range(12): xs+=[(H,asend(d)),(S,cqe(CID))]
    return [cutat(ins(c,i,*xs),i+len(xs))]
def pset(v,cid=CID): m=bytearray(sq(0x7f,cid)); m[4]=0; m[40]=0; m[44:48]=P('<I',0x14); m[48:52]=P('<I',v); return capsule(bytes(m))
@tcase('100100','RDMA-327')
def _(): c,i=auth(5,0); return [cutat(ins(c,i,(H,pset(0x460001))),i+1)]
@tcase('100100 halfway','RDMA-327')
def _(): c,i=auth(5,1); return [cutat(ins(c,i,(H,pset(0x460001))),i+1)]
def quiet(c,i): c.ev=c.ev[:i]; t=c.ev[-1][0]; c.ev+=[(t+7,H,b'',{'fin':1}),(t+7.6,H,b'',{'rst':1})]; return [c]
@tcase('90228 refused','RDMA-331')
def _(): c=con('adm'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(6,CID,4096,c10=5,c11=2<<24))),(S,cqe(CID,0x4002))),i+2)]
@tcase('90228 no answer','RDMA-331')
def _(): c=con('adm'); i=setup(c); return quiet(ins(c,i,(H,capsule(sq(6,CID,4096,c10=5,c11=2<<24)))),i+1)
@tcase('80813','RDMA-332')
def _(): c=con('adm'); i=setup(c); return quiet(ins(c,i,(H,capsule(sq(6,CID,4096,c10=7)))),i+1)
@tcase('99675 feature','RDMA-333')
def _(): c=con('adm'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(9,CID,c10=0x0f,c11=0xffffffff)))),i+1)]
@tcase('99675 connect','RDMA-333')
def _(): c=con('adm'); i=cmds(c,lambda m,d:m[0]==0x7f and m[4]==1)[0]; m,d=cap(c.ev[i][2]); c.ev[i]=(c.ev[i][0],H,capsule(le(m,48,0xffffffff),d),{}); return [cutat(c,i+1)]
def fdp(log): c=con('adm'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(2,CID,len(log),c10=0x20|(len(log)//4-1)<<16,c11=1))),(S,c2h(CID,0,log)),(S,cqe(CID))),i+3)]
def fdplog(num,size,ds): return P('<HBBIQ',num-1,0,0,size,0)+b''.join(P('<HBBIHHIQI',d,0x80,0,1,4,8,1,4096,0)+b'\0'*(max(d,64)-28) for d in ds)
@tcase('97433 zero descriptor','RDMA-334')
def _(): return fdp(fdplog(2,176,[80,0]))
@tcase('97433 past the end','RDMA-334')
def _(): return fdp(fdplog(3,96,[80]))
@tcase('100099 small log','RDMA-334')
def _(): return fdp(fdplog(1,8,[80]))
@tcase('146045','RDMA-335')
def _():
    a,b=con('adm'),con('adm'); dt=b.ev[-1][0]-b.ev[0][0]+1; b.ev=[(t+dt,h,x,o) for t,h,x,o in b.ev]
    i=cmds(b,lambda m,d:m[0]==6 and m[40]==1)[0]; j=next(j for j in range(i,len(b.ev)) if b.ev[j][2][0]==7); x=b.ev[j][2]; assert x[24+111]==1
    b.ev[j]=(b.ev[j][0],S,be(x,24+111,3,1),{}); return [a,b]
@tcase('64320 over TCP','RDMA-114')
def _():
    c=con('disc'); i=cmds(c,lambda m,d:m[0]==2 and m[40]==0x70 and L64(m,48)[0]>0)[0]; m,_=cap(c.ev[i][2])
    c.ev[i]=(c.ev[i][0],H,capsule(le(m,48,1<<18,8)),{}); return [cutat(c,i+1)]
@tcase('64320 far, over TCP','RDMA-114')
def _(): c=con('disc'); i=cmds(c,lambda m,d:m[0]==2 and m[40]==0x70)[0]; m,_=cap(c.ev[i][2]); c.ev[i]=(c.ev[i][0],H,capsule(le(m,48,0x7fffffff0000,8)),{}); return [cutat(c,i+1)]
@tcase('139149 over TCP','RDMA-113')
def _(): c=con('disc'); i=cmds(c,lambda m,d:m[0]==0x7f and m[4]==1)[0]; m,d=cap(c.ev[i][2]); c.ev[i]=(c.ev[i][0],H,capsule(le(m,44,0,2),d),{}); return [cutat(c,i+1)]
# ---- added in 0.3.0
@tcase('50717 unknown command','RDMA-301')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,h2c(b'\x99\0',b'\xff\xff',0,b'A'*512))),i+1)]
@tcase('50717 wrong tag','RDMA-302')
def _(): return _w((H,h2c(CID,b'\xff\xff',0,b'A'*512)))
@tcase('5178 with digests','RDMA-306')
def _(): return many('dio',4,1,lambda c:[(H,c.ev[0][2],{}),(H,b'',{'rst':1})])
def _r(kind,*xs,**k): c=con(kind); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(2,CID,4096,c12=7),**k)),*xs),i+1+len(xs))]
@tcase('21927 completion','RDMA-317')
def _(): return _r('dio',(S,be(cqe(CID,dig=3),2,255,1)),dig=3)
@tcase('21927 read data','RDMA-317')
def _(): return _r('dio',(S,be(c2h(CID,0,b'B'*512,dig=3),2,128,1)),dig=3)
@tcase('38264 repeated','RDMA-318')
def _(): return _w((S,r2t(CID,TAG,0,65536)))
@tcase('38264 second part early','RDMA-318')
def _(): c=con('io'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(1,CID,65536,c12=127))),(S,r2t(CID,TAG,0,32768)),(H,h2c(CID,TAG,0,b'A'*16384)),(S,r2t(CID,b'\6\0',32768,32768))),i+4)]
@tcase('48686 data digest','RDMA-316')
def _(): return _r('dio',(S,c2h(CID,0,b'B'*4096,dig=3,bad=True)),dig=3)
@tcase('48686 header digest','RDMA-316')
def _(): x=cqe(CID,dig=3); c=con('dio'); i=setup(c); return [cutat(ins(c,i,(H,capsule(sq(0,CID),dig=3)),(S,x[:-1]+bytes([x[-1]^1]))),i+2)]
def iologin(ctl,*xs,kind='io'):
    """An I/O queue login that names controller ctl (None = the real one), after its admin queue opened, then xs."""
    a,c=con('adm'),con(kind); i=next(i for i,(t,h,x,o) in enumerate(c.ev) if h and x[0]==4); m,d=cap(c.ev[i][2])
    if ctl is not None: d=le(d,16,ctl,2)
    t=max(a.ev[-1][0],c.ev[i][0])+.01; k=t-c.ev[0][0]; c.ev=[(q+k,h,x,o) for q,h,x,o in c.ev[:i]]; t=c.ev[-1][0]
    c.ev+=[(t+.001,H,capsule(m,d),{})]+[(t+.002+z,h,x(m[2:4]) if callable(x) else x,o) for z,h,x,o in xs]; return a,c
qlate=[(7,H,b'',{'fin':1}),(7.6,H,b'',{'rst':1})]
def upto(a,n=8): return [cutat(a,min(n,len(a.ev)))]                                  # the admin queue, still open
def pair(ctl,*xs): a,c=iologin(ctl,*xs); return upto(a)+[c]
@tcase('4652 reserved number','RDMA-336')
def _(): return pair(0xffff)
@tcase('4652 refused','RDMA-336')
def _(): return pair(0x1234,(0,S,lambda cid:cqe(cid,0x4182,0x10010),{}))
@tcase('4652 no answer','RDMA-336')
def _(): return pair(0x1234,*qlate)
@tcase('4652 closed controller, no answer','RDMA-336')
def _():
    a,c=iologin(None,*qlate); a=upto(a)[0]; t=a.ev[-1][0]; a.ev+=[(t+.001,H,b'',{'fin':1}),(t+.002,S,b'',{'fin':1})]; return [a,c]
# ---- iWARP frames
def mpa(req,pd=b'',bits=0x5002,v2=b'\0\x80\0\0',n=None):
    d=(v2 if bits&0x1000 else b'')+pd; return (R.MPA_REQ if req else R.MPA_REP)+P('>HH',bits,len(d) if n is None else n)+d
def fpdu(op,rest,data=b'',last=True,ver=0x140,ln=None,tagged=None):
    ctl=ver|op|(0x4000 if last else 0)|(0x8000 if (op in (0,2) if tagged is None else tagged) else 0); b=P('>H',ctl)+rest+data
    b=P('>H',len(b) if ln is None else ln)+b; b+=b'\0'*(-len(b)%4); return b+P('<I',crc32c(b))
def fsend(msg,msn,inv=None,size=1400):
    out=[]; o=0
    while True:
        d=msg[o:o+size]; last=o+size>=len(msg); out.append(fpdu(4 if inv is not None else 3,P('>IIII',inv or 0,0,msn,o),d,last)); o+=size
        if last: return out
def reseal(x,**k):
    """Rebuild a frame from its fields, with a new CRC."""
    n=U16(x,0)[0]; b=bytes(x[:2+n]); b+=b'\0'*(-len(b)%4); return b+P('<I',crc32c(b))
def iwarp(frames,mode='4',tags=0,mss=1448,rdsport=None):
    """The services of a RoCE capture, re-played over iWARP."""
    r=record(frames); cons={}; order=[]; msn={}
    for c in r._pend.values():
        if not c.hs: continue
        k=Con(c.cli,c.srv,c.port or 5000,[(c.t0,H,mpa(True,c.req[:200]),{}),(c.t0+1e-4,S,mpa(False,c.rep[:200]),{})]); cons[id(c)]=k; order.append(k)
    for t,c,host,msg,x in r.all:
        k=cons.get(id(c))
        if k is None: continue
        t=max(t,k.ev[1][0]+1e-4)
        if msg is None: k.ev.append((t,S,fpdu(0,P('>IQ',x[0],0),x[1]),{}))
        else:
            n=msn[(id(k),host)]=msn.get((id(k),host),0)+1; k.ev+=[(t,host,f,{}) for f in fsend(msg,n,x)]
    return tcp(order,mode,tags,mss)
def icon(f='w_nvme',k=None):
    cs=streams(f); c=next(c for c in cs if k is None or k(c)); return c
def ifind(c,op,host,k=0): return [i for i,(t,h,x,o) in enumerate(c.ev) if h==host and x[:4]!=b'MPA ' and x[3]&15==op][k]
I={}
def icase(name,code,also=()):
    def d(fn): I[name]=(code,set(also),fn); return fn
    return d
def mut(c,i,x,keep=False,**o): c.ev[i]=(c.ev[i][0],c.ev[i][1],x,o); return [c if keep else cutat(c,i+1)]
@icase('64102 write','RDMA-171')
def _(): c=icon(); i=ifind(c,0,S); return mut(c,i,fpdu(0,c.ev[i][2][4:16],ln=0))
@icase('64102 send','RDMA-171')
def _(): c=icon(); i=ifind(c,3,H); return mut(c,i,fpdu(3,c.ev[i][2][4:20],ln=17))
@icase('64102 read request','RDMA-171')
def _(): c=icon('w_nfs'); i=ifind(c,1,S); return mut(c,i,fpdu(1,c.ev[i][2][4:46],ln=20))
@icase('23242 opcode','RDMA-172')
def _(): c=icon(); i=ifind(c,3,H); return mut(c,i,reseal(be(c.ev[i][2],3,0x4f,1)))
@icase('23242 DDP version','RDMA-172')
def _(): c=icon(); i=ifind(c,3,H); return mut(c,i,reseal(be(c.ev[i][2],2,0x43,1)))
@icase('23242 RDMAP version','RDMA-172')
def _(): c=icon(); i=ifind(c,3,H); return mut(c,i,reseal(be(c.ev[i][2],3,0x83,1)))
@icase('64268','RDMA-173')
def _():
    c=icon('w_nfs'); i=ifind(c,2,H); x=c.ev[i][2]; n=U32(c.ev[ifind(c,1,S)][2],32)[0]; t=c.ev[i][0]
    c.ev=c.ev[:i]+[(t+k*1e-6,H,fpdu(2,x[4:16],b'C'*1400,last=False),{}) for k in range(n//1400+2)]; return [c]
def req(x,**o): c=icon(); return [Con(c.cli,c.srv,c.port,[(c.ev[0][0],H,x,o)])]
@icase('74345 revision','RDMA-174')
def _(): return req(mpa(True,b'\0'*32,bits=0x5007))
@icase('74345 length','RDMA-174')
def _(): return req(mpa(True,b'\0'*32,n=0xffff))
@icase('74345 trailing','RDMA-174')
def _(): return req(mpa(True,b'\0'*32)+b'\xcc'*16)
@icase('74345 key','RDMA-174')
def _(): return req(b'MPA ID Req Fram\0'+P('>HH',0x5002,0))
@icase('98323','RDMA-175')
def _(): c=icon(); i=ifind(c,3,H); return mut(c,i,c.ev[i][2],seg=(18,1,1))
@icase('98323 read request','RDMA-175')
def _(): c=icon('w_nfs'); i=ifind(c,1,S); return mut(c,i,c.ev[i][2],seg=(40,3))
@icase('99302','RDMA-176')
def _(): return req(mpa(True,b'\0'*6,bits=0x4001))
def hs(c,v2=b'\0\x80\0\0',v2r=None): return [(c.ev[0][0],H,mpa(True,c.ev[0][2][24:],v2=v2),{}),(c.ev[0][0]+1e-3,S,mpa(False,c.ev[1][2][24:],v2=v2r or v2),{})]
@icase('143285 silent','RDMA-177')
def _(): c=icon(); t=c.ev[0][0]; return [Con(c.cli,c.srv,c.port,hs(c,b'\x80\x80\x80\0')+[(t+15,S,b'',{'fin':1}),(t+15.6,S,b'',{'rst':1})])]
@icase('99166','RDMA-178')
def _(): c=icon(); return [Con(c.cli,c.srv,18634,[(c.ev[0][0],H,mpa(True,b'\x0a\x09\0\2\x0a\x09\0\1\4\1'+b'\0'*20),{})])]
@icase('45898','RDMA-179')
def _(): c=icon(); t=c.ev[0][0]; return [Con(c.cli,c.srv,c.port,[(t+k*0.05,H,c.ev[0][2],{}),(t+k*0.05+1e-3,H,b'',{'rst':1})]) for k in range(55)]
@icase('key guessing','RDMA-201')
def _():
    c=icon(); t=c.ev[0][0]; term=fpdu(7,P('>IIIIBBH',0,2,1,0,0x11,1,0xc000)); return [Con(c.cli,c.srv,c.port,[(t+k+j*1e-3,h,x,{}) for j,(h,x) in enumerate([(H,c.ev[0][2]),(S,c.ev[1][2]),(H,c.ev[2][2]),(S,term)])]) for k in range(4)]
@icase('refused','RDMA-202')
def _(): c=icon(); t=c.ev[0][0]; return [Con(c.cli,c.srv,c.port,[(t+k*0.5,H,c.ev[0][2],{}),(t+k*0.5+1e-3,S,mpa(False,bits=0x6001),{})]) for k in range(22)]
@icase('99563 over iWARP','RDMA-153')
def _(): c=icon(); t=c.ev[0][0]; pd=mpa(True,b'\0'*8); return [Con(c.cli,c.srv,5445,[(t+k,H,pd,{}),(t+k+1e-3,S,mpa(False),{}),(t+k+2e-3,H,b'',{'fin':1}),(t+k+3e-3,S,b'',{'fin':1})]) for k in range(6)]
@icase('50136','RDMA-170')
def _(): c=icon(); c.ev[1]=(c.ev[1][0],S,c.ev[1][2],{'seg':(20,)}); return [cutat(c,6)]
@icase('50136 inside the header','RDMA-170')
def _(): c=icon(); c.ev[1]=(c.ev[1][0],S,c.ev[1][2],{'seg':(9,)}); return [cutat(c,6)]
@icase('52513','RDMA-174')
def _(): c=icon(); return [Con(c.cli,c.srv,c.port,[(1.0,H,mpa(True,b'\0'*32,bits=0x5007),{}),(1.001,H,b'',{'fin':1})])]
Z={}  # filled below: name -> (code or None, builder(mode, tags)); traffic that needs several packets or two transports
IWARP_SKIP={'139231','98257','89530 v4'}        # RoCE-only shape; handshake sizes; needs the real inline limit
def iwarp_ok(name): return CASES[name][2]=='svc' and name not in IWARP_SKIP
# ================================================================ legal traffic right at the edge of each rule: must stay silent
N={}
def ncase(name):
    def d(fn): N[name]=fn; return fn
    return d
def _ins(kind,*xs,cut=True): c=con(kind); i=setup(c); ins(c,i,*xs); return [cutat(c,i+len(xs))] if cut else [c]
@ncase('write data in four PDUs')
def _(): return _ins('io',(H,capsule(sq(1,CID,65536,c12=127))),(S,r2t(CID,TAG,0,65536)),*[(H,h2c(CID,TAG,k*16384,b'A'*16384)) for k in range(4)],(S,cqe(CID)))
@ncase('two writes at once, answered crosswise')
def _():
    b=b'\x78\0'; return _ins('io',(H,capsule(sq(1,CID,65536,c12=127))),(H,capsule(sq(1,b,65536,c12=127))),(S,r2t(CID,TAG,0,65536)),(S,r2t(b,b'\x06\0',0,65536)),(H,h2c(b,b'\x06\0',0,b'A'*65536)),(H,h2c(CID,TAG,0,b'A'*65536)),(S,cqe(b)),(S,cqe(CID)))
@ncase('command number reused at once')
def _(): return _ins('io',*[x for k in range(5) for x in ((H,capsule(sq(2,CID,512))),(S,c2h(CID,0,b'B'*512,ok=True)),(H,capsule(sq(1,CID,8192,c12=15))),(S,r2t(CID,TAG,0,8192)),(H,h2c(CID,TAG,0,b'A'*8192)),(S,cqe(CID)))])
@ncase('read in pieces')
def _(): return _ins('io',(H,capsule(sq(2,CID,8192,c12=15))),(S,c2h(CID,0,b'B'*4096)),(S,c2h(CID,4096,b'B'*4096)),(S,cqe(CID)))
@ncase('read that failed with no data')
def _(): return _ins('io',(H,capsule(sq(2,CID,8192,c12=15))),(S,cqe(CID,0x281)))
@ncase('admin reply shorter than its buffer')
def _(): return _ins('adm',(H,capsule(sq(2,CID,4096,c10=2))),(S,c2h(CID,0,b'\0'*512)),(S,cqe(CID)))
@ncase('write zeroes and flush')
def _(): return _ins('io',(H,capsule(sq(8,CID,0,c12=7))),(S,cqe(CID)),(H,capsule(sq(0,CID))),(S,cqe(CID)))
@ncase('dataset management')
def _(): return _ins('io',(H,capsule(sq(9,CID,16,1),b'\0'*16)),(S,cqe(CID)))
@ncase('32 MiB write')
def _(): return _ins('io',(H,capsule(sq(1,CID,32<<20,c12=0xffff))),(S,r2t(CID,TAG,0,1<<20)))
@ncase('request for exactly the whole write')
def _(): return _ins('io',(H,capsule(sq(1,CID,65536,c12=127))),(S,r2t(CID,TAG,0,65536)))
@ncase('one aborted connection')
def _(): return many('io',2,1,lambda c:[(H,c.ev[0][2],{}),(H,b'',{'rst':1})])
@ncase('response read, then closed')
def _(): return many('io',6,1,lambda c:[(H,c.ev[0][2],{}),(S,c.ev[1][2],{}),(H,b'',{'fin':1}),(S,b'',{'fin':1})])
@ncase('49 probes in 10 s')
def _(): return many('io',49,0.1,lambda c:[(H,b'',{'fin':1}),(S,b'',{'fin':1})])
@ncase('slow port probes')
def _(): return many('io',90,1.0,lambda c:[(H,b'',{'rst':1})])
@ncase('128 I/O queues at once')
def _(): return many('io',128,0.01,lambda c:[(h,x,{}) for t,h,x,o in c.ev[:4]])
@ncase('challenge buffer of 48, result buffer of 16')
def _(): c,i=auth(6,0); m,_d=cap(c.ev[i][2]); c.ev[i]=(c.ev[i][0],H,arecv(48,m[2:4]),{}); j=[k for k in cmds(c,lambda m,d:m[0]==0x7f and m[4]==6)][1]; m,_d=cap(c.ev[j][2]); c.ev[j]=(c.ev[j][0],H,arecv(16,m[2:4]),{}); return [cutat(c,j+1)]
@ncase('nine negotiations in a minute')
def _():
    c,i=auth(5,0); d=amsg(c,i); xs=[]
    for k in range(9): xs+=[(H,asend(d)),(S,cqe(CID))]
    return [cutat(ins(c,i,*xs),i+len(xs))]
@ncase('host reports an authentication failure')
def _(): c,i=auth(5,1); return [cutat(ins(c,i,(H,asend(b'\0\xf0'+amsg(c,i)[2:6]+b'\1\1'))),i+1)]
@ncase('shutdown before authentication')
def _(): c,i=auth(5,0); return [cutat(ins(c,i,(H,pset(0x464000))),i+1)]
@ncase('zoned Identify, answered')
def _(): return _ins('adm',(H,capsule(sq(6,CID,4096,c10=5,c11=2<<24))),(S,c2h(CID,0,b'\0'*4096)),(S,cqe(CID)))
@ncase('plain command-set Identify, refused')
def _(): return _ins('adm',(H,capsule(sq(6,CID,4096,c10=5))),(S,cqe(CID,0x4002)))
@ncase('command-set namespace list, answered')
def _(): return _ins('adm',(H,capsule(sq(6,CID,4096,c10=7))),(S,c2h(CID,0,b'\0'*4096)),(S,cqe(CID)))
@ncase('largest valid keep-alive')
def _(): return _ins('adm',(H,capsule(sq(9,CID,c10=0x0f,c11=4294966296))),(S,cqe(CID)))
@ncase('valid placement log')
def _(): return fdp(fdplog(2,16+80+96,[80,96]))
@ncase('header of a placement log only')
def _(): return fdp(fdplog(2,16+80+96,[80,96])[:16])
@ncase('same controller type after reconnect')
def _(): a,b=con('adm'),con('adm'); dt=b.ev[-1][0]-b.ev[0][0]+1; b.ev=[(t+dt,h,x,o) for t,h,x,o in b.ev]; return [a,b]
@ncase('discovery log read to its last entry')
def _(): return [con('disc')]
def raw(port,*xs,cli=None): c=icon(); t=c.ev[0][0]; return [Con(c.cli,c.srv,port,[(t+k*1e-3,h,x,{}) for k,(h,x) in enumerate(xs)])]
@ncase('TLS on the NVMe port')
def _(): return raw(4420,(H,b'\x16\x03\x01\x02\0\x01\0\x01\xfc\x03\x03'+bytes(range(200))),(S,b'\x16\x03\x03\0\x7a'+bytes(range(122))),(H,b'\x17\x03\x03\x04\0'+os.urandom(1024)),(S,b'\x17\x03\x03\x04\0'+os.urandom(1024)))
@ncase('HTTP on 8009')
def _(): return raw(8009,(H,b'GET / HTTP/1.1\r\nHost: x\r\n\r\n'),(S,b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'))
@ncase('a server that speaks first')
def _(): return raw(20049,(S,b'220 ready\r\n'),(H,b'HELO x\r\n'),(S,b'250 ok\r\n'))
@ncase('SMB over plain TCP on 5445')
def _(): return raw(5445,(H,b'\0\0\0\x44\xfeSMB'+b'\0'*64),(S,b'\0\0\0\x44\xfeSMB'+b'\0'*64))
@ncase('random bytes on every watched port')
def _(): return [c for p in R.TCP_PORTS for c in raw(p,*[(k%2==0,os.urandom(700)) for k in range(40)])]
@ncase('read answered in full, in many frames')
def _():
    c=icon('w_nfs'); i=ifind(c,2,H); x=c.ev[i][2]; n=U32(c.ev[ifind(c,1,S)][2],32)[0]; t=c.ev[i][0]; f=[]; o=0
    while o<n: k=min(1400,n-o); o+=k; f.append((t+o*1e-9,H,fpdu(2,x[4:16],b'C'*k,last=o==n),{}))
    c.ev=c.ev[:i]+f; return [c]
@ncase('header split after its first 16 bytes')
def _(): c=icon(); i=ifind(c,3,H); return mut(c,i,c.ev[i][2],seg=(16,))
@ncase('header split by a full-size segment')
def _():
    c=icon(); i=ifind(c,3,H); m=c.ev[i][2]; k=1430-len(m); t=c.ev[i][0]; big=fpdu(3,m[4:20],b'\0'*(k-24-2 if (k-24)%4 else k-24)); c.ev=c.ev[:i]+[(t,H,fpdu(0,b'\0'*12,b'\0'*1408)+m,{'seg':(1448,)})]; return [c]
@ncase('largest private data')
def _(): return req(mpa(True,b'\0'*252))
@ncase('older revision without enhanced data')
def _(): return req(mpa(True,b'\0'*32,bits=0x4001))
@ncase('peer-to-peer mode, then traffic after 9 s')
def _(): c=icon(); t=c.ev[0][0]; return [Con(c.cli,c.srv,c.port,hs(c,b'\x80\x80\x80\0')+[(t+9,H,c.ev[2][2],{}),(t+20,S,b'',{'fin':1}),(t+20.6,S,b'',{'rst':1})])]
@ncase('quiet connection without peer-to-peer mode')
def _(): c=icon(); t=c.ev[0][0]; return [Con(c.cli,c.srv,c.port,hs(c)+[(t+15,S,b'',{'fin':1}),(t+15.6,S,b'',{'rst':1})])]
@ncase('request that is never answered')
def _(): c=icon(); t=c.ev[0][0]; return [Con(c.cli,c.srv,c.port,[c.ev[0],(t+10,H,b'',{'fin':1}),(t+10.1,S,b'',{'fin':1})])]
@ncase('49 connection requests in 10 s')
def _(): c=icon(); t=c.ev[0][0]; return [Con(c.cli,c.srv,c.port,[(t+k*0.1,H,c.ev[0][2],{}),(t+k*0.1+1e-3,H,b'',{'rst':1})]) for k in range(49)]
@ncase('two access errors')
def _():
    c=icon(); t=c.ev[0][0]; term=fpdu(7,P('>IIIIBBH',0,2,1,0,0x11,1,0xc000)); return [Con(c.cli,c.srv,c.port,[(t+k+j*1e-3,h,x,{}) for j,(h,x) in enumerate([(H,c.ev[0][2]),(S,c.ev[1][2]),(H,c.ev[2][2]),(S,term)])]) for k in range(2)]
def allow(c,n): c.ev[0]=(c.ev[0][0],H,le(c.ev[0][2],12,n),c.ev[0][3]); return c      # host accepts n more requests for data at once
@ncase('two requests for data, answered in order')
def _():
    c=allow(con('io'),1); i=setup(c); xs=((H,capsule(sq(1,CID,65536,c12=127))),(S,r2t(CID,TAG,0,32768)),(S,r2t(CID,b'\x06\0',32768,32768)),(H,h2c(CID,TAG,0,b'A'*32768)),(H,h2c(CID,b'\x06\0',32768,b'A'*32768)),(S,cqe(CID))); return [cutat(ins(c,i,*xs),i+len(xs))]
@ncase('second request for data after the first is answered')
def _(): return _ins('io',(H,capsule(sq(1,CID,65536,c12=127))),(S,r2t(CID,TAG,0,32768)),(H,h2c(CID,TAG,0,b'A'*32768)),(S,r2t(CID,TAG,32768,32768)),(H,h2c(CID,TAG,32768,b'A'*32768)),(S,cqe(CID)))
@ncase('write cancelled before its data, number reused')
def _(): return _ins('io',(H,capsule(sq(1,CID,65536,c12=127))),(S,r2t(CID,TAG,0,65536)),(S,cqe(CID,7)),(H,capsule(sq(1,CID,65536,c12=127))),(S,r2t(CID,b'\x09\0',0,65536)))
@ncase('odd header length without digests')
def _(): return _r('io',(S,be(cqe(CID),2,255,1)))
@ncase('good digests from the target')
def _(): return _r('dio',(S,c2h(CID,0,b'B'*4096,dig=3)),(S,cqe(CID,dig=3)),dig=3)
@ncase('I/O login to the open controller, no answer')
def _(): return pair(None,*qlate)
@ncase('I/O login refused for another reason')
def _(): return pair(None,(0,S,lambda cid:cqe(cid,0x4191),{}))
@ncase('I/O login refused over the host name')
def _(): return pair(None,(0,S,lambda cid:cqe(cid,0x4182,0x10200),{}))
@ncase('I/O login accepted for a controller opened before the capture')
def _(): return pair(0x1234,(0,S,lambda cid:cqe(cid),{}),*qlate)
@ncase('I/O login seen without any admin queue')
def _(): return [iologin(0x1234,*qlate)[1]]
def rd(lba,c12): return _ins('io',(H,capsule(sq(2,CID,512,c10=lba,c12=c12))),(S,c2h(CID,0,b'\0'*512)),(S,cqe(CID)))
@ncase('disk read of block 32')
def _(): return rd(0x20,0)
@ncase('forced disk read of block 112')
def _(): return rd(0x70,1<<30)
def marked(c):
    """The same iWARP connection with both sides asking for MPA markers."""
    pos={True:0,False:0}; out=[]
    for t,h,x,o in c.ev:
        if x[:4]==b'MPA ': out.append((t,h,be(x,16,U16(x,16)[0]|0x8000,2),o)); continue
        y=b''; i=0
        while i<len(x):
            r=pos[h]%512
            if r==0: y+=P('>HH',0,i); pos[h]+=4; continue
            k=min(512-r,len(x)-i); y+=x[i:i+k]; i+=k; pos[h]+=k
        out.append((t,h,y,o))
    return Con(c.cli,c.srv,c.port,out)

# ================================================================ FCoE: real host-to-host and fabric sessions, and frames built from them
HOST,HOST2,SWITCH,EVIL=(bytes.fromhex(x) for x in ('525400000002','5254000000aa','000dec112233','02badbadbad0'))
SWN,FABN,FCMAP,FID=P('>Q',0x2064000dec112233),P('>Q',0x2064000dec112200),b'\x0e\xfc\0',b'\x64\0\x20'
VNM=FCMAP+FID; ALLE=bytes.fromhex('011018010001')
def tagf(f,vids): return f[:12]+b''.join(P('>HH',0x8100 if i==len(vids)-1 else 0x88a8,v) for i,v in enumerate(vids))+f[12:]
def dsc(t,b): return bytes([t,(len(b)+2)//4])+b
def fipf(dst,src,op,sub,d,fl=0x8001): return (dst+src+b'\x89\x14'+P('>BBHBBHH',0x10,0,op,0,sub,len(d)//4,fl)+d).ljust(60,b'\0')
def adv(src=SWITCH,sw=SWN,fab=FABN,vf=0): return fipf(ALLE,src,1,2,dsc(1,b'\0\x80')+dsc(2,src)+dsc(4,b'\0\0'+sw)+dsc(5,P('>HB',vf,0)+FCMAP+fab)+dsc(12,b'\0\0'+P('>I',8000)),0x8025)
def cvl(src=SWITCH,sw=SWN,extra=b'',vn=True): return fipf(HOST,src,3,2,dsc(2,src)+dsc(4,b'\0\0'+sw)+(dsc(11,VNM+b'\0'+FID+b'\x20\0'+HOST) if vn else b'')+extra)
def keep(src): return fipf(SWITCH,src,3,1,dsc(2,src))
def fcf(dst,src,rctl,did,sid,typ,pay,ox=1,seq=0): h=bytes([rctl])+did+b'\0'+sid+bytes([typ])+b'\x29\0\0\0\0'+P('>HHHI',seq,ox,0xffff,0)+pay; h+=b'\0'*(-len(h)%4); return dst+src+b'\x89\x06'+b'\0'*13+b'\x2e'+h+P('<I',zlib.crc32(h))+b'\x42\0\0\0'
def login(src,wwpn=b'\x20\0\x52\x54\0\0\0\2'): return fipf(SWITCH,src,2,1,dsc(7,b'\0\0'+b'\x22\xff\xff\xfe\0\0\0\0\x01\x29\0\0\0\0\0\0\0\1\xff\xff\0\0\0\0'+b'\4\0\0\0'+b'\0'*16+wwpn+b'\0'*88)+dsc(2,b'\0'*6))
def prli(acc,ty=8,fl=0x21,ln=20,spp=16,ox=9): a,b=(b'\0\0\1',b'\0\0\2'); m=bytes([2 if acc else 0x20,spp])+P('>H',ln)+bytes([ty,0,fl,0])+b'\0'*12; mac=lambda i:b'\x0e\xfd\0'+i; return fcf(mac(b),mac(a),0x23,b,a,1,m,ox) if acc else fcf(mac(a),mac(b),0x22,a,b,1,m,ox)
def fpin(tag,cnt,n,pre=b''):
    at=28 if tag==0x20001 else 24; body=P('>QQ',1,2)+b'\0'*(at-16)+P('>I',cnt)+b'\0'*8*n; d=pre+P('>II',tag,len(body))+body
    return fcf(VNM,SWITCH,0x22,FID,b'\xff\xff\xfd',1,b'\x16\0\0\0'+P('>I',len(d))+d)
def cmd(src=VNM,sid=FID,typ=8,rctl=6): return fcf(SWITCH,src,rctl,b'\x64\0\x30',sid,typ,b'\0'*32)
def rsp(dst=VNM): return fcf(dst,SWITCH,7,FID,b'\x64\0\x30',8,b'\0'*24)
A3=[(0,adv()),(8,adv()),(16,adv()),(24,adv()),(32,adv())]
F={ # name: (code or None, [(time, frame)])
 '63890':('RDMA-181',[(0,cvl(extra=b'\x80\0\0\0'))]),
 '63890 vendor type':('RDMA-181',[(0,cvl(extra=b'\xf1\0\0\0'))]),
 '47308':('RDMA-182',[(0,prli(0)),(.1,prli(1,0x40))]),
 '47308 NVMe answer to a SCSI login':('RDMA-182',[(0,prli(0)),(.1,prli(1,0x28))]),
 '47308 request not seen':('RDMA-182',[(0,prli(1,0xff))]),
 '63889 link':('RDMA-183',[(0,fpin(0x20001,256,4))]),
 '63889 congestion':('RDMA-183',[(0,fpin(0x20003,0xffffffff,1))]),
 '63889 second descriptor':('RDMA-183',[(0,fpin(0x20001,5,4,P('>II',0x20004,16)+b'\0'*16))]),
 'clear from a stranger':('RDMA-205',A3+[(33,cvl(EVIL))]),
 'clear naming another switch':('RDMA-205',A3+[(33,cvl(sw=b'\x20\x64'+b'\x99'*6))]),
 'clear while still serving':('RDMA-205',A3+[(33,cvl()),(33.1,rsp()),(33.5,rsp())]),
 'second switch, same name':('RDMA-206',A3+[(33,adv(EVIL))]),
 'second switch, new fabric':('RDMA-206',A3+[(33,adv(EVIL,b'\x20\1'+b'\x77'*6,b'\x20\1'+b'\x88'*6))]),
 'identity in use twice':('RDMA-207',[(0,login(HOST)),(5,login(HOST2)),(13,keep(HOST))]),
 'identity claimed in turn':('RDMA-207',[(0,login(HOST)),(5,login(HOST2)),(9,login(HOST))]),
 'address not granted':('RDMA-208',[(0,cmd(sid=b'\x64\0\x21'))]),
 'address not granted, host to host':('RDMA-208',[(0,cmd(src=b'\x0e\xfd\0\0\0\1',sid=b'\0\0\2'))]),
 'known switch takes another identity':('RDMA-206',A3+[(33,adv(EVIL,b'\x20\1'+b'\x77'*6)),(34,adv(EVIL))]),
 '63889 no names at all':('RDMA-183',[(0,fpin(0x20003,300,0))]),
 '47308 first type past the table':('RDMA-182',[(0,prli(0)),(.1,prli(1,9))]),
 '63890 first ignorable type, last field':('RDMA-181',[(0,fipf(HOST,SWITCH,3,2,dsc(2,SWITCH)*7+b'\x80\0'+b'\0\0'))]),
 # legal look-alikes
 'scsi answer to an nvme login':(None,[(0,prli(0,0x28)),(.1,prli(1,8))]),
 'same switch announces the same again':(None,A3+[(33,adv(EVIL,b'\x20\1'+b'\x77'*6)),(41,adv(EVIL,b'\x20\1'+b'\x77'*6))]),
 'announcement without a name':(None,A3+[(33,fipf(ALLE,EVIL,1,2,dsc(5,P('>HB',0,0)+FCMAP+b'\x20\1'+b'\x88'*6)))]),
 'announcement without a fabric':(None,A3+[(33,fipf(ALLE,EVIL,1,2,dsc(4,b'\0\0'+SWN)))]),
 'announcement with a short fabric':(None,A3+[(33,fipf(ALLE,EVIL,1,2,dsc(4,b'\0\0'+SWN)+dsc(5,b'\0'*6)))]),
 'clear with a short host field':(None,A3+[(33,fipf(HOST,SWITCH,3,2,dsc(11,VNM))),(34,rsp())]),
 'login with a short field':(None,[(0,login(HOST)),(5,fipf(SWITCH,HOST2,2,1,dsc(7,login(HOST)[26:76]))),(13,keep(HOST))]),
 'login reply':(None,[(0,login(HOST)),(5,HOST+SWITCH+login(HOST)[12:19]+b'\2'+login(HOST)[20:]),(13,keep(HOST))]),
 'later frame of a notice':(None,[(0,fcf(VNM,SWITCH,0x22,FID,b'\xff\xff\xfd',1,fpin(0x20001,999,1)[52:-8],seq=1))]),
 'notice bytes in storage data':(None,[(0,fcf(VNM,SWITCH,0x22,FID,b'\xff\xff\xfd',8,fpin(0x20001,999,1)[52:-8]))]),
 'ordinary clear':(None,A3+[(33,cvl()),(33.1,rsp()),(33.2,rsp()),(35,login(HOST)),(36,rsp())]),
 'clear, login request missed':(None,A3+[(33,cvl()),(35,HOST+SWITCH+login(HOST)[12:19]+b'\2'+login(HOST)[20:]),(36,rsp())]),
 'clear, whole login missed':(None,A3+[(33,cvl()),(36,fcf(VNM,SWITCH,0x23,FID,b'\xff\xff\xfc',1,b'\2'+b'\0'*115)),(37,rsp())]),
 'clear, only name service seen':(None,A3+[(33,cvl()),(36,fcf(VNM,SWITCH,3,FID,b'\xff\xff\xfc',0x20,b'\1'+b'\0'*15)),(37,rsp())]),
 'clear, then other traffic':(None,A3+[(33,cvl()),(34,fcf(VNM,SWITCH,0,FID,b'\x64\0\x30',0,b'\0'*12))]),
 'clear with a vendor field':(None,A3+[(33,cvl(extra=b'\x80\1\0\0'))]),
 'zero length outside a clear':(None,[(0,fipf(ALLE,SWITCH,1,2,b'\x80\0\0\0'))]),
 'zero length, critical type':(None,[(0,cvl(extra=b'\x10\0\0\0'))]),
 'padding after the fields':(None,[(0,cvl(vn=False)+b'\x80\0'*20)]),
 'clear, no switch seen yet':(None,[(0,cvl(EVIL))]),
 'clear just after start':(None,[(0,adv()),(8,cvl(EVIL))]),
 'clear, old switch long gone':(None,A3+[(100,cvl(EVIL))]),
 'clear, then another host is served':(None,A3+[(33,cvl()),(34,rsp(FCMAP+b'\x64\0\x40'))]),
 'served again long after a clear':(None,A3+[(33,cvl()),(63.5,rsp())]),
 'clear for every host':(None,A3+[(33,cvl(vn=False)),(34,rsp())]),
 'second port of one switch':(None,A3+[(33,adv(SWITCH[:5]+b'\x34'))]),
 'redundant switch, same fabric':(None,A3+[(33,adv(EVIL,b'\x20\1'+b'\x77'*6))]),
 'other virtual fabric':(None,A3+[(33,adv(EVIL,b'\x20\1'+b'\x77'*6,b'\x20\1'+b'\x88'*6,5))]),
 'replaced switch':(None,A3+[(100,adv(EVIL))]),
 'scsi login':(None,[(0,prli(0)),(.1,prli(1,8))]),
 'nvme login':(None,[(0,prli(0,0x28)),(.1,prli(1,0x28))]),
 'nvme answer, request not seen':(None,[(0,prli(1,0x28))]),
 'refused type':(None,[(0,prli(0)),(.1,prli(1,0x40,0x02))]),
 'reply to another request':(None,[(0,cmd(typ=1,rctl=0x22)),(.1,fcf(VNM,SWITCH,0x23,FID,b'\x64\0\x30',1,b'\2\x10\0\x14\x40\0\x21\0'+b'\0'*12))]),
 'fabric login reply':(None,[(0,fcf(VNM,SWITCH,0x23,FID,b'\xff\xff\xfe',1,b'\2\0\0\0\x20\x20\1\0'+b'\xff'*108))]),
 'link notice':(None,[(0,fpin(0x20001,4,4))]),'congestion notice':(None,[(0,fpin(0x20003,0,0))]),'large notice':(None,[(0,fpin(0x20001,250,250))]),
 'other notice':(None,[(0,fpin(0x20004,0xffff,2))]),
 'adapter moved to a new host':(None,[(0,login(HOST)),(500,login(HOST2)),(508,keep(HOST2))]),
 'adapter back after an hour':(None,[(0,login(HOST)),(5,login(HOST2)),(3600,login(HOST))]),
 'keep-alive in flight':(None,[(0,login(HOST)),(5,login(HOST2)),(5.5,keep(HOST))]),
 'two adapters, two names':(None,[(0,login(HOST)),(5,login(HOST2,b'\x20\0\x52\x54\0\0\0\xaa')),(13,keep(HOST))]),
 'login again':(None,[(0,login(HOST)),(5,login(HOST)),(13,keep(HOST))]),
 'granted address':(None,[(0,cmd())]),'server-chosen MAC':(None,[(0,cmd(src=HOST))]),'first login over FCoE':(None,[(0,cmd(sid=b'\0\0\0',typ=1,rctl=0x22))]),
 'switch on the well-known MAC':(None,[(0,cmd(src=b'\x0e\xfc\0\xff\xff\xfe',sid=b'\x64\0\x30'))]),
}
def fcoe(name,vids=()): return [(t,tagf(f,vids)) for t,f in F[name][1]]
def fclean(name,vids=()): return [(t,tagf(f,vids)) for t,f in roce(name)]

# ================================================================ RTRS with RNBD, and SMC-R: whole sessions, edited
def zcase(name,code=None):
    def d(fn): Z[name]=(code,fn); return fn
    return d
def tape(f,mode):
    """[[time, packet, bytes without checksum]] of a RoCE capture."""
    r=rec(f); return [[t,r.pk[n],r.pk[n].data[:-4]] for n,t,raw,o in r.frames if n in r.pk]
def reel(tp,mode,tags): return [(t,wrap(p,bytes(d),mode,tags) if p else d) for t,p,d in tp]
C2S=lambda p:p.src[-1]==2
isreq=lambda k,op=0x0b:lambda p,d:C2S(p) and p.op==op and len(d)==32*(op==0x0b)+16*(op==9)+k
def at(tp,fn,k=0): return [i for i,(t,p,d) in enumerate(tp) if fn(p,d)][k]
def bump(d,k=1): return d[:8]+P('>I',(U32(d,8)[0]&0xff000000)|(U32(d,8)[0]+k&0xffffff))+d[12:]
def edit(i,fn,after=True):
    """Play up to packet i, change it (or send the changed copy next), and stop there."""
    def go(tp): t,p,d=tp[i(tp)]; q=tp[:i(tp)+after]; return q+[[t+1e-3,p,x] for x in fn(bump(d) if after else d)]
    return go
def rtz(name,code,*steps,f='x_rtrs',nocm=False):
    def mk(mode,tags):
        tp=tape(f,mode)
        for s in steps: tp=s(tp)
        if nocm: tp=[x for x in tp if x[1] is None or x[1].op!=0x64]
        return reel(tp,mode,tags)
    Z[name]=(code,mk)
RD,WR=lambda tp:at(tp,isreq(56),30),lambda tp:at(tp,isreq(36,9),1)           # a disk read and a disk write, some way into the session
OPEN,CLOSE=lambda tp:at(tp,isreq(288)),lambda tp:at(tp,isreq(12))
sat=lambda o,v,n=2:lambda d:[le(d,len(d)-o,v,n)]
off=lambda d:U32(d,28 if d[0]==0x0b else 12)[0]&0x1ffff
rtz('97413 read','RDMA-163',edit(RD,lambda d:sat(22,off(d)+1)(d)))
rtz('legal: RTRS user header up to the very start',None,edit(RD,lambda d:sat(22,off(d))(d)))
rtz('97413 write','RDMA-163',edit(WR,lambda d:[le(d,len(d)-2,off(d)+1,2)],False))
rtz('97413 after joining late','RDMA-163',edit(RD,sat(22,0xffff)),nocm=True)
rtz('97413 header not last','RDMA-163',edit(RD,lambda d:[le(d,len(d)-22,0xffff,2)+b'\0'*16]))
rtz('64269','RDMA-164',edit(RD,sat(4,131073,4)))
rtz('legal: RTRS read of a whole buffer',None,edit(RD,sat(4,131072,4)))
rtz('64269 after joining late','RDMA-164',edit(RD,sat(4,(1<<19)+1,4)),nocm=True)
def cid1(p,d,n=[0]): return p.op==0x64 and (U16(d,36)[0]==0x10 and L16(d,20+24+140+36+6)[0]==1)
def early(keep,after=3.0):
    """The client opens one of its two connections, then says the session is complete."""
    def go(tp):
        i=at(tp,cid1); x=tp[i:i+3]; j=at(tp,lambda p,d:C2S(p) and p.op==4 and len(d)==12+272); k=at(tp,lambda p,d:not C2S(p) and p.op==2)
        q=[y for y in tp[:(k if keep else j)+1] if not any(y is z for z in x)]
        return q+[[tp[j][0]+after,tp[j][1],tp[j][2]]]                     # the client repeats itself
    return go
rtz('50062','RDMA-165',early(False))
rtz('legal: RTRS connection we did not see opening',None,early(True))
rtz('legal: RTRS server not yet answering',None,early(False,1.0))
rtz('139113','RDMA-166',edit(CLOSE,lambda d:[d]))
rtz('legal: RNBD close repeated by the network',None,edit(CLOSE,lambda d:[bump(d,-1)]))
rtz('legal: RNBD close of two devices',None,edit(CLOSE,lambda d:[le(d,len(d)-8,1,4)]))
def reopen(name,*pre):
    def go(tp):
        i=at(tp,isreq(12)) if pre else OPEN(tp); t,p,d=tp[i]; o=tp[OPEN(tp)][2]; h=32
        x=o[:h+6]+name+b'\0'*(255-len(name))+o[h+261:]; n=[]
        if pre==('twice',): n=[[t+.001,p,bytes(d[:8])+bump(o)[8:12]+o[12:]],[t+.002,p,bump(d,2)]]; n[0][2]=d[:4]+d[4:8]+bump(d)[8:12]+o[12:]
        else: n=[[t+.001,p,d[:8]+bump(d)[8:12]+x[12:]]]
        return tp[:i+1]+n
    return go
rtz('139114','RDMA-167',reopen(b'./dev/ram0'))
rtz('139114 doubled slash','RDMA-167',reopen(b'dev//ram0'))
rtz('legal: RNBD device opened again by the same name',None,reopen(b'dev/ram0'))
rtz('legal: RNBD device opened by another name after closing',None,reopen(b'./dev/ram0','closed'))
rtz('legal: RNBD device closed, opened and closed',None,reopen(b'','twice'))
SRV=lambda op,n:lambda tp:at(tp,lambda p,d:not C2S(p) and p.op==op and len(d)==n,12)
rtz('139573','RDMA-168',edit(SRV(5,24),lambda d:[be(d,12,0x20000000|512)]))
rtz('139573 by write','RDMA-168',edit(SRV(5,24),lambda d:[b'\x0b'+d[1:12]+b'\0'*16+P('>I',0x10000000|0x7ffff)]))
rtz('legal: RTRS last request of the queue',None,edit(SRV(5,24),lambda d:[be(d,12,0x2ff80000|511)]))
INFO=lambda tp:at(tp,lambda p,d:not C2S(p) and p.op==0)
rtz('139574','RDMA-169',edit(INFO,lambda d:[b'\x0b'+d[1:12]+b'\0'*16+P('>I',0x80000000)],False))
def rep(k,**kv):
    def go(tp):
        i=at(tp,lambda p,d:p.op==0x64 and U16(d,36)[0]==0x13,k); t,p,d=tp[i]; o=20+24+36
        for a,v in kv.items(): d=le(d,o+{'errno':4,'depth':6}[a],v,2)
        return tp[:i]+[[t,p,d]]
    return go
rtz('139581','RDMA-169',rep(0,depth=0))
rtz('legal: RTRS refusal has no queue',None,rep(0,depth=0,errno=104))
rtz('legal: RTRS queue size matters on the first connection',None,rep(1,depth=0))
# ---- SMC-R
def clcs(v6=False):
    """The handshake messages of the captured connections: [(time, from the client, bytes)] per connection."""
    out={}
    for t,f in roce('x_clc'):
        p,_=R.parse_l3(f,1); u=p.l4; c=C2S(p)
        if p.v6==v6: out.setdefault(U16(f,u+(0 if c else 2))[0],[]).append((t,c,f[u+(f[u+12]>>4)*4:u+p.plen]))
    return list(out.values())
def shake(evs,mode,tags,port=7200,sp=50000):
    """Handshake messages as TCP segments. The addresses inside follow the wrapping."""
    g=to6 if mode=='v6' else to4; a,b=g(V4MAP+b'\x0a\x09\0\2'),g(V4MAP+b'\x0a\x09\0\1'); q=[1000,9000]; out=[]
    for t,c,m in evs:
        if m[4] in (2,3) and len(m)>=41: m=m[:16]+g(m[16:32])+m[32:]
        out.append((t,tcpseg(a,b,sp,port,q[0],q[1],0x18,m,tags) if c else tcpseg(b,a,port,sp,q[1],q[0],0x18,m,tags))); q[not c]+=len(m)
    return out
def link(mode):
    tp=tape('x_smc',mode); g=to6 if mode=='v6' else to4
    return [[t,p,d[:24]+g(d[24:40])+d[40:] if p.op==4 and d[12]==0x22 else d] for t,p,d in tp]
def smz(name,code,msg,where=None,clc=True):
    def mk(mode,tags):
        tp=link(mode); i=at(tp,where or (lambda p,d:p.op==4 and d[12]==0xfe),3 if where is None else 0); t,p,d=tp[i]
        tp=tp[:i+1]+[[t+1e-3,p,bump(d)[:12]+msg]]; ev=[x for c in clcs() for x in shake(c,mode,tags,sp=50000+len(c)+int(c[0][0]*1000)%9000)] if clc else []
        return sorted(ev+reel(tp,mode,tags),key=lambda x:x[0])
    Z[name]=(code,mk)
delk=lambda n,room=9,fl=0,v=0x29: bytes([v])+P('<H',8+4*room)+bytes([fl,n,0,0,0])+b'\0\0\1\2'*room
addl=lambda n,room=1,fl=0,big=False,qp=0x99: b'\x22'+P('<H',72+16*room)+bytes([fl])+b'\x52\x54\0\0\0\1\0\0'+V4MAP+b'\x0a\x09\0\x0b'+qp.to_bytes(3,'big')+b'\2\3\0\0\5'+b'\0'*8+b'\x80\0'+b'\0'*24+P('>H' if big else '<H',n)+b'\0\0\1\2'*4*room
smz('80985','RDMA-191',delk(255)); smz('80985 one too many','RDMA-191',delk(10))
smz('80985 without the handshake','RDMA-191',delk(255),lambda p,d:p.op==4 and d[12]==0xfe and p.n==max(q.n for q in rec('x_smc').pk.values() if q.op==4 and q.data[12]==0xfe and q.src==p.src),clc=False)
smz('80986 link offer','RDMA-191',addl(2)); smz('80986 link offer, other byte order','RDMA-191',addl(255,big=True)); smz('80986 link answer','RDMA-191',addl(2,fl=0x80))
smz('80985 on the second link','RDMA-191',delk(255),lambda p,d:p.op==4 and p.src[-1]==11)
smz('legal: SMC nine keys deleted',None,delk(9)); smz('legal: SMC 200 keys deleted',None,delk(200,200)); smz('legal: SMC answer to a long key deletion',None,delk(255,fl=0x80))
smz('legal: SMC link offer with all its keys',None,addl(3,3)); smz('legal: SMC link offer refused',None,addl(255,fl=0xc0)); smz('legal: SMC version 1 key deletion',None,delk(255,v=9))
def clz(name,code,*evs,cut=0):
    def mk(mode,tags): return shake([(1.0+k*1e-3,c,m() if callable(m) else m) for k,(c,m) in enumerate(evs)],mode,tags)
    Z[name]=(code,mk)
prop=lambda k=0,**kv: (lambda: _prop(clcs()[0][0][2],kv))
def _prop(m,kv):
    for a,v in kv.items(): o,n={'len':(5,2),'types':(7,1),'area':(38,2),'v2':(50,2),'eids':(80,1),'isms':(81,1),'smcd':(86,2)}[a]; m=be(m,o,v,n)
    return m
def prop1(n,area=0): b=b'\xe2\xd4\xc3\xd9\1'+P('>H',52+area+17*n)+b'\x10'+b'\0'*30+P('>H',area)+b'\0'*area+b'\x0a\x09\0\0\x18\0\0'+bytes([n])+b'\0'*17*n+b'\xe2\xd4\xc3\xd9'; return b
acc=lambda: clcs()[0][1][2]
decl=lambda bits,v=2: b'\xe2\xd4\xc3\xd9\4'+P('>H',28)+bytes([v<<4|bits<<2])+b'\0'*8+P('>I',0x04000000)+b'\0'*4+b'\xe2\xd4\xc3\xd9'
clz('49571 area','RDMA-192',(1,prop1(1,41))); clz('49571 area, version 2','RDMA-192',(1,prop(area=0xffff))); clz('49571 prefixes','RDMA-192',(1,prop1(9)))
clz('legal: SMC proposal with 8 prefixes',None,(1,prop1(8,40)))
clz('49568 offset','RDMA-193',(1,prop(v2=173))); clz('49568 names','RDMA-193',(1,prop(eids=9))); clz('49568 devices','RDMA-193',(1,prop(isms=9)))
clz('legal: SMC proposal at every limit',None,(1,prop(eids=8,isms=8,smcd=288,area=40))); clz('legal: SMC extension at its last place',None,(1,lambda:prop(v2=172)()+b'\0'*80))
clz('legal: SMC proposal without version 2',None,(1,prop(types=0x28,v2=999))); clz('legal: SMC devices not offered',None,(1,prop(types=0x22,isms=99,smcd=999)))
clz('47408','RDMA-194',(1,prop(smcd=289)))
clz('57791','RDMA-195',(1,prop(len=653))); clz('57791 accept','RDMA-195',(1,prop()),(0,lambda:be(acc(),5,65535,2))); clz('legal: SMC longest message',None,(1,prop(len=652)))
clz('46027','RDMA-196',(1,prop()),(0,decl(2))); clz('legal: SMC plain refusal',None,(1,prop()),(0,decl(0)))
clz('legal: SMC refusal after the accept',None,(1,prop()),(0,acc),(0,decl(2))); clz('legal: SMC client gives up',None,(1,prop()),(0,acc),(1,decl(2)))
clz('legal: SMC refusal, start not seen',None,(0,decl(2)))
