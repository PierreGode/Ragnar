"""Run a classic BPF program: in Python, and in the real kernel (attached to a local datagram socket)."""
import socket, struct
def run(prog, pkt):
    a=x=pc=0; mem=[0]*16
    def ld(off,n):
        if off<0 or off+n>len(pkt): raise EOFError
        return int.from_bytes(pkt[off:off+n],'big')
    try:
        while True:
            c,jt,jf,k=prog[pc]; pc+=1
            if c==0x06: return k
            elif c in (0x30,0x28,0x20): a=ld(k,{0x30:1,0x28:2,0x20:4}[c])
            elif c in (0x50,0x48,0x40): a=ld(x+k,{0x50:1,0x48:2,0x40:4}[c])
            elif c==0xb1: x=4*(ld(k,1)&15)
            elif c==0x01: x=k
            elif c==0x60: a=mem[k]
            elif c==0x02: mem[k]=a
            elif c==0x14: a=(a-k)&0xffffffff
            elif c==0x04: a=(a+k)&0xffffffff
            elif c==0x54: a&=k
            elif c==0x74: a>>=k
            elif c==0x0c: a=(a+x)&0xffffffff
            elif c==0x07: x=a
            elif c==0x87: a=x
            elif c==0x05: pc+=k
            elif c==0x15: pc+=jt if a==k else jf
            elif c==0x25: pc+=jt if a>k else jf
            elif c==0x35: pc+=jt if a>=k else jf
            elif c==0x45: pc+=jt if a&k else jf
            else: raise ValueError(hex(c))
    except EOFError: return 0
class Kernel:
    def __init__(s,prog,attach):
        s.a,s.b=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM); s.b.setblocking(False); attach(s.b,prog)
    def run(s,pkt):
        s.a.send(pkt)
        try: return len(s.b.recv(262144))
        except BlockingIOError: return 0
