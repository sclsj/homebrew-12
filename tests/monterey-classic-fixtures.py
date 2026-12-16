"""Synthetic Mach-O rows for benign Monterey ABI parser regression fixtures."""
import struct


def classic_image(commands,command_count,bind=b"",lazy=b"",*,data_size=4096,data_prot=3,
                  bind_off=None,alias_segments=False):
    # __TEXT and __DATA are file-backed. __LINKEDIT contains exact bind payloads.
    def segment(name,addr,size,off,length,prot):
        return struct.pack("<II16s4Q4I",0x19,72,name,addr,size,off,length,prot,prot,0,0)
    base=0x100000000
    payload=bind+lazy
    dyld=struct.pack("<12I",0x80000022,48,0,0,8192 if bind_off is None else bind_off,len(bind),
                     0,0,8192+len(bind),len(lazy),0,0)
    segs=(segment(b"__TEXT",base,4096,0,4096,5)+
          segment(b"__DATA",base if alias_segments else base+4096,data_size,4096,min(data_size,4096),data_prot)+
          segment(b"__LINKEDIT",base+8192,4096,8192,len(payload),1))
    cmds=segs+commands+dyld
    full=struct.pack("<8I",0xfeedfacf,0x0100000c,0,2,4+command_count,len(cmds),0x80,0)+cmds
    return full.ljust(8192,b"\0")+payload
