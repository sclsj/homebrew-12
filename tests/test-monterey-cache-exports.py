import json
from pathlib import Path
from runpy import run_path

_m = run_path(str(Path(__file__).resolve().parents[1] / "scripts/extract-monterey-cache-exports.py"))
inventory, cache_hash, main = [_m[k] for k in ("inventory", "cache_hash", "main")]


import struct
import unittest

BASE=0x180000000
IMAGE="/usr/lib/libFixture.dylib"
UUID1="11"*16
UUID2="22"*16
TRIE=b"\x00\x01_entry\0\x0a"+b"\x02\x00\x01\x00"

def cache_fixture(*,split=False,arch="arm64e",trie=TRIE):
    main=bytearray(8192)
    linked_vm=BASE+(0x4400 if split else 0x1200)
    linked_file=0x400 if split else 0x1200
    def header(part,va,uid):
        sig=f"dyld_v1  {arch}".encode().ljust(16,b"\0")
        part[:16]=sig
        struct.pack_into("<2I",part,16,512,1)
        part[88:104]=bytes.fromhex(uid)
        struct.pack_into("<I",part,216,1)
        struct.pack_into("<Q",part,224,BASE)
        struct.pack_into("<I",part,364,0x0c0607)
        struct.pack_into("<3Q2I",part,512,va,len(part),0,7,5)
    header(main,BASE,UUID1)
    struct.pack_into("<2I",main,448,600,1)
    struct.pack_into("<3Q2I",main,600,BASE+0x800,0,0,680,0)
    encoded=IMAGE.encode()+b"\0"
    main[680:680+len(encoded)]=encoded
    cmds=b""
    id_size=(24+len(encoded)+7)&~7
    cmds+=struct.pack("<6I",0xd,id_size,24,0,0,0)+encoded.ljust(id_size-24,b"\0")
    cmds+=struct.pack("<II16s4Q4I",0x19,72,b"__LINKEDIT",linked_vm,4096,
                      linked_file,len(trie),1,1,0,0)
    cmds+=struct.pack("<4I",0x80000033,16,linked_file,len(trie))
    mh=struct.pack("<8I",0xfeedfacf,0x0100000c,2,6,3,len(cmds),0x80,0)+cmds
    main[0x800:0x800+len(mh)]=mh
    if split:
        sub=bytearray(4096)
        header(sub,BASE+0x4000,UUID2)
        struct.pack_into("<2I",main,392,720,1)
        struct.pack_into("<16sQ",main,720,bytes.fromhex(UUID2),0x4000)
        sub[linked_file:linked_file+len(trie)]=trie
        buffers=[main,sub]
    else:
        main[linked_file:linked_file+len(trie)]=trie
        buffers=[main]
    bufs=list(map(bytes,buffers))
    lock={"schema":1,"layout":"apple-dyld-955-subcache-v1","arch":arch,
          "os_version":"12.6.7","os_build":"21G651","providers":[IMAGE],
          "files":[{"name":name,"uuid":uid,"sha256":cache_hash(buf)}
                   for name,uid,buf in zip(("cache","cache.1"),(UUID1,UUID2),bufs)]}
    return lock,bufs

def rewrite_main(lock,bufs,off,fmt,*values):
    new=bytearray(bufs[0])
    struct.pack_into(fmt,new,off,*values)
    bufs[0]=bytes(new)
    lock["files"][0]["sha256"]=cache_hash(bufs[0])

class CacheInventoryTest(unittest.TestCase):
    def test_monolithic_and_split_cache_exact_names(self):
        for split in (False,True):
            lock,bufs=cache_fixture(split=split)
            r=inventory(lock,bufs)
            self.assertEqual(r["providers"][IMAGE]["exports"],["_entry"])
            self.assertEqual(r["provenance"]["os_version"],"12.6.7")
            self.assertEqual(len(r["provenance"]["files"]),len(bufs))
            self.assertFalse(r["missing_or_unverified"])

    def test_requested_missing_path_must_not_be_called_complete(self):
        lock,bufs=cache_fixture()
        other="/usr/lib/not_cached.dylib"
        lock["providers"].append(other)
        r=inventory(lock,bufs)
        self.assertNotIn(other,r["providers"])
        self.assertIn("not present",r["missing_or_unverified"][other])

    def test_digest_and_uuid_are_separate_checks(self):
        lock,bufs=cache_fixture()
        lock["files"][0]["sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"digest mismatch"):
            inventory(lock,bufs)
        lock["files"][0]["sha256"]=cache_hash(bufs[0])
        lock["files"][0]["uuid"]="0"*32
        with self.assertRaisesRegex(ValueError,"UUID mismatch"):
            inventory(lock,bufs)

    def test_version_and_platform_are_verified_from_cache_header(self):
        for off,value in ((364,0x0d0000),(216,2)):
            lock,bufs=cache_fixture()
            rewrite_main(lock,bufs,off,"<I",value)
            with self.assertRaisesRegex(ValueError,"platform or packed OS"):
                inventory(lock,bufs)

    def test_subcache_pairing_must_verify_main_uuid_and_vm_offset(self):
        for off,fmt,arg,err in ((720,"<16s",bytes.fromhex(UUID1),"UUID order"),
                                (736,"<Q",0x5000,"VM offset")):
            lock,bufs=cache_fixture(split=True)
            rewrite_main(lock,bufs,off,fmt,arg)
            with self.assertRaisesRegex(ValueError,err):
                inventory(lock,bufs)

    def test_unavailable_trie_stays_unverified(self):
        lock,bufs=cache_fixture(trie=b"")
        r=inventory(lock,bufs)
        self.assertFalse(r["providers"])
        self.assertIn("export trie",r["missing_or_unverified"][IMAGE])

    def test_bad_segment_or_image_table_cannot_pass(self):
        lock,bufs=cache_fixture()
        rewrite_main(lock,bufs,448,"<I",0x7fffffff)
        with self.assertRaisesRegex(ValueError,"image table"):
            inventory(lock,bufs)

    def test_overlap_in_maps_is_rejected(self):
        lock,bufs=cache_fixture(split=True)
        rewrite_main(lock,bufs,736,"<Q",4096)
        new=bytearray(bufs[1])
        struct.pack_into("<Q",new,512,BASE+4096)
        bufs[1]=bytes(new)
        lock["files"][1]["sha256"]=cache_hash(bufs[1])
        with self.assertRaisesRegex(ValueError,"overlapping"):
            inventory(lock,bufs)

    def test_cli_reads_pinned_split_fixture(self):
        import hashlib
        import subprocess
        import sys
        import tempfile
        lock, bufs = cache_fixture(split=True)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for entry, data in zip(lock["files"], bufs):
                (root / entry["name"]).write_bytes(data)
            pin = root / "lock.json"
            pin.write_text(json.dumps(lock))
            script = Path(__file__).resolve().parents[1] / "scripts/extract-monterey-cache-exports.py"
            result = subprocess.run([sys.executable, str(script), str(root), "--lock", str(pin),
                                     "--lock-sha256", hashlib.sha256(pin.read_bytes()).hexdigest()],
                                    text=True, capture_output=True, check=True)
        report = json.loads(result.stdout)
        self.assertEqual(report["providers"][IMAGE]["exports"], ["_entry"])
        self.assertEqual(report["missing_or_unverified"], {})

    def test_cli_independently_rejects_wrong_cache_lock_digest(self):
        import contextlib,io,sys
        from unittest.mock import patch
        lock,_=cache_fixture()
        raw=json.dumps(lock).encode()
        out=io.StringIO()
        with patch.object(sys,"argv",["extract-monterey-cache-exports.py","/not-opened",
                                      "--lock","lock.json","--lock-sha256","0"*64]), \
             patch.object(Path,"open",return_value=io.BytesIO(raw)), \
             contextlib.redirect_stdout(out):
            self.assertEqual(main(),1)
        self.assertIn("lock digest mismatch",out.getvalue())


if __name__ == "__main__":
    unittest.main()
