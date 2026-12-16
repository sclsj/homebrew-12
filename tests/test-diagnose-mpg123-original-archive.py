import importlib.util
import io
import json
from pathlib import Path
import tarfile
import unittest

p=Path(__file__).resolve().parents[1]/"scripts/diagnose-mpg123-original-archive.py"
sp=importlib.util.spec_from_file_location("diag",p)
d=importlib.util.module_from_spec(sp);sp.loader.exec_module(d)

class Fixtures(unittest.TestCase):
    def setUp(self):
        self.m=d.checked()

    def test_digest_formula_target_and_cellar_are_distinct(self):
        m=self.m
        tag={"sha256":"a"*64,"local_filename":m.STEM+".tar.gz","filename":m.STEM+".tar.gz"}
        item={"formula":{"name":"mpg123","pkg_version":"1.34.1"},
              "bottle":{"cellar":m.CELLAR,"tags":{m.TARGET:tag}}}
        d.original_metadata(m,json.dumps({"mpg123":item}),"a"*64)
        for a,b,c in (("sha256","b"*64,"bottle-archive-digest-refused"),
                      ("local_filename","other-opaque","bottle-metadata-filenames-refused")):
            revised=item|{"bottle":item["bottle"]|{"tags":{m.TARGET:tag|{a:b}}}}
            with self.subTest(a=a),self.assertRaisesRegex(d.Classified,c):
                d.original_metadata(m,json.dumps({"mpg123":revised}),"a"*64)
        for change,why in (({"cellar":":any"},"bottle-fixed-location-refused"),
                           ({"tags":{"arm64_other":tag}},"bottle-metadata-target-refused")):
            with self.assertRaisesRegex(d.Classified,why):
                d.original_metadata(m,json.dumps({"mpg123":item|{"bottle":item["bottle"]|change}}),"a"*64)

    def test_static_module_and_path_failures_are_distinct(self):
        for member,expected in (
          ("../escape","bottle-member-path-refused"),
          (self.m.ROOT+"/lib/opaque.a","bottle-static-inventory-refused"),
          (self.m.ROOT+"/lib/private.so","bottle-module-inventory-refused")):
            buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode="w:gz") as tar:
                row=tarfile.TarInfo(member); row.size=3
                tar.addfile(row,io.BytesIO(b"bad"))
            with self.subTest(expected=expected),self.assertRaisesRegex(d.Classified,expected):
                d.classified_inventory(d.checked(),buf.getvalue())

if __name__=="__main__": unittest.main()
