#!/usr/bin/env python3
import gzip
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "entr_prefetch", Path(__file__).resolve().parents[1] / "scripts/verify-entr-source-prefetch.py"
)
lane = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lane)
FIXTURE_NOTICE = b"fixture notice; no license claim"


def pack(notice=FIXTURE_NOTICE, extra=()):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for path,raw in ((lane.NOTICE, notice), *extra):
            file = tarfile.TarInfo(path)
            file.size = len(raw)
            tar.addfile(file, io.BytesIO(raw))
    return gzip.compress(out.getvalue())


class EntrPrefetch(unittest.TestCase):
    def test_exact_recipe_pins_url_hash_and_isc(self):
        recipe = (f'class Entr < Formula\n  url "{lane.URL}"\n  sha256 "{lane.SOURCE_SHA}"\n'
                  f'  license "{lane.LICENSE}"\n\n  livecheck do\n').encode()
        with patch.object(lane,"RECIPE_SHA",lane.sha(recipe)):
            lane.check_recipe(recipe)
            with self.assertRaisesRegex(ValueError,"recipe-pin-mismatch"):
                lane.check_recipe(recipe.replace(b"https",b"http"))
        for bad in (recipe.replace(b"https",b"http"), recipe.replace(b"ISC",b"MIT")):
            with patch.object(lane,"RECIPE_SHA",lane.sha(bad)):
                with self.assertRaisesRegex(ValueError,"wrong-pinned-recipe-field"):
                    lane.check_recipe(bad)
        self.assertEqual(lane.URL_KEY,"6291ada38cb58bc62fe9eaf55d6b0a98bff551bdf2bc6eb226c1706f364b5778")
        self.assertEqual(lane.CACHE_NAME,lane.URL_KEY+"--entr-5.9.tar.gz")

    def test_official_bytes_first_then_reviewed_notice(self):
        raw = pack()
        with patch.object(lane,"SOURCE_SIZE",len(raw)), patch.object(lane,"SOURCE_SHA",lane.sha(raw)), \
             patch.object(lane,"NOTICE_SIZE",len(FIXTURE_NOTICE)), patch.object(lane,"NOTICE_SHA",lane.sha(FIXTURE_NOTICE)):
            lane.check_source(raw)
            with self.assertRaisesRegex(ValueError,"official-source-byte-mismatch"):
                lane.check_source(b"?" + raw[1:])
            with self.assertRaisesRegex(ValueError,"wrong-exact-source-notice"):
                lane.checked_notice(pack(b"!" + FIXTURE_NOTICE[1:]))
            with self.assertRaisesRegex(ValueError,"unreviewed-source-tar-path"):
                lane.checked_notice(pack(extra=(("entr-5.9/../wrong",b"x"),)))
            with self.assertRaisesRegex(ValueError,"unreviewed-source-tar-path"):
                lane.checked_notice(pack(extra=((lane.NOTICE,FIXTURE_NOTICE),)))

    def test_replay_refuses_wrong_brew_path_wrong_cache_hit_and_extra(self):
        cache = Path("/test/exact-entr-cache")
        target = cache/"downloads"/lane.CACHE_NAME
        raw = pack()
        hit = b"\x1b[34m==>\x1b[0m \x1b[1mDownload locations\x1b[0m\n"+str(target).encode()+b"\n"
        with patch.object(lane,"cache_location",return_value=target), \
             patch.object(lane,"regular",return_value=raw), \
             patch.object(lane,"SOURCE_SIZE",len(raw)), patch.object(lane,"SOURCE_SHA",lane.sha(raw)), \
             patch.object(lane,"NOTICE_SIZE",len(FIXTURE_NOTICE)), patch.object(lane,"NOTICE_SHA",lane.sha(FIXTURE_NOTICE)), \
             patch.object(type(target),"is_dir",return_value=True), patch.object(type(target),"is_symlink",return_value=False), \
             patch.object(type(target),"iterdir",return_value=[target]):
            replay = lane.verify_replay(cache,str(target),hit)
            self.assertEqual(replay["scope"],"source-only")
            self.assertIs(replay["archive_or_release_admitted"],False)
            self.assertIs(replay["package_built_or_tested"],False)
            with self.assertRaisesRegex(ValueError,"brew-did-not-select"):
                lane.verify_replay(cache,str(cache/lane.NAME),hit)
            self.assertIs(replay["fulfilled_source_cache_path_verified"],True)
            path_bytes = str(target).encode()
            for alteration, reason in (
                (b"Download completed " + path_bytes + b"\n", "verbose-download-locations-heading-missing"),
                (b"Already downloaded: " + path_bytes + b"\n", "verbose-download-locations-heading-missing"),
                (path_bytes + b"\n", "verbose-download-locations-heading-missing"),
                (b"==> Download locations\n==> Download locations\n" + path_bytes + b"\n", "verbose-download-locations-heading-ambiguous"),
                (b"==> Download locations\n" + path_bytes + b"\n/other\n", "verbose-download-locations-not-one-path"),
                (b"==> Download locations\n", "verbose-download-locations-not-one-path"),
                (b"==> Download locations\nprefix " + path_bytes + b"\n", "verbose-fulfilled-cache-path-mismatch"),
                (b"==> Download locations\n" + path_bytes + b".incomplete\n", "verbose-fulfilled-cache-path-mismatch"),
                (b"==> Download locations\n\x1b[34m" + path_bytes + b"\x1b[0m\n", "verbose-fulfilled-cache-path-mismatch"),
                (b"\x1b[2K==> Download locations\n" + path_bytes + b"\n", "verbose-download-locations-heading-missing"),
            ):
                with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                    lane.verify_replay(cache,str(target),alteration)
            lane.verify_replay(cache,str(target),b"==> Download locations\r\n" + path_bytes + b"\r\n")
            with patch.object(type(target),"iterdir",return_value=[target.with_name("extra")]):
                with self.assertRaisesRegex(ValueError,"unexpected-download-cache-entries-missing-source"):
                    lane.verify_replay(cache,str(target),hit)
            with patch.object(lane,"regular",side_effect=OSError):
                with self.assertRaisesRegex(ValueError,"post-fetch-cache-entry-unavailable"):
                    lane.verify_replay(cache,str(target),hit)
            with patch.object(type(target),"iterdir",return_value=[target,target.with_name("extra")]):
                with self.assertRaisesRegex(ValueError,"unexpected-download-cache"):
                    lane.verify_replay(cache,str(target),hit)

    def test_seed_refuses_existing_cache_and_extra_transport_files(self):
        raw = pack()
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(lane,"SOURCE_SIZE",len(raw)), patch.object(lane,"SOURCE_SHA",lane.sha(raw)), \
             patch.object(lane,"NOTICE_SIZE",len(FIXTURE_NOTICE)), patch.object(lane,"NOTICE_SHA",lane.sha(FIXTURE_NOTICE)):
            root=Path(tmp).resolve()
            cache,transfer=root/"cache",root/"source"
            cache.mkdir()
            transfer.mkdir()
            payload=transfer/lane.NAME
            payload.write_bytes(raw)
            (transfer/"unexpected").write_bytes(b"x")
            with self.assertRaisesRegex(ValueError,"transport-must-contain-only"):
                lane.one_payload(transfer)
            (transfer/"unexpected").unlink()
            got=lane.seed(cache,lane.one_payload(transfer))
            self.assertEqual(got.read_bytes(),payload.read_bytes())
            with self.assertRaisesRegex(ValueError,"cache-not-empty"):
                lane.seed(cache,raw)
            payload.unlink()
            payload.symlink_to(got)
            with self.assertRaises(OSError):
                lane.one_payload(transfer)


if __name__ == "__main__":
    unittest.main(verbosity=2)
