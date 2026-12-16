import contextlib
import io
import json
from pathlib import Path
import types
import unittest
import urllib.error
from email.message import Message
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
WORKFLOW=ROOT/".github/workflows/cheapglk-historical-evidence-49866764178.yml"
y=WORKFLOW.read_text()
code=y.split("          python3 - <<'PY'\n",1)[1].split("\n          PY\n",1)[0]
m=types.ModuleType("historical")
exec(compile("\n".join(line[10:] for line in code.splitlines()),str(WORKFLOW),"exec"),m.__dict__)

START="2026-12-16T18:03:09Z"
STOP="2026-12-16T18:04:18Z"

def fixture():
    a,b,c="a"*64,"b"*64,"c"*64
    out={
        "archive_sha256":a,"bottle_sha256":b,"metadata_sha256":c,
        "compiler_version_sha256":a,"consumer_link_map_sha256":b,
        "consumer_sha256":c,"final_import_inventory_sha256":b,"poured_receipt_sha256":c,
        "status":m.SUCCESS,"core_sha":m.CORE,"source_sha256":m.SOURCE,"recipe_sha256":m.RECIPE,
        "runtime_dependency_closure_sha256":m.NO_DEPS,
        "exact_map_members_witnessed":True,"hosted_consumer_passed":True,
        "same_archive_missing_callback_refused":True,"monterey_abi_verified":False,
        "monterey_export_resolution_performed":False,"monterey_runtime_verified":False,
        "publication_admitted":False,"import_rows":17,"sdk_packed":0x000f0500,
        "member_sha256":{name:a for name in m.MEMBERS},
        "sbom_pour_proof":{
            "brew_commit":m.BREW,"brew_version":"7.0.19","core_commit":m.CORE,"formula_version":"1.0.7",
            "recipe_sha256":m.RECIPE,"poured_receipt_sha256":c,
            "sbom_equivalence":"cheapglk-1.0.7-pinned-brew-7.0.19-receipt-creation-bytes-only",
            "original_sbom_sha256":a,"poured_sbom_sha256":b,
        },
    }
    return out


def transcript(obj=None):
    out=json.dumps(obj or fixture(),sort_keys=True)
    body=[
        '2026-12-16T18:03:09.0012345Z echo "PRIVATE-DO-NOT-RELAY"',
        '2026-12-16T18:04:17.0000001Z '+out,
        '2026-12-16T18:04:17.0000002Z hosted_environment=github-hosted-macos-15-arm64',
        '2026-12-16T18:04:17.0000003Z ordinary_source_formula_test=passed',
        '2026-12-16T18:04:17.0000004Z ordinary_poured_formula_test=passed',
        '2026-12-16T18:04:17.0000005Z hosted_macos_build_sha256='+'d'*64,
        '2026-12-16T18:04:17.0000006Z brew_git_sha='+m.BREW,
        '2026-12-16T18:04:19.0000000Z Post job cleanup',
    ]
    return ("\n".join(body)+"\n").encode()


def metadata():
    a={"id":m.RUN,"head_sha":m.HEAD,"head_branch":m.BRANCH,"path":m.PATH,"workflow_id":m.WORKFLOW,
       "status":"completed","conclusion":"success","run_attempt":1,"event":"push","name":m.WORKFLOW_NAME,
       "repository":{"id":m.REPO_ID},"head_repository":{"id":m.REPO_ID}}
    b={"id":m.JOB,"run_id":m.RUN,"head_sha":m.HEAD,"head_branch":m.BRANCH,"run_attempt":1,
       "name":"cold-evidence","status":"completed","conclusion":"success","labels":["macos-15"],
       "runner_group_name":"GitHub Actions","workflow_name":m.WORKFLOW_NAME,
       "steps":[{"name":m.STEP,"number":3,"status":"completed","conclusion":"success",
                 "started_at":START,"completed_at":STOP}]}
    return a,b,{"total_count":0,"artifacts":[]}


class HistoryReaderTest(unittest.TestCase):
    def test_exact_record_projection_never_echoes_unselected_line(self):
        result,host=m.parse_records(transcript(),START,STOP)
        self.assertEqual(result,fixture())
        self.assertEqual(host,"d"*64)
        output=io.StringIO()
        with contextlib.redirect_stdout(output):
            m.safe_output(result,host)
        self.assertEqual(len(output.getvalue().splitlines()),4)
        self.assertNotIn("PRIVATE",output.getvalue())
        self.assertIn('"candidate_bytes_retained":false',output.getvalue())

    def test_wrong_macos_or_run_attempt_or_nonzero_artifact_retention(self):
        a,b,c=metadata()
        self.assertEqual(m.pins(a,b,c),(START,STOP))
        cases=((a|{"path":"wrong"},b,c),(a|{"run_attempt":2},b,c),(a,b|{"labels":["ubuntu-latest"]},c),
               (a,b|{"id":m.JOB+1},c),(a,b,{"total_count":1,"artifacts":[{}]}))
        for args in cases:
            with self.assertRaises(m.Refuse):
                m.pins(*args)

    def test_duplicate_reordered_or_wrong_time_records_refused(self):
        raw=transcript()
        dup=raw.splitlines()[1]+b"\n"
        for bad in (raw.replace(dup,dup+dup),
                    raw.replace(b"ordinary_poured_formula_test=passed",b"ordinary_source_formula_test=passed"),
                    raw.replace(b"18:04:17.",b"19:04:17."),
                    raw.replace(b"brew_git_sha=",b"other_sha=")):
            with self.assertRaises(m.Refuse):
                m.parse_records(bad,START,STOP)

    def test_unknown_field_false_evidence_wrong_receipt_pin_refused(self):
        for change in ({"private_path":"secret"}, {"monterey_abi_verified":True},{"hosted_consumer_passed":1},
                       {"member_sha256":{}},{"poured_receipt_sha256":"a"*64}):
            with self.assertRaises(m.Refuse):
                m.parse_records(transcript(fixture()|change),START,STOP)

    def test_signed_storage_get_has_no_github_bearer(self):
        data=transcript()
        local=io.BytesIO(data)
        local.status=200
        local.headers=Message()
        local.headers["Content-Type"]="text/plain"
        local.headers["Content-Length"]=str(len(data))
        def redirect(host):
            msg=Message()
            msg["Location"]=f"https://{host}/ac/opaque?sig=PRIVATE"
            return urllib.error.HTTPError("https://api.github.com/",302,"Found",msg,io.BytesIO())
        auth={"Authorization":"Bearer PRIVATE"}
        with patch.object(m,"req",side_effect=[redirect("productionresultssa32.blob.core.windows.net"),local]) as req:
            self.assertEqual(m.job_log(auth),data)
        second=req.call_args_list[1].args[1]
        self.assertNotIn("Authorization",second)
        with patch.object(m,"req",side_effect=redirect("productionresultssa32.blob.core.windows.net.evil.invalid")) as req:
            with self.assertRaisesRegex(m.Refuse,"storage-host"):
                m.job_log(auth)
        self.assertEqual(req.call_count,1)


if __name__=="__main__":
    unittest.main()
