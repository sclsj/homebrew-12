# Cflow fresh fixed inventory witness (not legacy, no retention)
This sibling was prepared offline against exact a8ceafa0cedad1a0c564f176ad25997434dd4f63. Add only these six new code/test paths and this document:
- .github/workflows/monterey-cflow-fixed-inventory-v3.yml
- scripts/hosted-cflow-fixed-inventory-v3.sh
- scripts/classify-cflow-fresh-inventory.py
- scripts/cflow-inventory-v3-telemetry.py
- tests/test-cflow-inventory-v3-telemetry.py
- tests/test-classify-cflow-fresh-inventory.py

The unchanged Cflow v2 source/readiness scripts, readiness lock and original fixtures in this scratch directory are dependencies already present at a8ceafa0, not changes to integrate. Independent test reconstruction verifies the exact immutable v2 worker SHA after deleting only the appended inventory block and substituting back the branch string. Original official Core trust, HTTPS source, exact GPL/GFDL bytes, resolution, stock source build, named tests, unchanged repour/audits, fixed metadata and receipt, cache hygiene and cleanup are preserved. The only new operational step is the classifier and private outcome-to-enum conversion after fixed readiness and before the existing cleanup. No artifact/cache/ZIP upload/download, off-host raw log transfer, old byte reuse, legacy Brew, publishing, or new ABI/native claim.

The definition only responds to a push changing locks/cflow-fixed-inventory-v3.active on the exact branch dot/monterey-fixed-cflow-inventory-v3. **No active marker supplied.** First stage the reviewed code without a marker. Only after a separate decision, add a regular nonexecutable file containing exactly the one line cflow-fixed-inventory-v3-once and a newline. Parent requires the event's before SHA matches the single local parent, the clean new head only adds that file, a matching tracked ordinary file/contents, and attempt 1. Mixed change, modified/reused marker, wrong version or unauthorized hosted metadata fail closed. The parent pins the worker, classifier, readiness checker, source guard, existing lock and two original fixtures before execution. Existing worker pins for the shared executor/resolver/staging stay in force.

The parent alone writes fixed annotations; a child never inherits extra FDs, Actions command-file environment or tokens. Worker stdout/stderr go to null. Private classifier JSON is at most 1 KiB and is projected strictly to a finite exit code; unexpected keys or values, duplicate keys, mismatched classifier exit and status, and malformed input collapse to inventory-result-refused. No output includes a filename, digest, raw counts, package/log bytes, or arbitrary error text. This prevents direct telemetry inheritance, not hostile same-UID filesystem discovery. A passing result means only that this fresh hosted archive had recognized source-exact families and cleanup completed; a later legacy job would require separate review/fresh build.

Local tests are worktree-only:
  PYTHONDONTWRITEBYTECODE=1 python3 tests/test-cflow-inventory-v3-telemetry.py
  PYTHONDONTWRITEBYTECODE=1 python3 tests/test-classify-cflow-fresh-inventory.py
Both passed alongside all three original v2 test suites (including actual exact GNU source/legal bytes), Bash syntax and byte-reconstruction tests. No GitHub Actions ran and no remotes were written.
