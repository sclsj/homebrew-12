# Explicit one-time exact libedit Stage 2

Stage 1 [49868930670](https://github.com/sclsj/homebrew-12/actions/runs/49868930670) at `39aa27faa97956346a52117132808fc6281d2c0d` actually reported `same-run-provider-default-xcrun-exact`, digest `e9f4c92fb204ba398928199a4bec677dccfc8f8d8b2bb95620167b303d2b8130`. This full stage repeats the qualification on its own runner and never uses that digest as proof for new bytes.

## Integration and separate consent

Start only the genuine old branch `dot/monterey-libedit-runtime-witness`, originally `88ffe9da78a4b0c1697be585bb2bdd521dac9242`. Do not change its old workflow, driver, verifier, C caller, audit/record scripts, review lock or keg inspection utility. In the inert implementation commit add the files in this bundle and copy the following **exact immutable file bytes** from `39aa27faa97956346a52117132808fc6281d2c0d` into matching paths; the adapter independently hashes all before use:

- `scripts/probe-libedit-default-xcrun.py` — `10d873f8f5938905242a06ddd73ab7ebe03e41a81bc162000d77e50156ad8049`
- `scripts/probe-libedit-pinned-app-provider.py` — `a4b68681f431a57f1f032b3df20bbb6a2657e93faffda55a1df0a94b420598bd`
- `scripts/probe-libedit-main-exec.py` — `9f90d6eb80804650635f48e258b2050bede5609f14584933051f7c3ccf5f27ba`
- `scripts/probe-libedit-direct-provider-witness.py` — `cb7a18771ed9e7c055b13f6f9cc69bf536be07c1a5326aecafc8479fb1aecba3`
- `scripts/probe-libedit-direct-toolchain.py` — `72ba8c8f03344d61a67634304db89e2ba65053248d01cdc42bd069a87d9e1d11`

The existing old source job triggers only when its existing workflow or old shell driver changes; neither changes. The new full workflow triggers only upon addition of `locks/authorize-libedit-runtime-stage-two.json` in a **separate single-file commit**, explicitly approved for a first attempt. The consent file is deliberately not in this handoff. The workflow validates genuine push/HEAD/linear parent, checks the consent file is the only changed path, requires clean checkout and exact prior qualification, and refuses reruns. If authorized, the consent JSON must have exactly this shape with a new 32-character lowercase hexadecimal nonce:

```json
{
  "schema": 1,
  "intent": "one-explicit-disposable-libedit-source-witness",
  "prior_no_build": {
    "run_id": "49868930670",
    "head": "39aa27faa97956346a52117132808fc6281d2c0d",
    "digest": "e9f4c92fb204ba398928199a4bec677dccfc8f8d8b2bb95620167b303d2b8130"
  },
  "nonce": "<authorized 32 lowercase hexadecimal characters>"
}
```

## Exact stage behavior

1. On the true runtime ref before any old source/Brew work, confirm exact original driver/C/verifier/review and helper file bytes, original zero-environment Apple launcher and execution in the SHA-pinned signed app, matching live main UUID, fixed Apple provider and no competing image, exact old xcrun default clang and SDK 15.5 Settings hash before and after with no selectors or overrides. This adapter invokes the immutable audited provider **child** on genuine sterile initialization; no prior helper branch is spoofed or patched.
2. Before fetching or building, run a deterministic **non-build genuine launch sentinel** with only actual current GitHub flags + explicit old clean locale/PATH/deployment values. The immutable original verifier sees the actual runtime ref and its strict old environment checks. The passed audit argument is the already pinned review-lock JSON, deliberately missing `status`; accepting only its exact expected `KeyError("status")` proves its old checks reached audit parsing and that no C compilation or package operation took place. Any actual SDKROOT injection, host mismatch or different parsing outcome halts before source build. This fixture does not fake a receipt or serve as witness evidence.
3. The new disposable driver is an exact scoped copy of the prior old shell recipe path: same Brew/core pins, exact source and notice, same before/after inventory, no brewed curses/new deps, ordinary source install/build/bottle, inspect/linkage/tests, exact original Brew metadata, uninstall and ordinary same-original-byte repour, exact receipt and inspect/linkage/tests again. Additions are prequalification, sterile final adapter, private ephemeral cleanup and strict finite phase/result display. No force, source/path override, new dependency, official trust bypass, or changed bottle admission.
4. Immediately before unchanged verification, requalify app/provider/default xcrun on the same runner. In the actual signed app process use the original zero-mask child unchanged with the strict full environment, again observe exact Apple provider, and execute exact hashed original verifier bytes and argv in that process. The original verifier runs its own compiled C caller, which genuinely observes `dladdr(el_init)` tied to the actual poured libedit keg and same caller image list with the sole exact Apple system ncurses provider; no competing libedit/curses images, identical exact archived/audited dylib and UUID, and unchanged original receipt/source/metadata. Don't conflate this C caller's observation with the standalone Python process's separate tgetent lookup. Repeat Python actual app and launcher guard, all fixed files and default SDK/clang/provider after, then the original shell's final invariant checks.
5. Use original canonical successful JSON (exact archive, metadata, poured library, audit, source and recipe hashes) only to compute its report digest inside the job; delete private raw logs, source/bottle/audit/cache and result files. Return fixed phase/refusal or digest only. No upload or retention/publish, no SDK export, no changes to the daily Mac or original runtime gate, and no Monterey native/ABI/cache/release claim.

Offline verification: five fixture tests, Python 3.9 syntax, Bash workflow/driver syntax, YAML and inline parser compilation, plus line-for-line inspection of the limited copied-driver divergence. Hosted run intentionally not performed by design author.
