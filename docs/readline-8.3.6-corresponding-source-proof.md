# Exact GNU Readline 8.3.6 source-input verification

This verifier is deliberately separate from the generic source attacher and any bottle, admission, upload or publication tools. It opens and hashes original files; it does not run Brew, Ruby, GNU patch, a shell, or network requests. Replay of the six already authenticated GNU context diffs is performed on source file bytes in memory only. It proves the exact reviewed source-input set and patch application, not a binary’s provenance or legal compliance of any release.

- Pinned [Homebrew formula](https://github.com/sclsj/homebrew-core/blob/a3533922a798949706845bbaf0a03f642ef1f7da/Formula/r/readline.rb), SHA-256 `acc766d0e99685a772b79a4400bf7d0021fb019720080635c111d57b4cbef47b`. The parser verifies that exact byte digest before reading literal source/version/license declarations, the ordered `%w` patch-checksum block, and the pinned `:p0` cherry-pick URL template; it does not evaluate Ruby. The exact source-only directory must contain just the [GNU Readline 8.3 release archive](https://ftp.gnu.org/gnu/readline/readline-8.3.tar.gz) and [official GNU patches 001–006](https://ftp.gnu.org/gnu/readline/readline-8.3-patches/), in their original named bytes. No repacked tar, extracted file, receipt, metadata, symlink, hardlink, or miscellaneous file is admitted into that directory.
- Formula license: `GPL-3.0-or-later`. Exact GNU notice inside the source archive: `readline-8.3/COPYING`, 35,147 bytes, SHA-256 `8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903`; preserved after all six patches.
- The real inputs exercised full, non-fuzzy preimages. In patch 006 the unique exact `display.c` hunk shifted by -3 lines; all earlier hunks matched their running positions. Final patchlevel is 6. Changed file pre/post hashes and observed offsets are reported, not new source files. Recheck against these raw hashes if the files later leave the verified snapshot.

Local offline invocation on a POSIX host:

```sh
python3 scripts/verify-readline-corresponding-source.py \
  --recipe /private/path/Formula/r/readline.rb \
  --source-dir /private/path/readline-seven-original-inputs
python3 tests/test-verify-readline-corresponding-source.py
```

Do not use a mixed staging folder as the input directory. The untouched official archive, exact six patches, and this evidence report are distinct. The `COPYING` notice is already part of the archive, not an eighth accepted input file.
