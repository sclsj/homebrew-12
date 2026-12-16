# Independent libedit-only Apple ncurses hosted proof

The existing source-only resolver correctly refused the explicit
`uses_from_macos: ["ncurses"]` in 49850135361; no original package or
compatibility conclusion came from that failed run. The separate
fixed-Cellar bottled ncurses is **not** a dependency in this route. Neither
readline (with six distinct recipe patches) nor CMake (also needs
openssl@4) inherits this review. Do not change the general resolver,
the ordinary linkage gate, the fixed ncurses lane, or any publisher.

## Exact scope

- Formula `homebrew/core/libedit`, version `20260512-3.1`, revision 0,
  core `a3533922a798949706845bbaf0a03f642ef1f7da`; exact
  `Formula/lib/libedit.rb` SHA
  `86c31bc314c14e717bbfd349f6910aad982533df8ab00d2b410194d55f0a3407`.
- Exact build Brew 7.0.19 at `b8443ca5951c6e793802490f83ebfab3c45aa338`,
  clean local pinned core, hosted ARM64 macOS (no user Mac),
  `HOMEBREW_FAKE_MACOS=12.0`, `MACOSX_DEPLOYMENT_TARGET=12.0`,
  and `HOMEBREW_NO_INSTALL_FROM_API=1`.
- Exact official libedit source archive SHA
  `432d5e7ea8b0116dd39f2eca7bc11d0eed77faa6b77ea526ace89907c23ea4a0`;
  `libedit-20260512-3.1/COPYING` 1,615 bytes,
  SHA `9da6c9c74987a36c84302982799d17d2f748ba1c1c0c471425716173c1d07649`.
  Both were independently checked in the actual upstream source.
- Named system linked identities allowed in the initial dynamic audit:
  `/usr/lib/libncurses.5.4.dylib` (mandatory direct libedit load)
  and `/usr/lib/libSystem.B.dylib`. Homebrew's handbook identifies that
  concrete ncurses install name in a [system-linkage example](https://github.com/Homebrew/brew/blob/main/docs/Formula-Cookbook.md).
  If the actual candidate chooses a different alias, re-export, weak
  load, or extra direct system library, stop and review the exact new
  evidence. An SDK stub and install-name string are not proof of
  availability in a specific OS's actual dyld cache.

## Opt-in hosted producer

`.github/workflows/monterey-libedit-system-ncurses-diagnostic.yml` is only
eligible on the dedicated `dot/monterey-libedit-system-ncurses` ref of
`sclsj/homebrew-12`. It runs the unchanged ordinary keg inspector plus
the libedit-specific audit. No existing workflow/resolver or publisher
consumes its output. The runner uses a fresh proof-only directory and
never uploads the binary, source, SDK or logs as artifacts. The
successful workflow **summary** publishes bounded diagnostic JSON, the
Jobs API checkpoint provides that JSON's exact digest, and failures
identify the phase. A failed job provides no proof digest. For the
separate normal source/release workflow, the general gate still refuses
this dependency on purpose.

The first hosted blocker could be a preinstalled brewed ncurses or older
libedit, which the driver refuses rather than altering the runner to
pass. Unlike a release approval, a standard local repour is not a
normal named HTTPS release-path rehearsal. No classification as native
or Monterey ABI verification follows from this workflow.

### Hosted sequence

1. Use a separately reviewed disposable runner and empty build/pour
   caches. Record actual host version/build, machine, compiler,
   Xcode/SDK version and identity/checksum and recipe/source hashes.
   Record metadata only, not SDK/dyld contents. Reject preexisting
   ncurses keg/global/opt headers, curses/tinfo libraries or pkg-config
   files as well as loader and compiler search-path overrides. Do not
   silently unlink or bypass this; if the image has ncurses, leave the
   candidate blocked until a reviewed deterministic isolation is ready.
2. Check exact qualified `brew info --json=v2 homebrew/core/libedit`
   under the fake target. Compare original recipe hash/tap/commit and
   exact system requirement with the read-only validator. The only
   nonempty condition is the unbounded **runtime** use of Apple
   ncurses. No Brew-runtime package, optional/test/build prerequisite,
   alternate tap, official bottle, staged dependency, relabeling or
   quiet fallback is admitted. Do not inject this into the existing
   m4-only resolver branch or fabricate a source-only plan that drops
   the runtime system edge.
3. Exercise ordinary exact
   `brew install --build-bottle homebrew/core/libedit` from the
   independently pinned source/cache. Preserve exact build/toolchain
   evidence, configure's curses check, unchanged formula test, receipt
   with no Brew runtime dependencies, ordinary linkage tests and exact
   keg audit. Before and after, compare the installed keg inventory
   (only libedit may be added) and recheck absence of brewed curses.
   A Brew ncurses fallback, unexpected provider under the Brew prefix,
   source mismatch or ambient unreviewed search path fails.
4. For a candidate, record untouched original Brew bottle JSON and bytes
   with exact digest, then uninstall and repour in the isolated runner.
   Recheck original tests and run the read-only inspector on both actual
   source and repoured kegs. Scan all Mach-O files: one ARM64 architecture,
   exactly one macOS deployment min 11.0–12.0 inclusive with stated fake
   target 12.0, exact library install IDs/mandatory outgoing names and no
   RPATH/loader override. Static archives and their linker closures remain
   named but not claimed fully ABI verified. Keep explicit controls for
   brewed ncurses absolute/relative loads, later minOS and changed recipe.
5. Execute the original formula test on the actual hosted OS. For stronger
   provider evidence build a smoke caller against this keg's own library
   and header, confirm via `otool -l` that it names the newly installed
   libedit (not Apple libedit or another tap), and call `el_init` and
   `el_end`. Run with `DYLD_PRINT_LIBRARIES=1` and no path injection,
   checking the exact bottled libedit and Apple ncurses were loaded.
   Explicitly loading ncurses in the test is not a substitute for
   observing the package's actual transitive library.
6. Retain proof-only evidence from a fully passing hosted run. Emit no
   release candidate or cache admission and don't upload proprietary
   payloads. A failure is a scoped blocker, not a reason to weaken this
   policy or broaden it to another formula.

The optional CLI reads metadata, source/license, an already present exact
installed keg, or recorded loader log; it installs, unlinks, builds,
and publishes nothing. Passing hosted evidence establishes Apple system
loading and the declared ARM64 deployment minimum only, **not** native
Monterey or Monterey ABI. Another SDK/dyld image can export symbols
absent on Monterey. An authorized representative Monterey export-symbol
database, complete mandatory/weak import, ordinal/re-export and
transitive/static analysis, or appropriate actual Monterey runtime
evidence is still needed.
