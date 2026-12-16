# Cache exact published dependency archives

`scripts/cache-public-bottles.py` consumes the repo's trusted compatibility
evidence, a baseline with an explicit published CI event, a caller-owned local
cache directory, and one or more named roots within that release:

```bash
python3 scripts/cache-public-bottles.py evidence/monterey-compatibility.json \
  closed-cohort-49803756297 /tmp/monterey-dependencies nettle
```

The command reads the exact versioned public GitHub manifest from the named
CI release, checks its SHA-256 against the recorded event, and cross-checks
the whole formula/version/archive SHA-256 and dependency map against the
independent baseline. It computes the complete transitive graph for the
requested roots and downloads those files only. For Nettle 4.0 the cache
also needs the **specific** GMP 6.3.0 archive named in Nettle's record. The
required release must have an explicit public CI event in the evidence file;
older pilot formats that lack it are not silently guessed.

Objects become read-only SHA-256-named archive/manifest files after byte
verification. Installation is atomic without overwriting an existing digest
path. Every hit is byte-checked, rejects symlinks and writable entries, and
fails closed on mismatched or corrupt data. Do not use a cache directory
writable by untrusted writers. Integrity is per object; some good bytes can
remain cached if another download fails, but no complete closure report is
emitted. Failed/partial CI builds cannot enter via this path because they do
not have a recorded matching public release event. This tool does not make
any public writes.

This is a **published dependency archive cache**, not a build-input key
cache and not a compatibility admission. It does not say the build-time
SDK/host/compiler match, certify an ABI or native run, or change existing
labels. It does not prepare `stage-bottles.py` inputs: that executor needs
the original Homebrew-generated bottle JSON as well as archive bytes and
an independent staging lock. The public release manifest is not a substitute
for the original Homebrew metadata. A future hosted integration must obtain
and independently pin that metadata or design and test a separate verified
executor intake. This first slice deliberately does not manufacture metadata
or allow source fallback when a cache object is unavailable.

CLI verification used the recorded public Nettle/GMP release: anonymous
HTTPS download, exact manifest and both archive hashes, and SHA-named files.
Separate fixtures exercise corruption, mismatched versions or edges,
dependency cycles, non-public evidence, symlinks and unchanged-byte reuse.

These generic dependency caches refuse any manifest that declares a bottle location constraint. Fixed-Cellar releases such as ncurses or Chibi Scheme have separate reviewed preview branches. An exact archive hash does not make a fixed archive relocatable or suitable for the generic executor.
