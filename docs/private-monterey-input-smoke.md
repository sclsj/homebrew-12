# Private Monterey cache and SDK smoke

This optional lane is intentionally **not** a GitHub-hosted workflow. It is
appropriate only after an operator confirms access rights for the inputs and
provides a dedicated authorized Apple-silicon test environment, immutable
read-only input directories, private operator-approved locks, and externally
enforced network egress denial. Do not use a personal/day-to-day Mac, public
Actions, releases, job artifacts, caches, or public logs for these inputs. The
script itself neither provisions nor authorizes an environment.

The smallest useful real experiment would use one existing authorized Monterey
system snapshot, its original SystemVersion.plist, just the needed same-snapshot
dyld cache parts, and one canonical provider plus a known direct export already
known to the operator. For example, consider the system C library and _puts, but
confirm the provider's canonical cache install path privately first. Point a
pinned modern Apple Clang at an already-authorized macOS 12.x SDK. Apple lists
macOS 12.3 as bundled with [Xcode 13.4.1](https://developer.apple.com/documentation/xcode-release-notes/xcode-13_4_1-release-notes);
that is a provenance lead, not permission to retrieve or copy it.

The operator's smoke policy (JSON schema 1) uses these exact keys:
- `mode`: `private-authorized-read-only-smoke`
- `snapshot`: `product_version`, `product_build`,
  `system_version_plist_sha256` (the exact private plist).
- `cache`: `lock_sha256` (existing cache lock), `arch` (`arm64` or `arm64e`),
  `main_uuid` (32 lowercase hex characters), `provider` (exact canonical absolute
  install path), and `direct_export`. The existing lock must name exactly that
  one provider and the complete ordered set of mapped cache files with SHA-256
  and UUID for each. No auxiliary local-symbols file is needed.
- `sdk`: `lock_sha256` (existing SDK witness lock), `version` (exact SDK
  version, for example `12.3`), `clang_sha256` (resolved executable bytes;
  verified before invoking the compiler).

Supply `--policy-sha256` out of band from an approved record, not freshly computed
to defeat a mismatch. Set the separate `--scratch` to an existing owner-only
directory on private non-shared storage, owned by the runner and outside input
trees. The command has no network calls, strips inherited secrets/override
variables from compiler subprocesses, never executes the fixture, removes its
temporary directory, emits only one fixed result code and does not write a
provider database. The code does not prove the host is isolated: enforce that at
the environment boundary. Do not forward core dumps, verbose command traces,
inputs, binaries, or compiler transcripts.

Apple's historical [dyld-955 cache header](https://github.com/apple-oss-distributions/dyld/blob/dyld-955/cache-builder/dyld_cache_format.h)
exposes platform, cache UUID and cache architecture magic, not a retail Mac model
or OS build string. The header's `osVersion` is the version attached to the cache
dylibs, populated from `libdyld.dylib` minimum OS in the
[historical builder](https://github.com/apple-oss-distributions/dyld/blob/dyld-955/cache-builder/SharedCacheBuilder.cpp).
The policy's product build is independently corroborated by SystemVersion.plist;
the operator, not the script, must establish that this plist and cache came
from the same authorized snapshot. Some real cache headers may not encode the
exact retail OS patch. A mismatch fails closed; do not rewrite either witness.
The stock-production-only gate also refuses a simulator, locally built, or
development cache. The script does not check Apple's signatures or derive a
physical hardware model. SDK checks cover selected witnesses and the actual
linked deployment/platform commands, not every SDK header or compiler component.

A pass would establish only that the authorized local inputs completed this
single-provider smoke, header-trace linking targeted arm64 macOS 12, and the
compiler treated a guarded and unguarded availability fixture differently. It
does not mark any bottle Monterey ABI-verified or native-runtime-verified.
Synthetic regressions exercise the wrapper without any Apple binary assets.
