# Chibi Scheme fixed-Cellar preview evidence

The [0.12 experimental package](https://github.com/sclsj/homebrew-12/releases/tag/monterey-arm64-batch-49847607135) is CI-verified for an ordinary named Homebrew 4.4.17 install at prefix `/opt/homebrew` and Cellar `/opt/homebrew/Cellar` only. It is **not relocatable** and is not in the general preview ref. The dedicated [fixed Chibi ref](https://github.com/sclsj/homebrew-core/tree/monterey-arm64-fixed-chibi-scheme-preview) was created at the exact tested commit `a09f5635493f11ea94fd0c42c1347ec3bb74fdcb`. This changes only Chibi relative to the reviewed historical parent and does not change either repository's main branch.

- Bottle SHA-256: `58c3ea8a8cf373fae135f508818053151fbac97dc15bee852c749ad6130836c7`
- Public manifest SHA-256: `3928dcf0b3d94bdf27897faa68c76a442faad3140473c47c158d34025dbf5f53`
- [Final hosted test](https://github.com/sclsj/homebrew-12/actions/runs/49862504324) evidence digest: `27810ec910177762468c0ed8e014abe118cace9170785786f4f4ac9800c39bdd`
- [Earlier fixed-location proof](https://github.com/sclsj/homebrew-12/actions/runs/49855399751): positive standard location and rejection of wrong prefix, wrong Cellar, and both wrong.

The final workflow checked all ten exact public HTTPS assets, then fetched the bottle by ordinary name, validated the exact cache and installed receipt, and poured with network denied. It exercised Brew's test sandbox against a live loopback listener before the unchanged formula test, and verified hosted linkage and the expected loaded library. This is hosted CI evidence, not native Monterey or a verification of the full Monterey system-library ABI.
