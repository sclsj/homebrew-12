# Lout fixed inventory: source-derived diagnostic subtypes, no admission

The [fresh no-retention inventory run 49868723729](https://github.com/sclsj/homebrew-12/actions/runs/49868723729)
reported 1 executable, 3 Brew records, 2 top-level source matches, 312
library files, 287 documentation files, **0** previously recognized
manuals, and **3** unclassified items. Nothing from that archive is
retained or used as an input. Its path/type/mode layout digest is only a
comparison point for a different subsequently rebuilt archive.

Strong evidence from exact original upstream source: the Lout 3.43.5
[Makefile](https://github.com/william8000/lout/blob/3.43.5/makefile)
defines allinstall as install, installman and installdoc. It builds and
installs a second helper program and installs two manual pages directly
under MANDIR, with a byte-defined substitution of four path placeholders
in the primary manual and a direct copy of the helper manual.
The pinned [formula](https://github.com/sclsj/homebrew-core/blob/a3533922a798949706845bbaf0a03f642ef1f7da/Formula/l/lout.rb)
passes MANDIR as **man**, not **man1**; pinned [Brew 7.0.19 Formula](https://github.com/Homebrew/brew/blob/b8443ca5951c6e793802490f83ebfab3c45aa338/Library/Homebrew/formula.rb)
sets man to share/man, man1 to its separate section folder, and doc
to share/doc/named-formula. The original inventory narrowly recognized
only the main executable and the section-1 location of the primary
manual. Thus the second upstream executable and both flattened manual
paths are a concrete explanation of the counts, but not a claimed
observation of the old three entries.

A new fresh job uses the existing no-retention inventory only, never
an artificial hypothesis waiver. Exact upstream manual content comes
from verified official source tar bytes. For the primary page compute
exact original Makefile substitutions to this lane's fixed prefix,
library, documentation and manual paths; for the helper page compare
the copied source bytes. Accept compressed or plain text *as evidence
classification only*, with bounded inflation and exact digest.
The helper program is never executed in this subtype check; the
expected exact upstream output pathname and ARM64 header are only
structural evidence. It is not a binary correspondence proof.

The new six-value Jobs vector, in order, is:

1. Documented helper path with ARM64 header.
2. Documented helper path with an unexpected header.
3. Exact canonical original primary flat manual content.
4. Exact original helper flat manual content.
5. Known flat manual path but content differs or cannot be read.
6. Other unclassified item, requiring further targeted review.

The best possible explanatory vector is 1-0-1-1-0-0, with a
same-observed-layout label and original unclassified count still 3.
Nothing changes the original classification, archive admission,
legacy proof status, retention, or release decisions. A different
layout, generated content not pinned by the source, or any remainder
needs targeted inspection before a future independent legacy proof.
Only fixed counts and comparison enum escape; no actual current paths,
raw content, cache, archive, or uploads. The known-source suggestions
above are source analysis, not exposed archive member names.
