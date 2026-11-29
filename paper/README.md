# Paper

| File | What it is |
|---|---|
| [`ieee/main.tex`](ieee/main.tex) | **Submission version.** IEEE conference template (`IEEEtran`, two columns), 6-page target |
| [`ieee/refs.bib`](ieee/refs.bib) | BibTeX references (20 entries; verification links in [`../docs/references.md`](../docs/references.md)) |
| `ieee/figures/*.pdf` | Vector figures, produced by `python paper/make_figures.py` |
| [`paper.md`](paper.md) | Readable Markdown copy of the same text, for previewing in VS Code (`Ctrl+Shift+V`) |
| [`make_figures.py`](make_figures.py) | Draws the paper's figures from `experiments/results/raw/` at IEEE column width |

**Base paper:** Ahmed, Zubair & Tawfik, *Scientific Reports* 16:16697 (2026),
reference [1] in the paper. The analysis is in
[`../docs/base_paper_analysis.md`](../docs/base_paper_analysis.md).

## Building the PDF

No LaTeX is installed on the development machine, so the PDF was not
compiled here. Two ways to build it:

**Overleaf (easiest).** New Project → Upload Project → upload a zip of the
`paper/ieee/` folder (main.tex, refs.bib, figures/). The compiler should be
pdfLaTeX. IEEEtran is built in.

**Locally** with TeX Live or MiKTeX, from `paper/ieee/`:

```
pdflatex main
bibtex main
pdflatex main
pdflatex main
```

## Checks before submitting

1. **Page count.** Target 6 pages including references. The estimate is about
   5–5.5 pages. If it runs over, shorten Section II (Related Work) or the
   storage/memory paragraph in Section VII first.
2. **Authors.** Fill in the `\author` block, or leave it anonymous if the venue
   uses double-blind review. Also check whether the venue wants the guide
   listed as co-author.
3. **Code availability.** Replace `[repository URL]` at the end of the paper
   with the public repository link, or delete the section for double-blind
   review.
4. **Venue template.** Some conferences supply their own IEEE template or
   ask for a PDF eXpress check. Use it if they do; the content does not change.

## Keeping the paper and the results in sync

Every number in Sections VI–VIII comes from
`experiments/results/summary.md` and `experiments/results/tables/`, from the
run recorded in `experiments/results/environment.json` (commit, machine,
parameters). If you re-run the experiments, timings will change slightly:
update the paper from the new `summary.md`, then run
`python paper/make_figures.py`.
