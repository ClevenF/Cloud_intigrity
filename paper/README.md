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

[`paper.pdf`](paper.pdf) is a compiled preview: **6 pages** (the references end
a third of the way down page 6), built on
2026-11-29 with Tectonic 0.15 (XeTeX) using TeX Gyre Termes, a Times clone
with the same metrics as the Times font IEEEtran uses under pdfLaTeX. Build the
submission PDF with pdfLaTeX (Overleaf or a local TeX install) so the real
Times fonts are embedded:

**Overleaf (easiest).** New Project → Upload Project → upload
[`overleaf_upload.zip`](overleaf_upload.zip) (main.tex, refs.bib, figures/). The compiler should be
pdfLaTeX. IEEEtran is built in.

**Locally** with TeX Live or MiKTeX, from `paper/ieee/`:

```
pdflatex main
bibtex main
pdflatex main
pdflatex main
```

## Checks before submitting

1. **Page count.** Limit 6 pages including references; the preview fills 5⅓
   pages with placeholder authors, so real author names fit, with about
   half a page to spare. If a revision runs over, shorten Section II (Related
   Work) or the storage/memory paragraph in Section VII first; overflow
   material belongs in the journal version (`docs/publication_plan.md`).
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
