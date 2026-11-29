"""Regenerate paper/paper.md (readable copy) from paper/ieee/main.tex.

Usage (project root):  python paper/tex_to_md.py

Handles the LaTeX subset used in main.tex: sections, emphasis, citations,
cross-references, simple inline math, enumerate, booktabs tables and figures.
Reference texts come from docs/references.md (keyed by BibTeX key). The
figures are shown from the PNG twins written by paper/make_figures.py.
Edit main.tex, never paper.md.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEX = os.path.join(ROOT, "paper", "ieee", "main.tex")
REFS = os.path.join(ROOT, "docs", "references.md")
OUT = os.path.join(ROOT, "paper", "paper.md")
BS = "\\"
ROMAN = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII"]


def braced(s, start):
    """Return (content, end) of the {...} group starting at s[start] == '{'."""
    depth = 0
    for i in range(start, len(s)):
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                return s[start + 1:i], i + 1
    raise ValueError("unbalanced braces")


def replace_cmd(s, name, fn):
    """Replace every \\name{arg} with fn(arg), innermost-safe via repeated passes."""
    token = BS + name + "{"
    while token in s:
        i = s.index(token)
        arg, end = braced(s, i + len(token) - 1)
        s = s[:i] + fn(arg) + s[end:]
    return s


def math(m):
    t = m.group(1)
    for a, b in [(BS + "Kaudit", "K_audit"), (BS + "Kcp", "K_cp"), (BS + "times", "×"),
                 (BS + "le", "≤"), (BS + "text{-}", "-"), (BS + "mathrm", ""), (BS + "mathit", "")]:
        t = t.replace(a, b)
    t = t.replace("{=}", " = ").replace("{-}", " − ").replace("{+}", "+")
    t = re.sub(r"_\{([^}]*)\}", r"_\1", t)
    return t.replace("{", "").replace("}", "")


def inline(s, cites, labels):
    s = s.replace(BS + "%", "%").replace(BS + "&", "&").replace(BS + "textmu ", "µ").replace(BS + "textmu", "µ")
    s = s.replace("---", "—").replace("--", "–").replace("``", "“").replace("''", "”")
    s = s.replace(BS + ",", " ").replace(BS + " ", " ").replace("~", " ").replace(BS + "\\", " ")
    s = re.sub(r"\$([^$]*)\$", math, s)
    s = replace_cmd(s, "cite", lambda a: "[" + ", ".join(str(cites[k.strip()]) for k in a.split(",")) + "]")
    s = replace_cmd(s, "ref", lambda a: labels.get(a, "?"))
    s = replace_cmd(s, "label", lambda a: "")
    s = replace_cmd(s, "textbf", lambda a: f"**{a}**")
    s = replace_cmd(s, "emph", lambda a: f"*{a}*")
    s = replace_cmd(s, "textit", lambda a: f"*{a}*")
    s = replace_cmd(s, "texttt", lambda a: f"`{a}`")
    s = re.sub(re.escape(BS) + r"(footnotesize|centering|raggedright|arraybackslash)\b", "", s)
    return re.sub(r"[ \t]+", " ", s).strip()


def collect(tex):
    """Citation numbers (order of first use) and numbers for \\label targets."""
    body = tex[tex.index(BS + "begin{document}"):]
    cites = {}
    for m in re.finditer(re.escape(BS) + r"cite\{([^}]*)\}", body):
        for k in m.group(1).split(","):
            cites.setdefault(k.strip(), len(cites) + 1)
    labels, sec, fig, tab = {}, 0, 0, 0
    for m in re.finditer(re.escape(BS) + r"(section\*?|begin\{figure\*?\}|begin\{table\}|label)\{?([^}]*)\}?", body):
        kind = m.group(1)
        if kind == "section":
            sec += 1
        elif kind.startswith("begin{figure"):
            fig += 1
        elif kind.startswith("begin{table"):
            tab += 1
        elif kind == "label":
            name = m.group(2)
            labels[name] = (ROMAN[sec - 1] if name.startswith("sec:") else
                            str(fig) if name.startswith("fig:") else ROMAN[tab - 1])
    return cites, labels


def ref_texts():
    texts = {}
    for line in open(REFS, encoding="utf-8"):
        m = re.match(r"\| \d+ \| `([^`]+)` \| (.*) \| .* \|$", line.rstrip("\n"))
        if m:
            texts[m.group(1)] = m.group(2).replace(" **Base paper.**", "")
    return texts


def table_md(block, cites, labels, tab_no):
    caption = inline(braced(block, block.index(BS + "caption{") + len(BS + "caption"))[0], cites, labels)
    rows = re.search(re.escape(BS) + r"toprule(.*?)" + re.escape(BS) + r"bottomrule", block, re.S).group(1)
    rows = re.sub(re.escape(BS) + r"midrule", "", rows)
    lines = [r for r in rows.split(BS + BS) if r.strip()]
    cells = [[inline(c, cites, labels) for c in r.split("&")] for r in lines]
    out = [f"**TABLE {ROMAN[tab_no - 1]}. {caption}**", ""]
    out.append("| " + " | ".join(cells[0]) + " |")
    out.append("|" + "---|" * len(cells[0]))
    out += ["| " + " | ".join(c) + " |" for c in cells[1:]]
    return "\n".join(out)


def figure_md(block, cites, labels, fig_no):
    path = re.search(re.escape(BS) + r"includegraphics\[[^\]]*\]\{([^}]*)\}", block).group(1)
    caption = inline(braced(block, block.index(BS + "caption{") + len(BS + "caption"))[0], cites, labels)
    png = "ieee/figures/" + os.path.splitext(path)[0] + ".png"
    return f"![Fig. {fig_no}]({png})\n\n*Fig. {fig_no}. {caption}*"


def main():
    tex = open(TEX, encoding="utf-8").read()
    cites, labels = collect(tex)
    title = re.sub(r"\s+", " ", braced(tex, tex.index(BS + "title{") + len(BS + "title"))[0])
    body = tex[tex.index(BS + "maketitle") + len(BS + "maketitle"):tex.index(BS + "bibliographystyle")]
    body = re.sub(r"(?m)^%.*\n", "", body)
    out = [f"# {title}", "",
           "*Readable copy generated from `paper/ieee/main.tex` by `paper/tex_to_md.py`. "
           "Edit the LaTeX, then regenerate. Base paper: [1].*", "",
           "**Authors:** [Author Name], [Guide Name] — [Department], [Institution]", ""]
    sec = sub = fig = tab = 0
    pos = 0
    token = re.compile(re.escape(BS) + r"(begin\{abstract\}|end\{abstract\}|begin\{IEEEkeywords\}"
                       r"|end\{IEEEkeywords\}|section\*?\{|subsection\{|begin\{(?:table|figure\*?)\}"
                       r"|begin\{enumerate\}|end\{enumerate\}|item\b)")
    para = []

    def flush():
        text = inline(" ".join(para), cites, labels)
        if text:
            out.extend([text, ""])
        para.clear()

    for m in token.finditer(body):
        if m.start() < pos:
            continue
        para.append(body[pos:m.start()])
        kind = m.group(1)
        pos = m.end()
        if kind == "begin{abstract}":
            flush()
            out += ["## Abstract", ""]
        elif kind == "begin{IEEEkeywords}":
            flush()
            para.append("**Keywords:** ")
        elif kind in ("end{abstract}", "end{IEEEkeywords}"):
            flush()
        elif kind.startswith("section"):
            flush()
            name, pos = braced(body, m.end() - 1)
            if kind == "section{":
                sec += 1
                sub = 0
                out += [f"## {ROMAN[sec - 1]}. {inline(name, cites, labels)}", ""]
            else:
                out += [f"## {inline(name, cites, labels)}", ""]
        elif kind == "subsection{":
            flush()
            name, pos = braced(body, m.end() - 1)
            sub += 1
            out += [f"### {chr(64 + sub)}. {inline(name, cites, labels)}", ""]
        elif kind.startswith("begin{table") or kind.startswith("begin{figure"):
            flush()
            env = "table" if "table" in kind else ("figure*" if "figure*" in kind else "figure")
            end = body.index(BS + "end{" + env + "}", pos)
            block = body[pos:end]
            pos = end + len(BS + "end{" + env + "}")
            if env == "table":
                tab += 1
                out += [table_md(block, cites, labels, tab), ""]
            else:
                fig += 1
                out += [figure_md(block, cites, labels, fig), ""]
        elif kind == "begin{enumerate}":
            flush()
            item_no = 0
        elif kind == "item":
            if para and "".join(para).strip():
                out.append(f"{item_no}. {inline(' '.join(para), cites, labels)}")
                para.clear()
            item_no += 1
        elif kind == "end{enumerate}":
            out.append(f"{item_no}. {inline(' '.join(para), cites, labels)}")
            out.append("")
            para.clear()
    para.append(body[pos:])
    flush()
    texts = ref_texts()
    out += ["## References", ""]
    for key, n in sorted(cites.items(), key=lambda kv: kv[1]):
        out += [f"[{n}] {texts.get(key, key)}", ""]
    open(OUT, "w", encoding="utf-8").write("\n".join(out).rstrip() + "\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
