"""Fine-grained comparison of two file versions.

Text files (UTF-8, no NUL bytes, within a size limit) are compared line by
line with difflib, and lines that were changed in place are further compared
word by word. Every other file is compared as a whole: identical or different.
No semantic comparison is attempted for PDF, DOCX, images or other formats.

This module has no Flask dependency so experiment scripts can call it.
"""
import difflib
import re
from dataclasses import dataclass, field
from typing import Optional

TEXT_DIFF_MAX_BYTES = 512 * 1024  # larger files fall back to whole-file comparison
CONTEXT_LINES = 3

_LINE_BREAK_RE = re.compile(r"\r\n|\r|\n")
_TOKEN_RE = re.compile(r"\s+|\w+|[^\w\s]")  # whitespace runs, words, single punctuation

# Row kinds produced by compare_bytes()
EQUAL = "equal"
DELETE = "delete"          # line only in the old version
INSERT = "insert"          # line only in the new version
CHANGE_OLD = "change-old"  # old side of a line changed in place
CHANGE_NEW = "change-new"  # new side of a line changed in place
SKIP = "skip"              # collapsed run of unchanged lines


@dataclass(frozen=True)
class DiffRow:
    kind: str
    old_no: Optional[int] = None
    new_no: Optional[int] = None
    # (text, changed) pairs; ``changed`` marks words that differ within a changed line
    segments: tuple = ()
    skipped: int = 0


@dataclass(frozen=True)
class Comparison:
    mode: str                  # "text" or "binary"
    identical: bool
    note: str = ""
    rows: list = field(default_factory=list)
    lines_changed: int = 0
    lines_inserted: int = 0
    lines_deleted: int = 0
    words_changed: int = 0     # word tokens deleted or inserted within changed lines


def decode_text(data):
    """Return ``data`` as text if it is UTF-8 without NUL bytes, otherwise None."""
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def split_lines(text):
    """Split on any line break (CRLF, CR or LF). A final line break adds no empty line."""
    lines = _LINE_BREAK_RE.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def binary_comparison(identical, reason):
    note = reason + (" Contents are identical." if identical else " Contents differ.")
    return Comparison(mode="binary", identical=identical, note=note)


def compare_bytes(old, new):
    """Compare two versions' bytes and return a Comparison."""
    if len(old) > TEXT_DIFF_MAX_BYTES or len(new) > TEXT_DIFF_MAX_BYTES:
        limit_kib = TEXT_DIFF_MAX_BYTES // 1024
        return binary_comparison(old == new, f"Larger than the {limit_kib} KiB text-diff limit:"
                                             " compared as whole files.")
    old_text, new_text = decode_text(old), decode_text(new)
    if old_text is None or new_text is None:
        return binary_comparison(old == new, "Not UTF-8 text: compared as whole files.")
    return compare_text(old_text, new_text, bytes_identical=(old == new))


def compare_text(old_text, new_text, bytes_identical=None):
    if bytes_identical is None:
        bytes_identical = old_text == new_text
    old_lines, new_lines = split_lines(old_text), split_lines(new_text)
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)

    rows = []
    changed = inserted = deleted = words = 0
    opcodes = matcher.get_opcodes()
    for index, (tag, i1, i2, j1, j2) in enumerate(opcodes):
        if tag == "equal":
            rows.extend(_context_rows(old_lines, i1, i2, j1,
                                      first=index == 0, last=index == len(opcodes) - 1))
            continue
        # A replaced block pairs old and new lines in order; the surplus on
        # either side counts as deleted or inserted lines.
        pairs = min(i2 - i1, j2 - j1) if tag == "replace" else 0
        for k in range(pairs):
            old_segments, new_segments, word_count = _word_diff(old_lines[i1 + k], new_lines[j1 + k])
            rows.append(DiffRow(CHANGE_OLD, old_no=i1 + k + 1, segments=old_segments))
            rows.append(DiffRow(CHANGE_NEW, new_no=j1 + k + 1, segments=new_segments))
            words += word_count
        for i in range(i1 + pairs, i2):
            rows.append(DiffRow(DELETE, old_no=i + 1, segments=((old_lines[i], False),)))
        for j in range(j1 + pairs, j2):
            rows.append(DiffRow(INSERT, new_no=j + 1, segments=((new_lines[j], False),)))
        changed += pairs
        deleted += (i2 - i1) - pairs
        inserted += (j2 - j1) - pairs

    note = ""
    if not bytes_identical and not (changed or inserted or deleted):
        note = "The files differ only in line endings or a final line break."
    return Comparison(mode="text", identical=bytes_identical, note=note, rows=rows,
                      lines_changed=changed, lines_inserted=inserted, lines_deleted=deleted,
                      words_changed=words)


def _context_rows(old_lines, i1, i2, j1, first, last):
    """Rows for an unchanged block, collapsing everything beyond CONTEXT_LINES of a change."""
    def row(i):
        return DiffRow(EQUAL, old_no=i + 1, new_no=j1 + (i - i1) + 1,
                       segments=((old_lines[i], False),))

    keep_head = 0 if first else CONTEXT_LINES  # lines kept after the preceding change
    keep_tail = 0 if last else CONTEXT_LINES   # lines kept before the following change
    length = i2 - i1
    if length <= keep_head + keep_tail:
        return [row(i) for i in range(i1, i2)]
    rows = [row(i) for i in range(i1, i1 + keep_head)]
    rows.append(DiffRow(SKIP, skipped=length - keep_head - keep_tail))
    rows.extend(row(i) for i in range(i2 - keep_tail, i2))
    return rows


def _word_diff(old_line, new_line):
    """Return (old_segments, new_segments, changed_word_count) for one changed line."""
    old_tokens, new_tokens = _TOKEN_RE.findall(old_line), _TOKEN_RE.findall(new_line)
    matcher = difflib.SequenceMatcher(None, old_tokens, new_tokens, autojunk=False)
    old_segments, new_segments = [], []
    changed_words = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        old_part, new_part = "".join(old_tokens[i1:i2]), "".join(new_tokens[j1:j2])
        is_change = tag != "equal"
        if old_part:
            _append(old_segments, old_part, is_change)
        if new_part:
            _append(new_segments, new_part, is_change)
        if is_change:
            changed_words += sum(1 for t in old_tokens[i1:i2] + new_tokens[j1:j2]
                                 if not t.isspace())
    return tuple(old_segments), tuple(new_segments), changed_words


def _append(segments, text, changed):
    if segments and segments[-1][1] == changed:
        segments[-1] = (segments[-1][0] + text, changed)
    else:
        segments.append((text, changed))
