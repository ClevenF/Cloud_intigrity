"""Unit tests for line- and word-level comparison (no Flask involved)."""
from app import diffing
from app.diffing import (CHANGE_NEW, CHANGE_OLD, CONTEXT_LINES, DELETE, EQUAL, INSERT, SKIP,
                         compare_bytes, split_lines)


def kinds(cmp):
    return [row.kind for row in cmp.rows]


def highlighted(row):
    return [text for text, changed in row.segments if changed]


def test_split_lines_handles_all_line_endings():
    assert split_lines("a\r\nb\rc\nd") == ["a", "b", "c", "d"]
    assert split_lines("a\n") == ["a"]
    assert split_lines("a\n\n") == ["a", ""]
    assert split_lines("") == []


def test_identical_text():
    cmp = compare_bytes(b"one\ntwo\n", b"one\ntwo\n")
    assert cmp.mode == "text"
    assert cmp.identical
    assert (cmp.lines_changed, cmp.lines_inserted, cmp.lines_deleted) == (0, 0, 0)
    assert kinds(cmp) == [SKIP]


def test_inserted_line():
    cmp = compare_bytes(b"a\nb\n", b"a\nnew\nb\n")
    assert not cmp.identical
    assert (cmp.lines_changed, cmp.lines_inserted, cmp.lines_deleted) == (0, 1, 0)
    insert = next(r for r in cmp.rows if r.kind == INSERT)
    assert insert.new_no == 2 and insert.segments == (("new", False),)


def test_deleted_line():
    cmp = compare_bytes(b"a\ngone\nb\n", b"a\nb\n")
    assert (cmp.lines_changed, cmp.lines_inserted, cmp.lines_deleted) == (0, 0, 1)
    delete = next(r for r in cmp.rows if r.kind == DELETE)
    assert delete.old_no == 2 and delete.segments == (("gone", False),)


def test_changed_line_highlights_changed_words():
    cmp = compare_bytes(b"the quick brown fox\n", b"the quick red fox\n")
    assert (cmp.lines_changed, cmp.lines_inserted, cmp.lines_deleted) == (1, 0, 0)
    assert cmp.words_changed == 2  # "brown" removed, "red" added
    old_row, new_row = cmp.rows
    assert (old_row.kind, new_row.kind) == (CHANGE_OLD, CHANGE_NEW)
    assert highlighted(old_row) == ["brown"]
    assert highlighted(new_row) == ["red"]
    # The unchanged parts are still there, so the full line can be rebuilt.
    assert "".join(t for t, _ in old_row.segments) == "the quick brown fox"


def test_number_change_is_a_word_change():
    cmp = compare_bytes(b"total: 100\n", b"total: 900\n")
    assert highlighted(cmp.rows[0]) == ["100"]
    assert highlighted(cmp.rows[1]) == ["900"]


def test_replaced_block_with_surplus_lines():
    # Two old lines replaced by three new ones: two paired changes plus one insert.
    cmp = compare_bytes(b"keep\nx1\nx2\nkeep2\n", b"keep\ny1\ny2\ny3\nkeep2\n")
    assert (cmp.lines_changed, cmp.lines_inserted, cmp.lines_deleted) == (2, 1, 0)


def test_line_ending_only_change_is_reported():
    cmp = compare_bytes(b"a\nb\n", b"a\r\nb\r\n")
    assert not cmp.identical
    assert (cmp.lines_changed, cmp.lines_inserted, cmp.lines_deleted) == (0, 0, 0)
    assert "line endings" in cmp.note


def test_unchanged_runs_are_collapsed_to_context():
    old = "".join(f"line {i}\n" for i in range(1, 21))
    new = old.replace("line 10\n", "line ten\n")
    cmp = compare_bytes(old.encode(), new.encode())
    assert kinds(cmp) == ([SKIP] + [EQUAL] * CONTEXT_LINES + [CHANGE_OLD, CHANGE_NEW]
                          + [EQUAL] * CONTEXT_LINES + [SKIP])
    assert cmp.rows[0].skipped == 9 - CONTEXT_LINES
    assert cmp.rows[-1].skipped == 10 - CONTEXT_LINES
    assert cmp.rows[1].old_no == 10 - CONTEXT_LINES


def test_short_unchanged_runs_are_kept():
    cmp = compare_bytes(b"a\nb\nc\n", b"a\nB\nc\n")
    assert kinds(cmp) == [EQUAL, CHANGE_OLD, CHANGE_NEW, EQUAL]


def test_binary_content_is_compared_as_whole_file():
    cmp = compare_bytes(b"\x00\x01\x02", b"\x00\x01\x03")
    assert cmp.mode == "binary"
    assert not cmp.identical
    assert cmp.rows == []
    assert "Not UTF-8 text" in cmp.note


def test_invalid_utf8_is_treated_as_binary():
    assert compare_bytes(b"caf\xe9", b"cafe").mode == "binary"


def test_utf8_text_is_supported():
    cmp = compare_bytes("naïve café\n".encode(), "naïve cafés\n".encode())
    assert cmp.mode == "text"
    assert highlighted(cmp.rows[1]) == ["cafés"]


def test_files_over_the_limit_are_compared_as_whole_files(monkeypatch):
    monkeypatch.setattr(diffing, "TEXT_DIFF_MAX_BYTES", 10)
    cmp = compare_bytes(b"a" * 11, b"a" * 11)
    assert cmp.mode == "binary"
    assert cmp.identical
