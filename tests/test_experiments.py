"""Phase 6: the experiment pipeline runs end to end and produces every artefact."""
import csv
import json

from experiments import run_all


def test_smoke_run_produces_all_outputs(tmp_path):
    assert run_all.main(["--profile", "smoke", "--out", str(tmp_path)]) == 0

    env = json.loads((tmp_path / "environment.json").read_text(encoding="utf-8"))
    assert env["profile"] == "smoke" and env["python"] and env["sqlite"]

    tables = sorted(p.name for p in (tmp_path / "tables").glob("*.csv"))
    assert len(tables) == 13 and tables[0].startswith("01_")
    figures = sorted(p.name for p in (tmp_path / "figures").glob("*.png"))
    assert figures == ["append_overhead.png", "chain_scaling.png", "detection_matrix.png",
                       "diff_time.png", "interval_sweep.png", "operation_latency.png",
                       "version_scaling.png"]
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "Detection rates" in summary and "nothing is entered by hand" in summary

    with open(tmp_path / "raw" / "detection.csv", newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    clean = [r for r in rows if r["attack"] == "none"]
    assert clean and all(r["detected"] == "False" for r in clean)  # no false positives
    with open(tmp_path / "tables" / "07_overhead_vs_baseline.csv", newline="", encoding="utf-8") as fh:
        assert {r["Operation"] for r in csv.DictReader(fh)} == {"upload", "update", "verify"}
