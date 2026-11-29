"""The on-chain anchoring experiment (needs Node.js and `npm install` in anchoring/)."""
import csv
import shutil

import pytest

from experiments import anchoring_cost

pytestmark = pytest.mark.skipif(
    not anchoring_cost.GANACHE_CLI.exists() or shutil.which("node") is None,
    reason="Ganache not installed (run `npm install` in anchoring/)")


def test_small_run_measures_both_designs_and_refuses_forged_checkpoints(tmp_path):
    assert anchoring_cost.main(["--reps", "3", "--records", "10", "--systems", "1",
                                "--out", str(tmp_path)]) == 0
    rows = list(csv.DictReader(open(tmp_path / "per_transaction.csv", encoding="utf-8")))
    by_op = {(r["Design"], r["Operation"]): r for r in rows}
    assert int(by_op[("BA", "register_version")]["Gas (median)"]) > 21000
    assert int(by_op[("V3A", "anchor_checkpoint")]["Gas (median)"]) > 21000
    assert by_op[("V3A", "anchor_stale_seq")]["Latency median (ms)"] == "refused"
    assert by_op[("V3A", "anchor_wrong_sender")]["Latency median (ms)"] == "refused"
    workload = list(csv.DictReader(open(tmp_path / "workload.csv", encoding="utf-8")))
    assert workload[0]["Design"].startswith("BA")
    assert any(r["Interval I"] == "1" for r in workload)
