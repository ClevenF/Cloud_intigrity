import math

from experiments.stat_analysis import mcnemar_exact, wilson


def test_wilson_matches_reference_values():
    low, high = wilson(0, 60)
    assert low == 0.0 and math.isclose(high, 0.0602, abs_tol=5e-4)
    low, high = wilson(30, 30)
    assert math.isclose(low, 0.8865, abs_tol=5e-4) and high == 1.0
    low, high = wilson(15, 30)
    assert math.isclose(low, 0.3315, abs_tol=5e-4) and math.isclose(high, 0.6685, abs_tol=5e-4)


def test_exact_mcnemar():
    assert mcnemar_exact(0, 0) == 1.0
    assert math.isclose(mcnemar_exact(10, 0), 2 / 1024)
    assert math.isclose(mcnemar_exact(5, 5), 1.0)
    assert math.isclose(mcnemar_exact(1, 9), 2 * 11 / 1024)
