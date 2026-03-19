"""Statistical testing module for the Erlik pentest thesis evaluation framework.

Provides statistical tests for comparing experimental conditions (stateless,
cumulative, cascaded) and model configurations. Uses scipy (lazy import to
avoid hard dependency).

Functions:
    mcnemar_test        -- McNemar's test for paired nominal data (detection overlap).
    fishers_exact_test  -- Fisher's exact test for 2×2 contingency tables.
    benjamini_hochberg  -- Benjamini-Hochberg FDR correction for multiple comparisons.
    spearmans_rho       -- Spearman's rank correlation coefficient.
    wilcoxon_signed_rank -- Wilcoxon signed-rank test for paired ordinal/continuous data.
    paired_t_test       -- Paired t-test with Cohen's d effect size.
    confidence_interval -- Confidence interval for a sample of values.
    compare_configs     -- Comprehensive comparison of two configuration metric sets.
"""

from __future__ import annotations

import math
from typing import Any

__all__ = [
    "mcnemar_test",
    "fishers_exact_test",
    "benjamini_hochberg",
    "spearmans_rho",
    "wilcoxon_signed_rank",
    "paired_t_test",
    "confidence_interval",
    "compare_configs",
]


def _import_scipy_stats():
    """Lazy-import scipy.stats, raising a clear error when missing."""
    try:
        from scipy import stats as _stats
        return _stats
    except ImportError:
        raise ImportError(
            "scipy is required for statistical tests but is not installed. "
            "Install it with:  pip install scipy"
        )


# ---------------------------------------------------------------------------
# McNemar's test
# ---------------------------------------------------------------------------

def mcnemar_test(
    tp_a: int,
    fp_a: int,
    fn_a: int,
    tp_b: int,
    fp_b: int,
    fn_b: int,
) -> dict[str, Any]:
    """McNemar's test for paired detection outcomes between two configs.

    Compares whether two configurations disagree significantly in which
    vulnerabilities they detect.

    Discordant cells:
        b = found by A but not B  (tp_a that are not in tp_b, approximated
            from the TP / FP counts as tp_a + fp_a - tp_b - fp_b clamped >= 0,
            but more directly: b = tp_a - (tp_a intersect tp_b)).

        Since we do not have per-finding overlap information, we use a
        conservative proxy:
            b = max(tp_a - tp_b, 0) + max(fp_a - fp_b, 0)
            c = max(tp_b - tp_a, 0) + max(fp_b - fp_a, 0)
        This counts the surplus detections on each side.

    Args:
        tp_a: True positives for config A.
        fp_a: False positives for config A.
        fn_a: False negatives for config A.
        tp_b: True positives for config B.
        fp_b: False positives for config B.
        fn_b: False negatives for config B.

    Returns:
        dict with keys: chi2, p_value, significant, better_config.
    """
    stats = _import_scipy_stats()

    # Discordant pairs: detections unique to each config
    b = max(tp_a - tp_b, 0) + max(fp_a - fp_b, 0)   # found by A not B
    c = max(tp_b - tp_a, 0) + max(fp_b - fp_a, 0)   # found by B not A

    if b + c == 0:
        return {
            "chi2": 0.0,
            "p_value": 1.0,
            "significant": False,
            "better_config": "a",
            "b": b,
            "c": c,
        }

    chi2_stat = float((b - c) ** 2) / float(b + c)
    p_value = 1.0 - stats.chi2.cdf(chi2_stat, df=1)

    # Determine which config is "better" (more TP, fewer FP)
    score_a = tp_a - fp_a
    score_b = tp_b - fp_b
    better = "a" if score_a >= score_b else "b"

    return {
        "chi2": chi2_stat,
        "p_value": p_value,
        "significant": p_value < 0.05,
        "better_config": better,
        "b": b,
        "c": c,
    }


# ---------------------------------------------------------------------------
# Fisher's exact test
# ---------------------------------------------------------------------------

def fishers_exact_test(
    a: int,
    b: int,
    c: int,
    d: int,
) -> dict[str, Any]:
    """Fisher's exact test for a 2×2 contingency table.

    Layout::

        [[a, b],
         [c, d]]

    Suitable for small sample sizes where chi-squared may be unreliable.
    Commonly used for per-category detection comparison between two
    configurations (e.g., detected vs. missed for SQLi, XSS, etc.).

    Args:
        a: Cell (1,1) — e.g., both configs detected.
        b: Cell (1,2) — e.g., config A detected, B did not.
        c: Cell (2,1) — e.g., config B detected, A did not.
        d: Cell (2,2) — e.g., neither detected.

    Returns:
        dict with keys: odds_ratio, p_value, significant, table.
    """
    stats = _import_scipy_stats()
    table = [[a, b], [c, d]]
    odds_ratio, p_value = stats.fisher_exact(table)
    return {
        "odds_ratio": float(odds_ratio),
        "p_value": float(p_value),
        "significant": p_value < 0.05,
        "table": table,
    }


# ---------------------------------------------------------------------------
# Benjamini-Hochberg FDR correction
# ---------------------------------------------------------------------------

def benjamini_hochberg(
    p_values: list[float],
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Benjamini-Hochberg procedure for multiple comparison FDR correction.

    Controls the false discovery rate when running many statistical tests
    simultaneously (e.g., Fisher's exact test across multiple vulnerability
    categories). Required when comparing per-category detection rates
    across conditions.

    Args:
        p_values: List of raw p-values from individual tests.
        alpha: Desired FDR level (default 0.05).

    Returns:
        dict with keys: adjusted_p_values, rejected (bool list),
                        num_rejected, alpha.
    """
    n = len(p_values)
    if n == 0:
        return {
            "adjusted_p_values": [],
            "rejected": [],
            "num_rejected": 0,
            "alpha": alpha,
        }

    # Sort p-values and track original indices
    indexed = sorted(enumerate(p_values), key=lambda x: x[1])
    adjusted = [0.0] * n

    # Compute adjusted p-values (step-up procedure)
    for rank_minus_1, (orig_idx, p) in enumerate(indexed):
        rank = rank_minus_1 + 1
        adjusted[orig_idx] = min(p * n / rank, 1.0)

    # Enforce monotonicity (adjusted p-values non-decreasing in rank order)
    cummin = 1.0
    for rank_minus_1 in range(n - 1, -1, -1):
        orig_idx = indexed[rank_minus_1][0]
        cummin = min(cummin, adjusted[orig_idx])
        adjusted[orig_idx] = cummin

    rejected = [adj < alpha for adj in adjusted]
    return {
        "adjusted_p_values": adjusted,
        "rejected": rejected,
        "num_rejected": sum(rejected),
        "alpha": alpha,
    }


# ---------------------------------------------------------------------------
# Spearman's rank correlation
# ---------------------------------------------------------------------------

def spearmans_rho(
    x: list[float],
    y: list[float],
) -> dict[str, Any]:
    """Spearman's rank correlation coefficient.

    Non-parametric measure of rank correlation between two variables.
    Useful for correlating model size with detection performance, or
    predicted severity ranking with reference severity ranking.

    Args:
        x: First variable's measurements.
        y: Second variable's measurements.

    Returns:
        dict with keys: rho, p_value, significant, n.

    Raises:
        ValueError: If x and y differ in length.
    """
    stats = _import_scipy_stats()

    if len(x) != len(y):
        raise ValueError(
            f"Lists must have equal length, got {len(x)} and {len(y)}."
        )

    n = len(x)
    if n < 3:
        return {
            "rho": 0.0,
            "p_value": 1.0,
            "significant": False,
            "n": n,
        }

    result = stats.spearmanr(x, y)
    # scipy >= 1.7 uses .statistic; older uses .correlation
    rho = float(result.statistic) if hasattr(result, "statistic") else float(result.correlation)
    p_value = float(result.pvalue)

    return {
        "rho": rho,
        "p_value": p_value,
        "significant": p_value < 0.05,
        "n": n,
    }


# ---------------------------------------------------------------------------
# Wilcoxon signed-rank test
# ---------------------------------------------------------------------------

def wilcoxon_signed_rank(
    samples_a: list[float],
    samples_b: list[float],
) -> dict[str, Any]:
    """Wilcoxon signed-rank test for paired samples.

    Non-parametric alternative to the paired t-test, suitable when
    normality cannot be assumed.

    Effect size r = Z / sqrt(N), where Z is the normal approximation
    of the Wilcoxon statistic and N is the number of paired observations.

    Args:
        samples_a: Measurements from config A, one per paired observation.
        samples_b: Measurements from config B, one per paired observation.

    Returns:
        dict with keys: statistic, p_value, significant, effect_size_r, n.

    Raises:
        ValueError: If the two sample lists differ in length or have fewer
                    than 3 elements.
    """
    stats = _import_scipy_stats()

    if len(samples_a) != len(samples_b):
        raise ValueError(
            f"Sample lists must have equal length, got {len(samples_a)} and "
            f"{len(samples_b)}."
        )

    n = len(samples_a)

    if n == 0:
        return {
            "statistic": 0.0,
            "p_value": 1.0,
            "significant": False,
            "effect_size_r": 0.0,
            "n": 0,
        }

    if n < 3:
        return {
            "statistic": 0.0,
            "p_value": 1.0,
            "significant": False,
            "effect_size_r": 0.0,
            "n": n,
        }

    # Check if all differences are zero (identical samples)
    diffs = [a - b for a, b in zip(samples_a, samples_b)]
    if all(d == 0.0 for d in diffs):
        return {
            "statistic": 0.0,
            "p_value": 1.0,
            "significant": False,
            "effect_size_r": 0.0,
            "n": n,
        }

    result = stats.wilcoxon(samples_a, samples_b)
    statistic = float(result.statistic)
    p_value = float(result.pvalue)

    # Normal approximation for effect size:
    # Z = (T - mean_T) / std_T  where mean_T = n(n+1)/4
    # Simpler: use the inverse-normal of the p-value for a two-sided test.
    # Z = |norm.ppf(p/2)|
    if p_value < 1.0 and p_value > 0.0:
        z_score = abs(stats.norm.ppf(p_value / 2.0))
    else:
        z_score = 0.0

    effect_size_r = z_score / math.sqrt(n) if n > 0 else 0.0

    return {
        "statistic": statistic,
        "p_value": p_value,
        "significant": p_value < 0.05,
        "effect_size_r": effect_size_r,
        "n": n,
    }


# ---------------------------------------------------------------------------
# Paired t-test
# ---------------------------------------------------------------------------

def paired_t_test(
    samples_a: list[float],
    samples_b: list[float],
) -> dict[str, Any]:
    """Paired (dependent) t-test with Cohen's d effect size.

    Assumes that the paired differences are approximately normally
    distributed. For small or non-normal samples, prefer
    ``wilcoxon_signed_rank``.

    Cohen's d = mean(diff) / std(diff), where diff = a - b for each pair.

    Args:
        samples_a: Measurements from config A.
        samples_b: Measurements from config B.

    Returns:
        dict with keys: statistic, p_value, significant, cohens_d, n.

    Raises:
        ValueError: If lists differ in length.
    """
    stats = _import_scipy_stats()

    if len(samples_a) != len(samples_b):
        raise ValueError(
            f"Sample lists must have equal length, got {len(samples_a)} and "
            f"{len(samples_b)}."
        )

    n = len(samples_a)

    if n == 0:
        return {
            "statistic": 0.0,
            "p_value": 1.0,
            "significant": False,
            "cohens_d": 0.0,
            "n": 0,
        }

    if n < 3:
        return {
            "statistic": 0.0,
            "p_value": 1.0,
            "significant": False,
            "cohens_d": 0.0,
            "n": n,
        }

    diffs = [a - b for a, b in zip(samples_a, samples_b)]
    mean_diff = sum(diffs) / n
    var_diff = sum((d - mean_diff) ** 2 for d in diffs) / (n - 1)
    std_diff = math.sqrt(var_diff) if var_diff > 0 else 0.0

    # If all differences are identical (zero variance), t is undefined
    if std_diff == 0.0:
        return {
            "statistic": 0.0,
            "p_value": 1.0,
            "significant": False,
            "cohens_d": 0.0,
            "n": n,
        }

    result = stats.ttest_rel(samples_a, samples_b)
    statistic = float(result.statistic)
    p_value = float(result.pvalue)

    cohens_d = mean_diff / std_diff

    return {
        "statistic": statistic,
        "p_value": p_value,
        "significant": p_value < 0.05,
        "cohens_d": cohens_d,
        "n": n,
    }


# ---------------------------------------------------------------------------
# Confidence interval
# ---------------------------------------------------------------------------

def confidence_interval(
    values: list[float],
    confidence: float = 0.95,
) -> dict[str, Any]:
    """Compute the confidence interval for a list of values.

    Uses the Student's t-distribution critical value, which is appropriate
    for small sample sizes.

    Args:
        values: Sample measurements.
        confidence: Confidence level (default 0.95 for a 95 % CI).

    Returns:
        dict with keys: mean, std, ci_lower, ci_upper, n, confidence.
    """
    stats = _import_scipy_stats()

    n = len(values)

    if n == 0:
        return {
            "mean": 0.0,
            "std": 0.0,
            "ci_lower": 0.0,
            "ci_upper": 0.0,
            "n": 0,
            "confidence": confidence,
        }

    mean_val = sum(values) / n

    if n == 1:
        return {
            "mean": mean_val,
            "std": 0.0,
            "ci_lower": mean_val,
            "ci_upper": mean_val,
            "n": 1,
            "confidence": confidence,
        }

    var_val = sum((v - mean_val) ** 2 for v in values) / (n - 1)
    std_val = math.sqrt(var_val)
    se = std_val / math.sqrt(n)

    # Two-tailed critical value from the t-distribution
    alpha = 1.0 - confidence
    t_crit = stats.t.ppf(1.0 - alpha / 2.0, df=n - 1)

    margin = t_crit * se
    ci_lower = mean_val - margin
    ci_upper = mean_val + margin

    return {
        "mean": mean_val,
        "std": std_val,
        "ci_lower": ci_lower,
        "ci_upper": ci_upper,
        "n": n,
        "confidence": confidence,
    }


# ---------------------------------------------------------------------------
# Comprehensive config comparison
# ---------------------------------------------------------------------------

def compare_configs(
    metrics_a: list[dict],
    metrics_b: list[dict],
    metric_keys: list[str],
) -> dict[str, Any]:
    """Run a comprehensive statistical comparison between two configurations.

    For each metric key, extracts the corresponding values from both lists
    of metric dicts and runs:
        - paired_t_test
        - wilcoxon_signed_rank
        - confidence_interval (for each config and for the difference)

    Args:
        metrics_a: List of metric dicts from config A (e.g., stateless runs).
                   Each dict should contain at least the keys listed in
                   *metric_keys*.
        metrics_b: List of metric dicts from config B (e.g., cumulative runs).
        metric_keys: Which numeric keys to compare (e.g.,
                     ``["precision", "recall", "f1_score"]``).

    Returns:
        dict mapping each metric key to a sub-dict containing:
            - paired_t: result of ``paired_t_test``
            - wilcoxon: result of ``wilcoxon_signed_rank``
            - ci_a: confidence interval for config A values
            - ci_b: confidence interval for config B values
            - ci_diff: confidence interval for the paired differences
            - summary: human-readable one-line summary string

    Raises:
        ValueError: If metrics_a and metrics_b have different lengths.
    """
    if len(metrics_a) != len(metrics_b):
        raise ValueError(
            f"Metric lists must have equal length for paired comparison, "
            f"got {len(metrics_a)} and {len(metrics_b)}."
        )

    n = len(metrics_a)
    results: dict[str, Any] = {}

    for key in metric_keys:
        # Extract values, skipping entries where the key is missing or None
        vals_a: list[float] = []
        vals_b: list[float] = []
        for ma, mb in zip(metrics_a, metrics_b):
            va = ma.get(key)
            vb = mb.get(key)
            if va is not None and vb is not None:
                vals_a.append(float(va))
                vals_b.append(float(vb))

        paired_n = len(vals_a)

        if paired_n == 0:
            results[key] = {
                "paired_t": paired_t_test([], []),
                "wilcoxon": wilcoxon_signed_rank([], []),
                "ci_a": confidence_interval([]),
                "ci_b": confidence_interval([]),
                "ci_diff": confidence_interval([]),
                "summary": f"{key}: no valid paired observations.",
            }
            continue

        t_result = paired_t_test(vals_a, vals_b)
        w_result = wilcoxon_signed_rank(vals_a, vals_b)
        ci_a = confidence_interval(vals_a)
        ci_b = confidence_interval(vals_b)

        diffs = [a - b for a, b in zip(vals_a, vals_b)]
        ci_diff = confidence_interval(diffs)

        # Build a human-readable summary
        direction = "A > B" if ci_diff["mean"] > 0 else (
            "B > A" if ci_diff["mean"] < 0 else "A == B"
        )
        sig_label = "significant" if t_result["significant"] else "not significant"
        summary = (
            f"{key}: mean_A={ci_a['mean']:.4f}, mean_B={ci_b['mean']:.4f}, "
            f"diff={ci_diff['mean']:+.4f} ({direction}), "
            f"t-test p={t_result['p_value']:.4f} ({sig_label}), "
            f"Cohen's d={t_result['cohens_d']:.3f}, n={paired_n}"
        )

        results[key] = {
            "paired_t": t_result,
            "wilcoxon": w_result,
            "ci_a": ci_a,
            "ci_b": ci_b,
            "ci_diff": ci_diff,
            "summary": summary,
        }

    return results
