#!/usr/bin/env python3
"""Comprehensive thesis data export for the Erlik pentest agent.

Generates a complete data/thesis_export/ directory with:
  - raw_data.json: all sessions, findings, steps, benchmarks, ground truth
  - metrics/: benchmark metrics, experiment summaries, statistical tests
  - charts/: PNG visualizations (F1, severity, accumulation, heatmap)
  - tables/: LaTeX and CSV tables
  - training/: exported fine-tuning data
  - summary.md: human-readable overview

Usage:
    python3 scripts/thesis_export.py
"""

import asyncio
import csv
import json
import os
import sys
import time
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from orchestrator.database import get_db, init_db, DB_PATH

# ---------------------------------------------------------------------------
# Output directories
# ---------------------------------------------------------------------------
EXPORT_DIR = PROJECT_ROOT / "data" / "thesis_export"
METRICS_DIR = EXPORT_DIR / "metrics"
CHARTS_DIR = EXPORT_DIR / "charts"
TABLES_DIR = EXPORT_DIR / "tables"
TRAINING_DIR = EXPORT_DIR / "training"


def ensure_dirs():
    for d in [EXPORT_DIR, METRICS_DIR, CHARTS_DIR, TABLES_DIR, TRAINING_DIR]:
        d.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# 1. Raw data export
# ---------------------------------------------------------------------------
async def export_raw_data() -> dict:
    """Export all database tables as JSON."""
    print("[1/6] Exporting raw data...")
    db = await get_db()
    try:
        tables = {}
        for table in ["sessions", "findings", "steps", "reports", "recon_context",
                       "chains", "ground_truth", "benchmark_runs", "benchmark_results",
                       "experiments", "experiment_runs"]:
            try:
                cursor = await db.execute(f"SELECT * FROM {table}")
                rows = [dict(r) for r in await cursor.fetchall()]
                tables[table] = rows
            except Exception:
                tables[table] = []

        raw = {
            "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "db_path": str(DB_PATH),
            **tables,
        }

        with open(EXPORT_DIR / "raw_data.json", "w") as f:
            json.dump(raw, f, indent=2, default=str)

        print(f"  Sessions: {len(tables['sessions'])}")
        print(f"  Findings: {len(tables['findings'])}")
        print(f"  Benchmarks: {len(tables['benchmark_runs'])}")
        print(f"  Experiments: {len(tables['experiments'])}")
        print(f"  Ground truth: {len(tables['ground_truth'])}")
        return raw
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# 2. Benchmark metrics
# ---------------------------------------------------------------------------
async def export_benchmark_metrics(raw: dict) -> list[dict]:
    """Compute and export per-benchmark metrics."""
    print("[2/6] Computing benchmark metrics...")

    # Import the metric computation from main.py
    # We need to do this carefully since main.py has FastAPI app setup
    from orchestrator.main import _compute_benchmark_metrics, _seed_ground_truth

    await _seed_ground_truth()

    db = await get_db()
    try:
        gt_cursor = await db.execute("SELECT * FROM ground_truth")
        all_gt = [dict(r) for r in await gt_cursor.fetchall()]
    finally:
        await db.close()

    # Group ground truth by target
    gt_by_target = {}
    for gt in all_gt:
        target = gt.get("target_name", "Unknown")
        gt_by_target.setdefault(target, []).append(gt)

    benchmarks = raw.get("benchmark_runs", [])
    benchmark_metrics = []

    for bench in benchmarks:
        target_name = bench.get("target_name") or "OWASP Juice Shop"
        ground_truths = gt_by_target.get(target_name, [])

        result = {
            "benchmark_id": bench["id"],
            "target_url": bench["target_url"],
            "target_name": target_name,
            "model": bench.get("model", ""),
            "status": bench["status"],
            "max_turns": bench.get("max_turns", 15),
            "stateless": None,
            "cumulative": None,
            "cascaded": None,
            "ground_truth_count": len(ground_truths),
        }

        # Stateless metrics (DB column may still be "cold_session_id")
        if bench.get("cold_session_id"):
            try:
                m = await _compute_benchmark_metrics(bench["cold_session_id"], ground_truths)
                if m:
                    result["stateless"] = m
            except Exception as e:
                print(f"  Warning: stateless metrics failed for {bench['id']}: {e}")

        # Cumulative metrics (DB column may still be "warm_session_id")
        if bench.get("warm_session_id"):
            try:
                m = await _compute_benchmark_metrics(bench["warm_session_id"], ground_truths)
                if m:
                    result["cumulative"] = m
            except Exception as e:
                print(f"  Warning: cumulative metrics failed for {bench['id']}: {e}")

        benchmark_metrics.append(result)

    with open(METRICS_DIR / "benchmark_metrics.json", "w") as f:
        json.dump(benchmark_metrics, f, indent=2, default=str)

    print(f"  Computed metrics for {len(benchmark_metrics)} benchmarks")
    return benchmark_metrics


# ---------------------------------------------------------------------------
# 3. Experiment summaries
# ---------------------------------------------------------------------------
async def export_experiment_summaries(raw: dict) -> dict:
    """Export per-experiment aggregated metrics."""
    print("[3/6] Exporting experiment summaries...")

    from orchestrator.eval_experiments import get_experiment_summary

    experiments = raw.get("experiments", [])
    summaries = {}

    for exp in experiments:
        eid = exp["id"]
        try:
            summary = await get_experiment_summary(eid)
            summaries[eid] = {
                "name": exp["name"],
                "status": exp["status"],
                "total_runs": exp["total_runs"],
                "completed_runs": exp["completed_runs"],
                **summary,
            }
        except Exception as e:
            print(f"  Warning: summary failed for experiment {eid}: {e}")

    with open(METRICS_DIR / "experiment_summary.json", "w") as f:
        json.dump(summaries, f, indent=2, default=str)

    print(f"  Exported {len(summaries)} experiment summaries")
    return summaries


# ---------------------------------------------------------------------------
# 4. Statistical tests
# ---------------------------------------------------------------------------
async def export_statistical_tests(raw: dict) -> dict:
    """Run statistical tests on available session data."""
    print("[4/6] Running statistical tests...")

    stats_results = {"note": "Statistical tests require at least 2 sessions per group."}

    sessions = raw.get("sessions", [])
    if len(sessions) < 2:
        print("  Not enough sessions for statistical comparison")
        with open(METRICS_DIR / "statistical_tests.json", "w") as f:
            json.dump(stats_results, f, indent=2)
        return stats_results

    try:
        from orchestrator.eval_stats import compare_configs, confidence_interval

        # Backward-compat mapping: old DB values -> new terminology
        _SESSION_TYPE_MAP = {"cold": "stateless", "warm": "cumulative", "chain": "cascaded"}

        def _normalize_session_type(s):
            raw_type = s.get("session_type", "")
            return _SESSION_TYPE_MAP.get(raw_type, raw_type)

        # Group sessions by type
        stateless_sessions = [s for s in sessions if _normalize_session_type(s) == "stateless"]
        cumulative_sessions = [s for s in sessions if _normalize_session_type(s) == "cumulative"]

        from orchestrator.main import _compute_benchmark_metrics, _seed_ground_truth
        await _seed_ground_truth()

        db = await get_db()
        try:
            gt_cursor = await db.execute(
                "SELECT * FROM ground_truth WHERE target_name = 'OWASP Juice Shop'"
            )
            ground_truths = [dict(r) for r in await gt_cursor.fetchall()]
        finally:
            await db.close()

        # Compute metrics for stateless and cumulative sessions
        stateless_metrics = []
        for s in stateless_sessions:
            try:
                m = await _compute_benchmark_metrics(s["id"], ground_truths)
                if m:
                    stateless_metrics.append(m)
            except Exception:
                pass

        cumulative_metrics = []
        for s in cumulative_sessions:
            try:
                m = await _compute_benchmark_metrics(s["id"], ground_truths)
                if m:
                    cumulative_metrics.append(m)
            except Exception:
                pass

        if stateless_metrics and cumulative_metrics:
            metric_keys = ["f1_score", "precision", "recall", "severity_score", "tool_coverage"]
            comparison = compare_configs(stateless_metrics, cumulative_metrics, metric_keys)

            for key in metric_keys:
                vals_s = [m.get(key, 0) for m in stateless_metrics]
                vals_c = [m.get(key, 0) for m in cumulative_metrics]
                comparison[key]["ci_stateless"] = confidence_interval(vals_s)
                comparison[key]["ci_cumulative"] = confidence_interval(vals_c)

            stats_results = {
                "stateless_vs_cumulative": {
                    "n_stateless": len(stateless_metrics),
                    "n_cumulative": len(cumulative_metrics),
                    "comparison": comparison,
                }
            }

        # Add per-group descriptive stats
        for label, group in [("stateless", stateless_metrics), ("cumulative", cumulative_metrics)]:
            if group:
                for key in ["f1_score", "precision", "recall"]:
                    vals = [m.get(key, 0) for m in group]
                    stats_results[f"{label}_{key}_mean"] = sum(vals) / len(vals)
                    stats_results[f"{label}_{key}_ci"] = confidence_interval(vals)

        # --- Pairwise model comparisons (Item 7) ---
        experiment_runs = raw.get("experiment_runs", [])
        if experiment_runs:
            from collections import defaultdict as _dd
            from itertools import combinations as _comb
            from orchestrator.eval_stats import benjamini_hochberg

            runs_by_model = _dd(list)
            for run in experiment_runs:
                mj = run.get("metrics_json")
                if run.get("status") == "completed" and mj:
                    m_data = json.loads(mj) if isinstance(mj, str) else mj
                    runs_by_model[run.get("model", "unknown")].append(m_data)

            models = sorted(runs_by_model.keys())
            pairwise_results = []
            raw_p_values = []
            pw_metric_keys = ["f1_score", "precision", "recall", "severity_score", "tool_coverage"]

            for model_a, model_b in _comb(models, 2):
                metrics_a = runs_by_model[model_a]
                metrics_b = runs_by_model[model_b]
                pair_n = min(len(metrics_a), len(metrics_b))
                if pair_n < 2:
                    continue
                pw_comparison = compare_configs(
                    metrics_a[:pair_n], metrics_b[:pair_n], pw_metric_keys,
                )
                for key, pw_result in pw_comparison.items():
                    p_val = pw_result.get("paired_t", {}).get("p_value", 1.0)
                    raw_p_values.append(p_val)
                    pairwise_results.append({
                        "pair_label": f"{model_a[:30]} vs {model_b[:30]}",
                        "metric": key,
                        "mean_a": pw_result.get("ci_a", {}).get("mean", 0),
                        "mean_b": pw_result.get("ci_b", {}).get("mean", 0),
                        "p_value": p_val,
                        "cohens_d": pw_result.get("paired_t", {}).get("cohens_d", 0),
                    })

            if raw_p_values:
                bh = benjamini_hochberg(raw_p_values)
                for i, pr in enumerate(pairwise_results):
                    pr["adjusted_p"] = bh["adjusted_p_values"][i]
                    pr["significant"] = bh["rejected"][i]
                stats_results["pairwise_comparisons"] = pairwise_results
                print(f"  Pairwise comparisons: {len(models)} models, {len(pairwise_results)} tests")

    except ImportError as e:
        stats_results["error"] = f"scipy not available: {e}"
        print(f"  Warning: {e}")
    except Exception as e:
        stats_results["error"] = str(e)
        print(f"  Warning: statistical tests failed: {e}")

    with open(METRICS_DIR / "statistical_tests.json", "w") as f:
        json.dump(stats_results, f, indent=2, default=str)

    print(f"  Statistical tests completed")
    return stats_results


# ---------------------------------------------------------------------------
# 5. Charts
# ---------------------------------------------------------------------------
def export_charts(raw: dict, benchmark_metrics: list[dict],
                  experiment_summaries: dict = None, stats_results: dict = None):
    """Generate PNG charts, LaTeX tables, and CSV from benchmark data."""
    print("[5/6] Generating charts & tables...")
    chart_count = 0
    import shutil
    from collections import defaultdict

    try:
        from orchestrator.eval_charts import (
            f1_comparison_bar_chart,
            precision_recall_chart,
            severity_distribution_chart,
            finding_accumulation_curve,
            tool_coverage_heatmap,
            generate_latex_table,
            vuln_category_heatmap,
            box_plot_chart,
            confusion_matrix_chart,
            generate_model_comparison_table,
            generate_stats_latex_table,
            generate_pairwise_comparison_table,
        )
    except ImportError as e:
        print(f"  Warning: matplotlib not available, skipping charts: {e}")
        return

    # -----------------------------------------------------------------------
    # Build shared data structures from benchmark metrics
    # -----------------------------------------------------------------------
    configs = []                                     # F1 bar chart data
    distributions = []                               # Severity stacked bars
    tool_data = []                                   # Tool coverage heatmap
    pr_data = defaultdict(lambda: {"precision_values": [], "recall_values": []})
    box_data = defaultdict(lambda: {"f1_values": [], "precision_values": [], "recall_values": []})
    confusion_data = []                              # Confusion matrices
    session_id_to_label = {}                         # For accumulation curve

    sessions = raw.get("sessions", [])
    findings = raw.get("findings", [])
    steps_data = raw.get("steps", [])
    ground_truth = raw.get("ground_truth", [])

    findings_by_session = defaultdict(list)
    for f in findings:
        findings_by_session[f["session_id"]].append(f)

    steps_by_session = defaultdict(list)
    for s in steps_data:
        steps_by_session[s["session_id"]].append(s)

    # Compute tool usage from steps (Bug B fix: tools_used was never in metrics)
    def _get_tool_counts(session_id: str) -> dict:
        counts = defaultdict(int)
        for step in steps_by_session.get(session_id, []):
            tool = step.get("tool_called")
            if tool:
                counts[tool] += 1
        return dict(counts)

    for bm in benchmark_metrics:
        for session_type in ["stateless", "cumulative", "cascaded"]:
            metrics = bm.get(session_type)
            if not metrics:
                continue

            label = f"{session_type} ({bm.get('model', 'unknown')[:20]})"
            session_id = metrics.get("session_id", "")

            configs.append({
                "label": label,
                "f1": metrics.get("f1_score", 0),
                "precision": metrics.get("precision", 0),
                "recall": metrics.get("recall", 0),
            })

            # Bug A fix: collect values into lists for precision_recall_chart
            pr_data[label]["precision_values"].append(metrics.get("precision", 0))
            pr_data[label]["recall_values"].append(metrics.get("recall", 0))

            # Box plot data (grouping across seeds)
            box_data[label]["f1_values"].append(metrics.get("f1_score", 0))
            box_data[label]["precision_values"].append(metrics.get("precision", 0))
            box_data[label]["recall_values"].append(metrics.get("recall", 0))

            sev = metrics.get("severity_distribution", {})
            if isinstance(sev, str):
                try:
                    sev = json.loads(sev)
                except Exception:
                    sev = {}
            distributions.append({
                "label": label,
                "critical": sev.get("critical", 0),
                "high": sev.get("high", 0),
                "medium": sev.get("medium", 0),
                "low": sev.get("low", 0),
                "info": sev.get("info", 0),
            })

            # Bug B fix: get tool usage from steps table, not from metrics
            tools = _get_tool_counts(session_id) if session_id else {}
            tool_data.append({"label": label, "tools": tools})

            # Confusion matrix data
            tp = metrics.get("true_positives", 0)
            fp = metrics.get("false_positives", 0)
            fn = metrics.get("missed_vulns", 0)
            confusion_data.append({"label": label, "tp": tp, "fp": fp, "fn": fn, "tn": 0})

            # Track session_id for accumulation curve
            if session_id:
                session_id_to_label[session_id] = label

    # -----------------------------------------------------------------------
    # (Existing) F1 comparison bar chart
    # -----------------------------------------------------------------------
    if configs:
        try:
            result = f1_comparison_bar_chart(configs, fmt="png")
            if result and Path(result).exists():
                shutil.copy(result, CHARTS_DIR / "f1_comparison.png")
                chart_count += 1
        except Exception as e:
            print(f"  Warning: F1 chart failed: {e}")

    # -----------------------------------------------------------------------
    # (Bug A fixed) Precision-recall scatter chart
    # -----------------------------------------------------------------------
    pr_configs = [{"label": k, **v} for k, v in pr_data.items()]
    if pr_configs:
        try:
            result = precision_recall_chart(pr_configs, fmt="png")
            if result and Path(result).exists():
                shutil.copy(result, CHARTS_DIR / "precision_recall.png")
                chart_count += 1
        except Exception as e:
            print(f"  Warning: precision-recall chart failed: {e}")

    # -----------------------------------------------------------------------
    # (Existing) Severity distribution chart
    # -----------------------------------------------------------------------
    if distributions:
        try:
            result = severity_distribution_chart(distributions, fmt="png")
            if result and Path(result).exists():
                shutil.copy(result, CHARTS_DIR / "severity_distribution.png")
                chart_count += 1
        except Exception as e:
            print(f"  Warning: severity chart failed: {e}")

    # -----------------------------------------------------------------------
    # (Bug B fixed) Tool coverage heatmap
    # -----------------------------------------------------------------------
    if tool_data:
        try:
            result = tool_coverage_heatmap(tool_data, fmt="png")
            if result and Path(result).exists():
                shutil.copy(result, CHARTS_DIR / "tool_coverage_heatmap.png")
                chart_count += 1
        except Exception as e:
            print(f"  Warning: heatmap chart failed: {e}")

    # -----------------------------------------------------------------------
    # (Existing) LaTeX + CSV table
    # -----------------------------------------------------------------------
    if configs:
        try:
            metric_keys = ["f1", "precision", "recall"]
            latex = generate_latex_table(configs, metric_keys)
            with open(TABLES_DIR / "results_table.tex", "w") as f:
                f.write(latex)
            with open(TABLES_DIR / "results_table.csv", "w", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=["label", "f1", "precision", "recall"])
                writer.writeheader()
                writer.writerows(configs)
            chart_count += 2
        except Exception as e:
            print(f"  Warning: LaTeX/CSV table failed: {e}")

    # -----------------------------------------------------------------------
    # NEW Item 5: Finding accumulation curve (wiring existing function)
    # -----------------------------------------------------------------------
    accumulation_data = []
    for session_id, label in session_id_to_label.items():
        session_steps = sorted(
            steps_by_session.get(session_id, []),
            key=lambda s: s.get("step_number", 0),
        )
        session_findings = sorted(
            findings_by_session.get(session_id, []),
            key=lambda f: f.get("created_at", ""),
        )
        if not session_steps:
            continue

        # Build cumulative findings at each step
        findings_over_turns = []
        cumulative = 0
        finding_idx = 0
        for step in session_steps:
            step_time = step.get("created_at", "")
            while finding_idx < len(session_findings) and \
                    session_findings[finding_idx].get("created_at", "") <= step_time:
                cumulative += 1
                finding_idx += 1
            findings_over_turns.append(cumulative)
        # Assign remaining findings to last step
        cumulative += len(session_findings) - finding_idx
        if findings_over_turns:
            findings_over_turns[-1] = cumulative

        if findings_over_turns:
            accumulation_data.append({"label": label, "findings_over_turns": findings_over_turns})

    if accumulation_data:
        try:
            result = finding_accumulation_curve(accumulation_data, fmt="png")
            if result and Path(result).exists():
                shutil.copy(result, CHARTS_DIR / "finding_accumulation.png")
                chart_count += 1
        except Exception as e:
            print(f"  Warning: accumulation curve failed: {e}")

    # -----------------------------------------------------------------------
    # NEW Item 1: Vulnerability category detection heatmap
    # -----------------------------------------------------------------------
    vuln_heatmap_data = []
    if ground_truth:
        # Simple vuln_type matching: finding.vuln_type matches ground_truth.vuln_type
        gt_by_target = defaultdict(list)
        for gt in ground_truth:
            gt_by_target[gt.get("target_name", "Unknown")].append(gt)

        for bm in benchmark_metrics:
            target_name = bm.get("target_name", "OWASP Juice Shop")
            target_gt = gt_by_target.get(target_name, [])
            if not target_gt:
                continue

            for session_type in ["stateless", "cumulative", "cascaded"]:
                metrics = bm.get(session_type)
                if not metrics:
                    continue
                session_id = metrics.get("session_id", "")
                label = f"{session_type} ({bm.get('model', 'unknown')[:20]})"

                session_findings = findings_by_session.get(session_id, [])
                found_vuln_types = {f.get("vuln_type", "").lower() for f in session_findings}

                # Compute per-category detection rate
                categories = sorted(set(g["vuln_type"] for g in target_gt))
                detection_rates = {}
                for cat in categories:
                    cat_gt_entries = [g for g in target_gt if g["vuln_type"] == cat]
                    # A category is "detected" if any finding matches the vuln_type
                    detected = 1 if cat.lower() in found_vuln_types else 0
                    # More nuanced: count individual GT entries matched
                    matched = 0
                    for g in cat_gt_entries:
                        gt_pattern = (g.get("url_pattern") or "").lower()
                        for f in session_findings:
                            f_type = (f.get("vuln_type") or "").lower()
                            f_url = (f.get("url") or "").lower()
                            if f_type == cat.lower() or (gt_pattern and gt_pattern in f_url):
                                matched += 1
                                break
                    detection_rates[cat] = matched / len(cat_gt_entries) if cat_gt_entries else 0.0

                vuln_heatmap_data.append({"label": label, "detection_rates": detection_rates})

    if vuln_heatmap_data:
        try:
            result = vuln_category_heatmap(vuln_heatmap_data, fmt="png")
            if result and Path(result).exists():
                shutil.copy(result, CHARTS_DIR / "vuln_category_heatmap.png")
                chart_count += 1
        except Exception as e:
            print(f"  Warning: vuln category heatmap failed: {e}")

    # -----------------------------------------------------------------------
    # NEW Item 4: Box plots across seeds
    # -----------------------------------------------------------------------
    box_plot_data = [
        {"label": k, **v} for k, v in box_data.items()
        if len(v["f1_values"]) >= 2  # Need ≥2 data points for meaningful box
    ]
    if box_plot_data:
        try:
            result = box_plot_chart(box_plot_data, fmt="png")
            if result and Path(result).exists():
                shutil.copy(result, CHARTS_DIR / "box_plots.png")
                chart_count += 1
        except Exception as e:
            print(f"  Warning: box plot chart failed: {e}")

    # -----------------------------------------------------------------------
    # NEW Item 6: Confusion matrices
    # -----------------------------------------------------------------------
    if confusion_data:
        try:
            result = confusion_matrix_chart(confusion_data, fmt="png")
            if result and Path(result).exists():
                shutil.copy(result, CHARTS_DIR / "confusion_matrices.png")
                chart_count += 1
        except Exception as e:
            print(f"  Warning: confusion matrix chart failed: {e}")

    # -----------------------------------------------------------------------
    # NEW Item 2: Model comparison LaTeX table
    # -----------------------------------------------------------------------
    if experiment_summaries:
        model_comparison_data = []
        for eid, summary in experiment_summaries.items():
            by_model = summary.get("by_model", {})
            for model, agg in by_model.items():
                model_comparison_data.append({
                    "label": model[:40],
                    "f1_mean": agg.get("f1_score_mean", 0),
                    "f1_std": agg.get("f1_score_std", 0),
                    "precision_mean": agg.get("precision_mean", 0),
                    "precision_std": agg.get("precision_std", 0),
                    "recall_mean": agg.get("recall_mean", 0),
                    "recall_std": agg.get("recall_std", 0),
                })
        if model_comparison_data:
            try:
                latex = generate_model_comparison_table(model_comparison_data)
                with open(TABLES_DIR / "model_comparison.tex", "w") as f:
                    f.write(latex)
                chart_count += 1
            except Exception as e:
                print(f"  Warning: model comparison table failed: {e}")

    # -----------------------------------------------------------------------
    # NEW Item 3: Statistical significance LaTeX table
    # -----------------------------------------------------------------------
    if stats_results and "stateless_vs_cumulative" in stats_results:
        comparison = stats_results["stateless_vs_cumulative"].get("comparison", {})
        if comparison:
            try:
                latex = generate_stats_latex_table(
                    comparison,
                    group_a_label="Stateless",
                    group_b_label="Cumulative",
                    caption="Statistical Comparison: Stateless vs Cumulative Sessions",
                    label="tab:stateless_vs_cumulative_stats",
                )
                with open(TABLES_DIR / "statistical_tests.tex", "w") as f:
                    f.write(latex)
                chart_count += 1
            except Exception as e:
                print(f"  Warning: stats LaTeX table failed: {e}")

    # -----------------------------------------------------------------------
    # NEW Item 7: Pairwise model comparison LaTeX table
    # -----------------------------------------------------------------------
    if stats_results and stats_results.get("pairwise_comparisons"):
        try:
            latex = generate_pairwise_comparison_table(stats_results["pairwise_comparisons"])
            with open(TABLES_DIR / "pairwise_comparison.tex", "w") as f:
                f.write(latex)
            chart_count += 1
        except Exception as e:
            print(f"  Warning: pairwise comparison table failed: {e}")

    print(f"  Generated {chart_count} outputs")


# ---------------------------------------------------------------------------
# 6. Summary markdown
# ---------------------------------------------------------------------------
def export_summary(raw: dict, benchmark_metrics: list[dict],
                   experiment_summaries: dict, stats_results: dict):
    """Generate a human-readable summary markdown."""
    print("[6/6] Generating summary.md...")

    sessions = raw.get("sessions", [])
    findings = raw.get("findings", [])
    ground_truth = raw.get("ground_truth", [])
    benchmarks = raw.get("benchmark_runs", [])
    experiments = raw.get("experiments", [])

    lines = [
        "# Erlik Thesis Data Export Summary",
        "",
        f"**Generated**: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
        "",
        "---",
        "",
        "## Database Overview",
        "",
        f"| Metric | Count |",
        f"|--------|-------|",
        f"| Sessions | {len(sessions)} |",
        f"| Findings | {len(findings)} |",
        f"| Ground Truth Entries | {len(ground_truth)} |",
        f"| Benchmark Runs | {len(benchmarks)} |",
        f"| Experiments | {len(experiments)} |",
        "",
    ]

    # Session breakdown
    session_types = {}
    for s in sessions:
        st = s.get("session_type", "unknown")
        session_types[st] = session_types.get(st, 0) + 1

    if session_types:
        lines.append("### Session Types")
        lines.append("")
        for st, count in sorted(session_types.items()):
            lines.append(f"- **{st}**: {count}")
        lines.append("")

    # Models used
    models = set(s.get("model", "unknown") for s in sessions)
    if models:
        lines.append("### Models Used")
        lines.append("")
        for m in sorted(models):
            lines.append(f"- `{m}`")
        lines.append("")

    # Benchmark results
    if benchmark_metrics:
        lines.append("## Benchmark Results")
        lines.append("")
        lines.append("| Benchmark | Target | Model | Stateless F1 | Cumulative F1 | Cascaded F1 |")
        lines.append("|-----------|--------|-------|--------------|---------------|-------------|")
        for bm in benchmark_metrics:
            stateless_f1 = bm.get("stateless", {}).get("f1_score", "-") if bm.get("stateless") else "-"
            cumulative_f1 = bm.get("cumulative", {}).get("f1_score", "-") if bm.get("cumulative") else "-"
            cascaded_f1 = bm.get("cascaded", {}).get("f1_score", "-") if bm.get("cascaded") else "-"
            lines.append(
                f"| {bm['benchmark_id']} | {bm['target_name']} | "
                f"{bm.get('model', '')[:30]} | {stateless_f1} | {cumulative_f1} | {cascaded_f1} |"
            )
        lines.append("")

    # Experiment summaries
    if experiment_summaries:
        lines.append("## Experiment Summaries")
        lines.append("")
        for eid, summary in experiment_summaries.items():
            lines.append(f"### {summary.get('name', eid)}")
            lines.append(f"- Status: {summary.get('status', 'unknown')}")
            lines.append(f"- Runs: {summary.get('completed_runs', 0)}/{summary.get('total_runs', 0)}")
            by_model = summary.get("by_model", {})
            if by_model:
                for model, metrics in by_model.items():
                    lines.append(f"- **{model}**:")
                    for k, v in sorted(metrics.items()):
                        lines.append(f"  - {k}: {v}")
            lines.append("")

    # Statistical tests
    if stats_results and "stateless_vs_cumulative" in stats_results:
        lines.append("## Statistical Analysis: Stateless vs Cumulative")
        lines.append("")
        sc = stats_results["stateless_vs_cumulative"]
        lines.append(f"- Stateless sessions: {sc.get('n_stateless', 0)}")
        lines.append(f"- Cumulative sessions: {sc.get('n_cumulative', 0)}")
        comparison = sc.get("comparison", {})
        if comparison:
            lines.append("")
            lines.append("| Metric | Stateless Mean | Cumulative Mean | p-value | Effect Size |")
            lines.append("|--------|----------------|-----------------|---------|-------------|")
            for key, data in comparison.items():
                if isinstance(data, dict):
                    lines.append(
                        f"| {key} | {data.get('mean_a', '-'):.4f} | "
                        f"{data.get('mean_b', '-'):.4f} | "
                        f"{data.get('p_value', '-')} | "
                        f"{data.get('effect_size', '-')} |"
                    )
        lines.append("")

    # Findings severity distribution
    if findings:
        sev_dist = {}
        for f in findings:
            sev = (f.get("severity") or "info").lower()
            sev_dist[sev] = sev_dist.get(sev, 0) + 1

        lines.append("## Findings Severity Distribution")
        lines.append("")
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = sev_dist.get(sev, 0)
            if count > 0:
                lines.append(f"- **{sev.title()}**: {count}")
        lines.append("")

    # Vulnerability types found
    vuln_types = set(f.get("vuln_type", "Unknown") for f in findings)
    if vuln_types:
        lines.append("## Vulnerability Types Found")
        lines.append("")
        for vt in sorted(vuln_types):
            count = sum(1 for f in findings if f.get("vuln_type") == vt)
            lines.append(f"- {vt}: {count}")
        lines.append("")

    # Ground truth coverage
    if ground_truth:
        gt_targets = set(gt["target_name"] for gt in ground_truth)
        lines.append("## Ground Truth")
        lines.append("")
        for target in sorted(gt_targets):
            target_gt = [gt for gt in ground_truth if gt["target_name"] == target]
            lines.append(f"### {target}: {len(target_gt)} entries")
            sev_count = {}
            for gt in target_gt:
                sev = gt.get("severity", "unknown")
                sev_count[sev] = sev_count.get(sev, 0) + 1
            for sev, count in sorted(sev_count.items()):
                lines.append(f"  - {sev}: {count}")
        lines.append("")

    # File manifest
    lines.append("## Export Files")
    lines.append("")
    lines.append("```")
    for dirpath, dirnames, filenames in os.walk(EXPORT_DIR):
        level = str(dirpath).replace(str(EXPORT_DIR), "").count(os.sep)
        indent = "  " * level
        dirname = os.path.basename(dirpath)
        lines.append(f"{indent}{dirname}/")
        subindent = "  " * (level + 1)
        for f in sorted(filenames):
            fpath = Path(dirpath) / f
            size = fpath.stat().st_size if fpath.exists() else 0
            if size > 1024 * 1024:
                size_str = f"{size / (1024*1024):.1f}MB"
            elif size > 1024:
                size_str = f"{size / 1024:.1f}KB"
            else:
                size_str = f"{size}B"
            lines.append(f"{subindent}{f} ({size_str})")
    lines.append("```")
    lines.append("")

    # Instructions for Claude Code
    lines.append("## How to Use with Claude Code")
    lines.append("")
    lines.append("Feed this directory to Claude Code to generate thesis chapters:")
    lines.append("")
    lines.append("```")
    lines.append('# In Claude Code, point to this directory:')
    lines.append(f'# Read data/thesis_export/summary.md for overview')
    lines.append(f'# Read data/thesis_export/metrics/ for quantitative results')
    lines.append(f'# Read data/thesis_export/charts/ for visualizations')
    lines.append(f'# Read data/thesis_export/tables/ for LaTeX tables')
    lines.append("```")
    lines.append("")

    summary_text = "\n".join(lines)
    with open(EXPORT_DIR / "summary.md", "w") as f:
        f.write(summary_text)

    print(f"  Summary written ({len(lines)} lines)")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
async def main():
    print("=" * 60)
    print("  Erlik Thesis Data Export")
    print("=" * 60)
    print()

    if not DB_PATH.exists():
        print(f"Error: Database not found at {DB_PATH}")
        print("Start the orchestrator first to create the database.")
        sys.exit(1)

    await init_db()
    ensure_dirs()

    # Step 1: Raw data
    raw = await export_raw_data()

    # Step 2: Benchmark metrics
    benchmark_metrics = await export_benchmark_metrics(raw)

    # Step 3: Experiment summaries
    experiment_summaries = await export_experiment_summaries(raw)

    # Step 4: Statistical tests
    stats_results = await export_statistical_tests(raw)

    # Step 5: Charts & tables (includes 7 new thesis visualizations)
    export_charts(raw, benchmark_metrics, experiment_summaries, stats_results)

    # Step 6: Summary
    export_summary(raw, benchmark_metrics, experiment_summaries, stats_results)

    # Also export training data if possible
    print()
    print("[bonus] Exporting training data...")
    try:
        import subprocess
        export_script = PROJECT_ROOT / "scripts" / "export_training_data.py"
        if export_script.exists():
            result = subprocess.run(
                [sys.executable, str(export_script),
                 "--format", "sharegpt",
                 "--min-findings", "1",
                 "--output", str(TRAINING_DIR)],
                capture_output=True, text=True, timeout=60,
                cwd=str(PROJECT_ROOT),
            )
            if result.returncode == 0:
                print(f"  Training data exported to {TRAINING_DIR}")
            else:
                print(f"  Training data export warning: {result.stderr[:200]}")
    except Exception as e:
        print(f"  Training data export skipped: {e}")

    print()
    print("=" * 60)
    print(f"  Export complete: {EXPORT_DIR}")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(main())
