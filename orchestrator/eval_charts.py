"""
Evaluation visualization module for the Erlik pentest thesis framework.

Generates matplotlib charts with a cyberpunk dark theme (dark background,
neon green / cyan / magenta accents) that matches the Erlik dashboard style.

Usage
-----
    from orchestrator.eval_charts import f1_comparison_bar_chart

    html_img = f1_comparison_bar_chart(configs, fmt="base64")
    saved    = f1_comparison_bar_chart(configs, fmt="png")
"""

from __future__ import annotations

import base64
import io
from pathlib import Path
from typing import Any

__all__ = [
    "f1_comparison_bar_chart",
    "precision_recall_chart",
    "severity_distribution_chart",
    "finding_accumulation_curve",
    "tool_coverage_heatmap",
    "generate_latex_table",
    # Thesis visualization additions
    "vuln_category_heatmap",
    "box_plot_chart",
    "confusion_matrix_chart",
    "generate_model_comparison_table",
    "generate_stats_latex_table",
    "generate_pairwise_comparison_table",
]

# ---------------------------------------------------------------------------
# Project paths
# ---------------------------------------------------------------------------
FIGURES_DIR: Path = Path(__file__).parent.parent / "data" / "figures"

# ---------------------------------------------------------------------------
# Theme constants
# ---------------------------------------------------------------------------
COLOR_BG_FIGURE = "#0a0a0a"
COLOR_BG_AXES = "#111111"
COLOR_GRID = "#222222"
COLOR_TEXT = "#e0e0e0"

NEON_GREEN = "#00ff41"
CYAN = "#00d4ff"
RED = "#ff0040"
AMBER = "#ffaa00"
MAGENTA = "#ff00ff"

PALETTE = [NEON_GREEN, CYAN, RED, AMBER, MAGENTA]

SEVERITY_COLORS: dict[str, str] = {
    "critical": RED,
    "high": "#ff6600",
    "medium": AMBER,
    "low": CYAN,
    "info": "#666666",
}

# ---------------------------------------------------------------------------
# Lazy matplotlib import
# ---------------------------------------------------------------------------

def _import_matplotlib():
    """Import matplotlib lazily so the rest of the orchestrator can load
    without it installed.  Returns ``(matplotlib, pyplot, numpy)``."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
        return matplotlib, plt, np
    except ImportError as exc:
        raise ImportError(
            "matplotlib and numpy are required for the evaluation charts module. "
            "Install them with:  pip install matplotlib numpy"
        ) from exc


# ---------------------------------------------------------------------------
# Theme setup
# ---------------------------------------------------------------------------

def _setup_theme() -> None:
    """Configure matplotlib rcParams for the cyberpunk dark theme."""
    matplotlib, plt, _ = _import_matplotlib()

    plt.rcParams.update({
        # Figure
        "figure.facecolor": COLOR_BG_FIGURE,
        "figure.edgecolor": COLOR_BG_FIGURE,
        "figure.dpi": 150,

        # Axes
        "axes.facecolor": COLOR_BG_AXES,
        "axes.edgecolor": COLOR_GRID,
        "axes.labelcolor": COLOR_TEXT,
        "axes.titlesize": 14,
        "axes.titleweight": "bold",
        "axes.grid": True,
        "axes.prop_cycle": matplotlib.cycler(color=PALETTE),

        # Grid
        "grid.color": COLOR_GRID,
        "grid.linestyle": "--",
        "grid.alpha": 0.5,

        # Ticks
        "xtick.color": COLOR_TEXT,
        "ytick.color": COLOR_TEXT,
        "xtick.labelsize": 10,
        "ytick.labelsize": 10,

        # Text
        "text.color": COLOR_TEXT,
        "font.family": "monospace",

        # Legend
        "legend.facecolor": COLOR_BG_AXES,
        "legend.edgecolor": COLOR_GRID,
        "legend.fontsize": 9,
        "legend.labelcolor": COLOR_TEXT,

        # Saving
        "savefig.facecolor": COLOR_BG_FIGURE,
        "savefig.edgecolor": COLOR_BG_FIGURE,
        "savefig.bbox": "tight",
        "savefig.pad_inches": 0.2,
    })


# ---------------------------------------------------------------------------
# Save / encode helper
# ---------------------------------------------------------------------------

def _save_or_encode(fig: Any, name: str, fmt: str = "base64") -> str:
    """Persist a matplotlib figure and return either a base64 string or a path.

    Parameters
    ----------
    fig : matplotlib.figure.Figure
        The figure to save.
    name : str
        Base file name (without extension).
    fmt : str
        ``"base64"`` -- return a base64-encoded PNG string.
        ``"png"`` or ``"svg"`` -- save to ``data/figures/{name}.{ext}``
        and return the file path as a string.

    Returns
    -------
    str
        Either a base64 string or an absolute file path.
    """
    try:
        if fmt == "base64":
            buf = io.BytesIO()
            fig.savefig(buf, format="png")
            buf.seek(0)
            encoded = base64.b64encode(buf.read()).decode("utf-8")
            buf.close()
            return encoded

        if fmt in ("png", "svg"):
            FIGURES_DIR.mkdir(parents=True, exist_ok=True)
            dest = FIGURES_DIR / f"{name}.{fmt}"
            fig.savefig(str(dest), format=fmt)
            return str(dest)

        raise ValueError(f"Unsupported format '{fmt}'. Use 'base64', 'png', or 'svg'.")
    finally:
        _, plt, _ = _import_matplotlib()
        plt.close(fig)


# ---------------------------------------------------------------------------
# 1. F1 / Precision / Recall grouped bar chart
# ---------------------------------------------------------------------------

def f1_comparison_bar_chart(configs: list[dict], fmt: str = "base64") -> str:
    """Grouped bar chart comparing F1, Precision, and Recall across configs.

    Parameters
    ----------
    configs : list[dict]
        Each dict has keys ``label``, ``f1``, ``precision``, ``recall``.
        Example::

            [{"label": "Stateless", "f1": 0.65, "precision": 0.7, "recall": 0.6}, ...]

    fmt : str
        Output format (``"base64"``, ``"png"``, or ``"svg"``).

    Returns
    -------
    str
        base64-encoded PNG or saved file path.
    """
    _, plt, np = _import_matplotlib()
    _setup_theme()

    labels = [c["label"] for c in configs]
    f1_vals = [c["f1"] for c in configs]
    prec_vals = [c["precision"] for c in configs]
    rec_vals = [c["recall"] for c in configs]

    n = len(labels)
    x = np.arange(n)
    width = 0.25

    fig, ax = plt.subplots(figsize=(max(8, n * 2.2), 5))

    bars_f1 = ax.bar(x - width, f1_vals, width, label="F1", color=NEON_GREEN, edgecolor=NEON_GREEN, alpha=0.85)
    bars_pr = ax.bar(x, prec_vals, width, label="Precision", color=CYAN, edgecolor=CYAN, alpha=0.85)
    bars_re = ax.bar(x + width, rec_vals, width, label="Recall", color=MAGENTA, edgecolor=MAGENTA, alpha=0.85)

    # Value labels on bars
    for bars in (bars_f1, bars_pr, bars_re):
        for bar in bars:
            height = bar.get_height()
            ax.annotate(
                f"{height:.2f}",
                xy=(bar.get_x() + bar.get_width() / 2, height),
                xytext=(0, 4),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8,
                color=COLOR_TEXT,
            )

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Score")
    ax.set_title("F1 / Precision / Recall Comparison")
    ax.set_ylim(0, min(1.25, max(f1_vals + prec_vals + rec_vals) + 0.15))
    ax.legend()

    return _save_or_encode(fig, "f1_comparison_bar", fmt)


# ---------------------------------------------------------------------------
# 2. Precision–Recall scatter
# ---------------------------------------------------------------------------

def precision_recall_chart(configs: list[dict], fmt: str = "base64") -> str:
    """Scatter plot of precision vs recall for each configuration.

    Parameters
    ----------
    configs : list[dict]
        Each dict has keys ``label``, ``precision_values`` (list[float]),
        ``recall_values`` (list[float]).

    fmt : str
        Output format.

    Returns
    -------
    str
        base64-encoded PNG or saved file path.
    """
    _, plt, np = _import_matplotlib()
    _setup_theme()

    fig, ax = plt.subplots(figsize=(7, 7))

    # Diagonal reference line (P == R)
    ax.plot([0, 1], [0, 1], linestyle="--", linewidth=1, color=COLOR_GRID, alpha=0.7, label="P = R")

    for idx, cfg in enumerate(configs):
        color = PALETTE[idx % len(PALETTE)]
        prec = np.array(cfg["precision_values"])
        rec = np.array(cfg["recall_values"])

        # Individual runs (smaller, semi-transparent)
        ax.scatter(rec, prec, s=30, alpha=0.45, color=color, edgecolors="none")

        # Mean marker (larger, fully opaque)
        mean_prec = float(np.mean(prec))
        mean_rec = float(np.mean(rec))
        ax.scatter(
            mean_rec, mean_prec,
            s=140,
            alpha=1.0,
            color=color,
            edgecolors=COLOR_TEXT,
            linewidths=1.2,
            marker="D",
            label=f"{cfg['label']} (mean)",
            zorder=5,
        )

    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Precision vs Recall")
    ax.set_xlim(-0.05, 1.05)
    ax.set_ylim(-0.05, 1.05)
    ax.set_aspect("equal", adjustable="box")
    ax.legend(loc="lower left")

    return _save_or_encode(fig, "precision_recall", fmt)


# ---------------------------------------------------------------------------
# 3. Severity distribution stacked bar chart
# ---------------------------------------------------------------------------

def severity_distribution_chart(distributions: list[dict], fmt: str = "base64") -> str:
    """Stacked bar chart showing finding severity distribution per config.

    Parameters
    ----------
    distributions : list[dict]
        Each dict has keys ``label``, ``critical``, ``high``, ``medium``,
        ``low``, ``info`` (all int).

    fmt : str
        Output format.

    Returns
    -------
    str
        base64-encoded PNG or saved file path.
    """
    _, plt, np = _import_matplotlib()
    _setup_theme()

    labels = [d["label"] for d in distributions]
    severities = ["critical", "high", "medium", "low", "info"]
    n = len(labels)
    x = np.arange(n)

    fig, ax = plt.subplots(figsize=(max(8, n * 2), 5))

    bottom = np.zeros(n)
    for sev in severities:
        values = np.array([d.get(sev, 0) for d in distributions], dtype=float)
        ax.bar(
            x, values, bottom=bottom,
            label=sev.capitalize(),
            color=SEVERITY_COLORS[sev],
            edgecolor=COLOR_BG_AXES,
            linewidth=0.6,
            width=0.55,
        )
        bottom += values

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Finding Count")
    ax.set_title("Severity Distribution by Configuration")
    ax.legend(loc="upper right")

    return _save_or_encode(fig, "severity_distribution", fmt)


# ---------------------------------------------------------------------------
# 4. Finding accumulation curve
# ---------------------------------------------------------------------------

def finding_accumulation_curve(sessions: list[dict], fmt: str = "base64") -> str:
    """Line chart showing cumulative findings over agent turns.

    Parameters
    ----------
    sessions : list[dict]
        Each dict has keys ``label`` and ``findings_over_turns`` (list[int]
        of cumulative counts at each turn).

    fmt : str
        Output format.

    Returns
    -------
    str
        base64-encoded PNG or saved file path.
    """
    _, plt, np = _import_matplotlib()
    _setup_theme()

    fig, ax = plt.subplots(figsize=(10, 5))

    for idx, session in enumerate(sessions):
        color = PALETTE[idx % len(PALETTE)]
        y = session["findings_over_turns"]
        x = list(range(len(y)))
        ax.plot(
            x, y,
            color=color,
            linewidth=2,
            marker="o",
            markersize=4,
            label=session["label"],
            alpha=0.9,
        )

    ax.set_xlabel("Agent Turn")
    ax.set_ylabel("Cumulative Findings")
    ax.set_title("Finding Accumulation Over Turns")
    ax.legend()

    # Integer ticks on x-axis
    _, plt_unused, np2 = _import_matplotlib()
    max_turns = max((len(s["findings_over_turns"]) for s in sessions), default=1)
    ax.set_xticks(range(max_turns))

    return _save_or_encode(fig, "finding_accumulation", fmt)


# ---------------------------------------------------------------------------
# 5. Tool coverage heatmap
# ---------------------------------------------------------------------------

def tool_coverage_heatmap(data: list[dict], fmt: str = "base64") -> str:
    """Heatmap of tool usage counts: configs (rows) x tools (columns).

    Parameters
    ----------
    data : list[dict]
        Each dict has keys ``label`` and ``tools`` (dict mapping tool name
        to usage count, e.g. ``{"nmap": 3, "sqlmap": 2}``).

    fmt : str
        Output format.

    Returns
    -------
    str
        base64-encoded PNG or saved file path.
    """
    _, plt, np = _import_matplotlib()
    _setup_theme()
    from matplotlib.colors import LinearSegmentedColormap

    # Gather all unique tool names in a stable order
    all_tools: list[str] = []
    seen: set[str] = set()
    for entry in data:
        for tool in entry.get("tools", {}):
            if tool not in seen:
                all_tools.append(tool)
                seen.add(tool)
    all_tools.sort()

    labels = [entry["label"] for entry in data]
    n_rows = len(labels)
    n_cols = len(all_tools)

    matrix = np.zeros((n_rows, n_cols), dtype=float)
    for i, entry in enumerate(data):
        for j, tool in enumerate(all_tools):
            matrix[i, j] = entry.get("tools", {}).get(tool, 0)

    fig, ax = plt.subplots(figsize=(max(8, n_cols * 1.1), max(4, n_rows * 0.8)))

    # Custom green colormap for cyberpunk aesthetic
    cmap = LinearSegmentedColormap.from_list(
        "cyber_green",
        [COLOR_BG_AXES, "#003300", "#006600", "#00aa22", NEON_GREEN],
        N=256,
    )

    im = ax.imshow(matrix, cmap=cmap, aspect="auto")

    # Tick labels
    ax.set_xticks(np.arange(n_cols))
    ax.set_yticks(np.arange(n_rows))
    ax.set_xticklabels(all_tools, rotation=45, ha="right", fontsize=9)
    ax.set_yticklabels(labels, fontsize=10)

    # Cell value annotations
    for i in range(n_rows):
        for j in range(n_cols):
            val = int(matrix[i, j])
            text_color = COLOR_TEXT if val < (matrix.max() / 2) else COLOR_BG_FIGURE
            ax.text(j, i, str(val), ha="center", va="center", fontsize=9, color=text_color)

    ax.set_title("Tool Coverage Heatmap")
    fig.colorbar(im, ax=ax, shrink=0.8, label="Usage Count")

    return _save_or_encode(fig, "tool_coverage_heatmap", fmt)


# ---------------------------------------------------------------------------
# 6. LaTeX booktabs table
# ---------------------------------------------------------------------------

def generate_latex_table(configs: list[dict], metric_keys: list[str]) -> str:
    r"""Generate a LaTeX booktabs table string from config metrics.

    Parameters
    ----------
    configs : list[dict]
        Each dict must contain a ``"label"`` key and any number of metric
        keys (e.g. ``"f1"``, ``"precision"``, ``"recall"``).
    metric_keys : list[str]
        Ordered list of metric keys to include as columns.

    Returns
    -------
    str
        Raw LaTeX table source using booktabs commands
        (``\\toprule``, ``\\midrule``, ``\\bottomrule``).

    Example
    -------
    >>> print(generate_latex_table(
    ...     [{"label": "Stateless", "f1": 0.65, "precision": 0.70}],
    ...     ["f1", "precision"],
    ... ))
    \\begin{table}[ht]
    ...
    """
    # Column format: l for label + r for each metric
    col_fmt = "l" + "r" * len(metric_keys)

    # Header row
    header_cells = ["Configuration"] + [k.replace("_", " ").title() for k in metric_keys]
    header = " & ".join(header_cells) + r" \\"

    # Data rows
    rows: list[str] = []
    for cfg in configs:
        cells = [cfg["label"]]
        for key in metric_keys:
            val = cfg.get(key, "")
            if isinstance(val, float):
                cells.append(f"{val:.3f}")
            else:
                cells.append(str(val))
        rows.append(" & ".join(cells) + r" \\")

    lines = [
        r"\begin{table}[ht]",
        r"\centering",
        rf"\begin{{tabular}}{{{col_fmt}}}",
        r"\toprule",
        header,
        r"\midrule",
        *rows,
        r"\bottomrule",
        r"\end{tabular}",
        r"\caption{Evaluation Metrics by Configuration}",
        r"\label{tab:eval_metrics}",
        r"\end{table}",
    ]

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 7. Vulnerability category detection heatmap
# ---------------------------------------------------------------------------

def vuln_category_heatmap(data: list[dict], fmt: str = "base64") -> str:
    """Heatmap of per-category vulnerability detection rates.

    Parameters
    ----------
    data : list[dict]
        Each dict has keys ``label`` (str) and ``detection_rates``
        (dict mapping vuln_type → detection rate as float 0.0–1.0).
        Example::

            [{"label": "Stateless 7B", "detection_rates": {"SQL Injection": 0.8, "XSS": 0.5}}, ...]

    fmt : str
        Output format (``"base64"``, ``"png"``, or ``"svg"``).

    Returns
    -------
    str
        base64-encoded PNG or saved file path.
    """
    _, plt, np = _import_matplotlib()
    _setup_theme()
    from matplotlib.colors import LinearSegmentedColormap

    # Gather all unique vuln categories across all configs
    all_categories: list[str] = []
    seen: set[str] = set()
    for entry in data:
        for cat in entry.get("detection_rates", {}):
            if cat not in seen:
                all_categories.append(cat)
                seen.add(cat)
    all_categories.sort()

    labels = [entry["label"] for entry in data]
    n_rows = len(all_categories)
    n_cols = len(labels)

    if n_rows == 0 or n_cols == 0:
        # Empty data — return minimal figure
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.text(0.5, 0.5, "No detection data available", ha="center", va="center",
                color=COLOR_TEXT, fontsize=12, transform=ax.transAxes)
        ax.set_title("Vulnerability Category Detection Rate")
        return _save_or_encode(fig, "vuln_category_heatmap", fmt)

    # Build matrix: rows = categories, columns = configs
    matrix = np.zeros((n_rows, n_cols), dtype=float)
    for j, entry in enumerate(data):
        rates = entry.get("detection_rates", {})
        for i, cat in enumerate(all_categories):
            matrix[i, j] = rates.get(cat, 0.0)

    fig, ax = plt.subplots(figsize=(max(8, n_cols * 2.0), max(4, n_rows * 0.6)))

    # Custom green colormap (same cyber_green as tool_coverage_heatmap)
    cmap = LinearSegmentedColormap.from_list(
        "cyber_green",
        [COLOR_BG_AXES, "#003300", "#006600", "#00aa22", NEON_GREEN],
        N=256,
    )

    im = ax.imshow(matrix, cmap=cmap, aspect="auto", vmin=0.0, vmax=1.0)

    # Tick labels
    ax.set_xticks(np.arange(n_cols))
    ax.set_yticks(np.arange(n_rows))
    ax.set_xticklabels(labels, rotation=45, ha="right", fontsize=9)
    ax.set_yticklabels(all_categories, fontsize=9)

    # Cell value annotations (percentage)
    for i in range(n_rows):
        for j in range(n_cols):
            val = matrix[i, j]
            text_color = COLOR_TEXT if val < 0.5 else COLOR_BG_FIGURE
            ax.text(j, i, f"{val:.0%}", ha="center", va="center",
                    fontsize=9, color=text_color, fontweight="bold")

    ax.set_title("Vulnerability Category Detection Rate")
    fig.colorbar(im, ax=ax, shrink=0.8, label="Detection Rate")

    return _save_or_encode(fig, "vuln_category_heatmap", fmt)


# ---------------------------------------------------------------------------
# 8. Box plot chart (metric distributions across seeds)
# ---------------------------------------------------------------------------

def box_plot_chart(data: list[dict], fmt: str = "base64") -> str:
    """Box plots showing metric distributions across seeds per configuration.

    Parameters
    ----------
    data : list[dict]
        Each dict has keys ``label``, ``f1_values`` (list[float]),
        ``precision_values`` (list[float]), ``recall_values`` (list[float]).
        Each list should have ≥2 entries for meaningful box plots.

    fmt : str
        Output format.

    Returns
    -------
    str
        base64-encoded PNG or saved file path.
    """
    _, plt, np = _import_matplotlib()
    _setup_theme()

    metrics = ["f1_values", "precision_values", "recall_values"]
    titles = ["F1 Score", "Precision", "Recall"]
    n_configs = len(data)

    fig, axes = plt.subplots(1, 3, figsize=(max(10, n_configs * 3), 6), sharey=True)

    for ax, metric_key, title in zip(axes, metrics, titles):
        all_values = [entry.get(metric_key, []) for entry in data]
        labels = [entry["label"] for entry in data]

        bp = ax.boxplot(
            all_values,
            labels=labels,
            patch_artist=True,
            showmeans=True,
            meanprops={"marker": "D", "markerfacecolor": AMBER, "markeredgecolor": AMBER, "markersize": 6},
            medianprops={"color": COLOR_TEXT, "linewidth": 2},
            whiskerprops={"color": COLOR_TEXT},
            capprops={"color": COLOR_TEXT},
            flierprops={"markerfacecolor": RED, "marker": "o", "markersize": 5},
        )

        # Color boxes
        for i, patch in enumerate(bp["boxes"]):
            color = PALETTE[i % len(PALETTE)]
            patch.set_facecolor(color)
            patch.set_alpha(0.6)
            patch.set_edgecolor(COLOR_TEXT)

        # Overlay individual data points (strip plot)
        for i, vals in enumerate(all_values):
            if len(vals) <= 10:  # Only for small N
                jitter = np.random.normal(0, 0.04, size=len(vals))
                ax.scatter(
                    np.full(len(vals), i + 1) + jitter, vals,
                    color=PALETTE[i % len(PALETTE)], alpha=0.8,
                    s=25, zorder=5, edgecolors=COLOR_TEXT, linewidths=0.5,
                )

        ax.set_title(title)
        ax.set_ylim(-0.05, 1.05)
        ax.tick_params(axis="x", rotation=45)

    axes[0].set_ylabel("Score")
    fig.suptitle("Metric Distributions Across Seeds", fontsize=14, fontweight="bold", y=1.02)
    fig.tight_layout()

    return _save_or_encode(fig, "box_plots_seeds", fmt)


# ---------------------------------------------------------------------------
# 9. Confusion matrix chart
# ---------------------------------------------------------------------------

def confusion_matrix_chart(data: list[dict], fmt: str = "base64") -> str:
    """Grid of 2×2 confusion matrices, one per configuration.

    Parameters
    ----------
    data : list[dict]
        Each dict has keys ``label``, ``tp``, ``fp``, ``fn``, ``tn`` (all int).

    fmt : str
        Output format.

    Returns
    -------
    str
        base64-encoded PNG or saved file path.
    """
    _, plt, np = _import_matplotlib()
    _setup_theme()
    import math as _math
    from matplotlib.colors import LinearSegmentedColormap

    n = len(data)
    cols = min(n, 3)
    rows = _math.ceil(n / cols)

    fig, axes = plt.subplots(rows, cols, figsize=(cols * 4, rows * 3.5))
    if n == 1:
        axes = np.array([[axes]])
    elif rows == 1:
        axes = axes.reshape(1, -1)

    # Diverging colormap: red (bad) -> dark -> green (good)
    cmap = LinearSegmentedColormap.from_list(
        "confusion",
        [RED, COLOR_BG_AXES, NEON_GREEN],
        N=256,
    )

    for idx, entry in enumerate(data):
        r, c = divmod(idx, cols)
        ax = axes[r, c]

        tp = entry.get("tp", 0)
        fp = entry.get("fp", 0)
        fn = entry.get("fn", 0)
        tn = entry.get("tn", 0)

        matrix = np.array([[tp, fp], [fn, tn]], dtype=float)

        # Normalize for coloring: TP and TN are "good" (green), FP and FN are "bad" (red)
        # Use a custom matrix for color mapping
        color_matrix = np.array([[1.0, -1.0], [-1.0, 1.0]])  # positive = green, negative = red
        # Scale by values
        max_val = max(tp, fp, fn, tn, 1)
        color_values = color_matrix * matrix / max_val

        ax.imshow(color_values, cmap=cmap, vmin=-1, vmax=1, aspect="equal")

        # Cell annotations
        cell_labels = [
            [f"TP\n{tp}", f"FP\n{fp}"],
            [f"FN\n{fn}", f"TN\n{tn}"],
        ]
        for i in range(2):
            for j in range(2):
                ax.text(j, i, cell_labels[i][j], ha="center", va="center",
                        fontsize=12, fontweight="bold", color=COLOR_TEXT)

        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Positive", "Negative"], fontsize=9)
        ax.set_yticklabels(["Positive", "Negative"], fontsize=9)
        ax.set_xlabel("Predicted", fontsize=9)
        ax.set_ylabel("Actual", fontsize=9)
        ax.set_title(entry["label"], fontsize=10)

    # Hide unused subplots
    for idx in range(n, rows * cols):
        r, c = divmod(idx, cols)
        axes[r, c].set_visible(False)

    fig.suptitle("Confusion Matrices", fontsize=14, fontweight="bold", y=1.02)
    fig.tight_layout()

    return _save_or_encode(fig, "confusion_matrices", fmt)


# ---------------------------------------------------------------------------
# 10. Model comparison LaTeX table (mean ± std)
# ---------------------------------------------------------------------------

def generate_model_comparison_table(experiment_data: list[dict]) -> str:
    r"""LaTeX booktabs table comparing models with mean ± std metrics.

    Parameters
    ----------
    experiment_data : list[dict]
        Each dict has keys: ``label``, ``f1_mean``, ``f1_std``,
        ``precision_mean``, ``precision_std``, ``recall_mean``, ``recall_std``.

    Returns
    -------
    str
        LaTeX table source.
    """
    header = (
        r"Configuration & F1 & Precision & Recall \\"
    )

    rows: list[str] = []
    for entry in experiment_data:
        label = entry["label"].replace("_", r"\_")
        f1 = f"${entry.get('f1_mean', 0):.3f} \\pm {entry.get('f1_std', 0):.3f}$"
        prec = f"${entry.get('precision_mean', 0):.3f} \\pm {entry.get('precision_std', 0):.3f}$"
        rec = f"${entry.get('recall_mean', 0):.3f} \\pm {entry.get('recall_std', 0):.3f}$"
        rows.append(f"{label} & {f1} & {prec} & {rec} \\\\")

    lines = [
        r"\begin{table}[ht]",
        r"\centering",
        r"\begin{tabular}{lccc}",
        r"\toprule",
        header,
        r"\midrule",
        *rows,
        r"\bottomrule",
        r"\end{tabular}",
        r"\caption{Model Comparison: Baseline vs Fine-tuned (mean $\pm$ std across seeds)}",
        r"\label{tab:model_comparison}",
        r"\end{table}",
    ]

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 11. Statistical significance LaTeX table
# ---------------------------------------------------------------------------

def generate_stats_latex_table(
    comparison_data: dict,
    group_a_label: str = "Group A",
    group_b_label: str = "Group B",
    caption: str = "Statistical Comparison",
    label: str = "tab:statistical_tests",
) -> str:
    r"""Format statistical comparison results as a LaTeX booktabs table.

    Parameters
    ----------
    comparison_data : dict
        Output from ``eval_stats.compare_configs()``.  Maps metric names
        to sub-dicts with keys ``paired_t``, ``ci_a``, ``ci_b``, ``ci_diff``.

    group_a_label : str
        Column header for the first group.

    group_b_label : str
        Column header for the second group.

    caption : str
        Table caption.

    label : str
        LaTeX label.

    Returns
    -------
    str
        LaTeX table source.
    """
    header = (
        f"Metric & {group_a_label} Mean & {group_b_label} Mean & "
        r"$p$-value & Cohen's $d$ & 95\% CI (diff) \\"
    )

    rows: list[str] = []
    for metric_name, result in comparison_data.items():
        if not isinstance(result, dict):
            continue
        ci_a = result.get("ci_a", {})
        ci_b = result.get("ci_b", {})
        ci_diff = result.get("ci_diff", {})
        t_test = result.get("paired_t", {})

        mean_a = ci_a.get("mean", 0)
        mean_b = ci_b.get("mean", 0)
        p_val = t_test.get("p_value", 1.0)
        cohens_d = t_test.get("cohens_d", 0)
        ci_lower = ci_diff.get("ci_lower", 0)
        ci_upper = ci_diff.get("ci_upper", 0)

        # Format p-value: bold if significant, scientific notation if small
        if p_val < 0.001:
            p_str = f"\\textbf{{{p_val:.2e}}}"
        elif p_val < 0.05:
            p_str = f"\\textbf{{{p_val:.4f}}}"
        else:
            p_str = f"{p_val:.4f}"

        # Readable metric name
        display_name = metric_name.replace("_", " ").title()

        rows.append(
            f"{display_name} & {mean_a:.3f} & {mean_b:.3f} & "
            f"{p_str} & {cohens_d:.3f} & "
            f"$[{ci_lower:.3f},\\, {ci_upper:.3f}]$ \\\\"
        )

    lines = [
        r"\begin{table}[ht]",
        r"\centering",
        r"\begin{tabular}{lrrlrl}",
        r"\toprule",
        header,
        r"\midrule",
        *rows,
        r"\bottomrule",
        r"\end{tabular}",
        rf"\caption{{{caption}}}",
        rf"\label{{{label}}}",
        r"\end{table}",
    ]

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 12. Pairwise model comparison LaTeX table (BH-corrected)
# ---------------------------------------------------------------------------

def generate_pairwise_comparison_table(comparisons: list[dict]) -> str:
    r"""LaTeX table of pairwise model comparisons with FDR correction.

    Parameters
    ----------
    comparisons : list[dict]
        Each dict has keys: ``pair_label``, ``metric``, ``mean_a``, ``mean_b``,
        ``p_value`` (raw), ``adjusted_p`` (BH-corrected), ``cohens_d``,
        ``significant`` (bool after FDR correction).

    Returns
    -------
    str
        LaTeX table source.
    """
    header = (
        r"Comparison & Metric & Mean A & Mean B & "
        r"$p_{\mathrm{raw}}$ & $p_{\mathrm{adj}}$ & Cohen's $d$ & Sig. \\"
    )

    rows: list[str] = []
    prev_pair = None
    for entry in comparisons:
        pair = entry.get("pair_label", "")
        metric = entry.get("metric", "").replace("_", " ").title()
        mean_a = entry.get("mean_a", 0)
        mean_b = entry.get("mean_b", 0)
        p_raw = entry.get("p_value", 1.0)
        p_adj = entry.get("adjusted_p", 1.0)
        d = entry.get("cohens_d", 0)
        sig = entry.get("significant", False)

        # Add midrule between different comparison pairs
        if prev_pair is not None and pair != prev_pair:
            rows.append(r"\midrule")
        prev_pair = pair

        # Format pair label (only show on first row of group)
        pair_display = pair.replace("_", r"\_") if pair != prev_pair or not rows or rows[-1] == r"\midrule" else ""

        # Format p-values
        p_raw_str = f"{p_raw:.2e}" if p_raw < 0.001 else f"{p_raw:.4f}"
        p_adj_str = f"{p_adj:.2e}" if p_adj < 0.001 else f"{p_adj:.4f}"
        if sig:
            p_adj_str = f"\\textbf{{{p_adj_str}}}"

        sig_str = "$\\checkmark$" if sig else ""

        rows.append(
            f"{pair_display} & {metric} & {mean_a:.3f} & {mean_b:.3f} & "
            f"{p_raw_str} & {p_adj_str} & {d:.3f} & {sig_str} \\\\"
        )

    lines = [
        r"\begin{table}[ht]",
        r"\centering",
        r"\small",
        r"\begin{tabular}{llrrrrrl}",
        r"\toprule",
        header,
        r"\midrule",
        *rows,
        r"\bottomrule",
        r"\end{tabular}",
        r"\caption{Pairwise Model Comparisons (Benjamini-Hochberg corrected)}",
        r"\label{tab:pairwise_comparison}",
        r"\end{table}",
    ]

    return "\n".join(lines)
