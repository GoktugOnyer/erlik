"""
Batch experiment runner for Erlik pentest thesis evaluation.

Manages running multiple benchmark configurations (N seeds x M models x K targets)
for systematic thesis evaluation. Each experiment generates a full cross-product
run matrix and tracks per-run metrics for aggregated statistical analysis.
"""

import json
import uuid
from dataclasses import dataclass, field, asdict
from itertools import product
from statistics import mean, stdev
from typing import Optional

from orchestrator.database import get_db

__all__ = [
    "ExperimentConfig",
    "ExperimentRun",
    "generate_run_matrix",
    "create_experiment",
    "get_experiment",
    "list_experiments",
    "update_run_status",
    "get_experiment_summary",
]


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------

@dataclass
class ExperimentConfig:
    name: str
    seeds: list[int] = field(default_factory=lambda: [42, 123, 456])
    models: list[str] = field(default_factory=lambda: ["qwen2.5-coder:7b-instruct-q4_K_M"])
    targets: list[dict] = field(default_factory=lambda: [
        {"url": "http://juice-shop:3000", "name": "OWASP Juice Shop"},
    ])
    max_turns: int = 15
    no_timeout: bool = True
    experiment_condition: str = "cascaded"  # "stateless" | "cumulative" | "cascaded"
    enabled_tools: str = (
        "nmap,ffuf,sqlmap,nuclei,nikto,gobuster,feroxbuster,dirb,wfuzz,"
        "whatweb,wafw00f,hydra,commix,arjun,curl,netcat,whois,"
        "xsstrike,dalfox,crlfuzz,john,hashcat,jwt_tool,sslyze,testssl,"
        "playwright,zap-cli,pw-crawl,httpx,paramspider,gau,"
        "katana,subfinder,amass,interactsh-client"
    )


@dataclass
class ExperimentRun:
    experiment_id: str
    seed: int
    model: str
    target_url: str
    target_name: str
    benchmark_id: Optional[str] = None
    status: str = "pending"
    metrics: Optional[dict] = None


# ---------------------------------------------------------------------------
# Run-matrix generation
# ---------------------------------------------------------------------------

def generate_run_matrix(config: ExperimentConfig) -> list[ExperimentRun]:
    """Generate the full cross-product of seeds x models x targets."""
    experiment_id = uuid.uuid4().hex[:12]
    runs: list[ExperimentRun] = []
    for seed, model, target in product(config.seeds, config.models, config.targets):
        runs.append(
            ExperimentRun(
                experiment_id=experiment_id,
                seed=seed,
                model=model,
                target_url=target["url"],
                target_name=target["name"],
            )
        )
    return runs


# ---------------------------------------------------------------------------
# Persistence helpers
# ---------------------------------------------------------------------------

async def create_experiment(config: ExperimentConfig) -> dict:
    """Create a new experiment with all its runs persisted to the database."""
    experiment_id = uuid.uuid4().hex[:12]
    matrix = generate_run_matrix(config)
    # Override the generated experiment_id so all runs share the same one.
    for run in matrix:
        run.experiment_id = experiment_id

    db = await get_db()
    try:
        await db.execute(
            """
            INSERT INTO experiments (id, name, config_json, status, total_runs, completed_runs)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                experiment_id,
                config.name,
                json.dumps(asdict(config)),
                "pending",
                len(matrix),
                0,
            ),
        )

        for idx, run in enumerate(matrix):
            await db.execute(
                """
                INSERT INTO experiment_runs
                    (experiment_id, run_index, seed, model, target_url, target_name,
                     benchmark_id, status, metrics_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    experiment_id,
                    idx,
                    run.seed,
                    run.model,
                    run.target_url,
                    run.target_name,
                    run.benchmark_id,
                    run.status,
                    json.dumps(run.metrics) if run.metrics else None,
                ),
            )

        await db.commit()
    finally:
        await db.close()

    return {
        "id": experiment_id,
        "name": config.name,
        "total_runs": len(matrix),
        "runs": [asdict(r) for r in matrix],
    }


async def get_experiment(experiment_id: str) -> dict:
    """Fetch an experiment and all its associated runs."""
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM experiments WHERE id = ?", (experiment_id,)
        )
        row = await cursor.fetchone()
        if row is None:
            return {}

        experiment = {
            "id": row["id"],
            "name": row["name"],
            "config": json.loads(row["config_json"]),
            "status": row["status"],
            "total_runs": row["total_runs"],
            "completed_runs": row["completed_runs"],
            "created_at": row["created_at"],
        }

        cursor = await db.execute(
            "SELECT * FROM experiment_runs WHERE experiment_id = ? ORDER BY run_index",
            (experiment_id,),
        )
        runs_rows = await cursor.fetchall()
        experiment["runs"] = [
            {
                "run_index": r["run_index"],
                "seed": r["seed"],
                "model": r["model"],
                "target_url": r["target_url"],
                "target_name": r["target_name"],
                "benchmark_id": r["benchmark_id"],
                "status": r["status"],
                "metrics": json.loads(r["metrics_json"]) if r["metrics_json"] else None,
            }
            for r in runs_rows
        ]

        return experiment
    finally:
        await db.close()


async def list_experiments() -> list[dict]:
    """Return all experiments ordered by creation time (newest first)."""
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM experiments ORDER BY created_at DESC"
        )
        rows = await cursor.fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "config": json.loads(row["config_json"]),
                "status": row["status"],
                "total_runs": row["total_runs"],
                "completed_runs": row["completed_runs"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]
    finally:
        await db.close()


async def update_run_status(
    experiment_id: str,
    run_index: int,
    benchmark_id: str,
    status: str,
    metrics: dict = None,
) -> None:
    """Update a specific run's status/metrics; mark experiment completed when all runs finish."""
    db = await get_db()
    try:
        await db.execute(
            """
            UPDATE experiment_runs
               SET benchmark_id = ?,
                   status = ?,
                   metrics_json = ?
             WHERE experiment_id = ? AND run_index = ?
            """,
            (
                benchmark_id,
                status,
                json.dumps(metrics) if metrics else None,
                experiment_id,
                run_index,
            ),
        )

        # Recount completed runs.
        cursor = await db.execute(
            """
            SELECT COUNT(*) AS cnt
              FROM experiment_runs
             WHERE experiment_id = ? AND status = 'completed'
            """,
            (experiment_id,),
        )
        count_row = await cursor.fetchone()
        completed = count_row["cnt"] if count_row else 0

        cursor = await db.execute(
            "SELECT total_runs FROM experiments WHERE id = ?", (experiment_id,)
        )
        exp_row = await cursor.fetchone()
        total = exp_row["total_runs"] if exp_row else 0

        new_status = "completed" if completed >= total else "running"
        await db.execute(
            "UPDATE experiments SET completed_runs = ?, status = ? WHERE id = ?",
            (completed, new_status, experiment_id),
        )

        await db.commit()
    finally:
        await db.close()


async def get_experiment_summary(experiment_id: str) -> dict:
    """Aggregate per-model mean/std for every numeric metric across seeds."""
    db = await get_db()
    try:
        cursor = await db.execute(
            """
            SELECT model, metrics_json
              FROM experiment_runs
             WHERE experiment_id = ? AND status = 'completed' AND metrics_json IS NOT NULL
            """,
            (experiment_id,),
        )
        rows = await cursor.fetchall()
    finally:
        await db.close()

    # Group raw metrics by model.
    by_model: dict[str, list[dict]] = {}
    for row in rows:
        model = row["model"]
        metrics = json.loads(row["metrics_json"])
        by_model.setdefault(model, []).append(metrics)

    # Compute mean/std for every numeric key found in the metrics dicts.
    summary: dict[str, dict] = {}
    for model, metrics_list in by_model.items():
        agg: dict[str, dict] = {}
        # Collect all numeric keys across all runs for this model.
        all_keys: set[str] = set()
        for m in metrics_list:
            for k, v in m.items():
                if isinstance(v, (int, float)):
                    all_keys.add(k)

        for key in sorted(all_keys):
            values = [m[key] for m in metrics_list if key in m and isinstance(m[key], (int, float))]
            if len(values) >= 2:
                agg[f"{key}_mean"] = round(mean(values), 4)
                agg[f"{key}_std"] = round(stdev(values), 4)
            elif len(values) == 1:
                agg[f"{key}_mean"] = round(values[0], 4)
                agg[f"{key}_std"] = 0.0

        summary[model] = agg

    return {
        "experiment_id": experiment_id,
        "by_model": summary,
    }
