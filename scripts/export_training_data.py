"""Export pentest agent sessions as training data for QLoRA fine-tuning.

Reads completed sessions from the SQLite database and exports them in
formats compatible with popular fine-tuning frameworks (Axolotl, Unsloth).

This is a key component of the thesis methodology (RQ2: LoRA fine-tuning):
the agent's own successful scan sessions become training data for improving
the next generation of the model.

Supported output formats:
  - ShareGPT: Multi-turn conversation format (recommended for Axolotl)
  - Alpaca: Instruction-response pairs (simpler, works with most frameworks)

Usage:
    python scripts/export_training_data.py --format sharegpt --min-findings 1
    python scripts/export_training_data.py --format alpaca --output data/training/
    python scripts/export_training_data.py --model-filter qwen2.5-coder

Data Flow:
    SQLite (sessions/steps/findings) --> export_training_data.py --> JSONL files
    JSONL files --> Axolotl/Unsloth --> QLoRA fine-tuned model
"""

import argparse
import json
import sqlite3
from datetime import datetime
from pathlib import Path

# Default paths
DB_PATH = Path(__file__).parent.parent / "data" / "pentest.db"
OUTPUT_DIR = Path(__file__).parent.parent / "data" / "training"

# Backward-compatible mapping: old DB values -> new terminology.
# Old records may still contain "cold", "warm", or "chain" session types.
SESSION_TYPE_MIGRATION = {
    "cold": "stateless",
    "warm": "cumulative",
    "chain": "cascaded",
}


def normalize_session_type(raw_type: str | None) -> str:
    """Map legacy session_type values to current terminology.

    Existing database records may use the old labels (cold/warm/chain).
    This ensures exported training data always uses the current names.
    """
    if raw_type is None:
        return "stateless"
    return SESSION_TYPE_MIGRATION.get(raw_type, raw_type)


def get_successful_sessions(
    db: sqlite3.Connection,
    min_findings: int = 1,
    model_filter: str = None,
) -> list[dict]:
    """Fetch completed sessions with at least min_findings findings.

    Args:
        db: SQLite database connection
        min_findings: Minimum number of findings to include (default: 1)
        model_filter: Optional substring filter for model name

    Returns:
        List of session dicts with metadata
    """
    query = """
        SELECT id, target_url, scope_mode, system_prompt, model,
               session_type, total_steps, total_findings, total_duration_ms,
               enabled_tools, training_insights, created_at
        FROM sessions
        WHERE status = 'completed'
          AND total_findings >= ?
    """
    params: list = [min_findings]

    if model_filter:
        query += " AND model LIKE ?"
        params.append(f"%{model_filter}%")

    query += " ORDER BY created_at"

    cursor = db.execute(query, params)
    columns = [d[0] for d in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def get_session_steps(db: sqlite3.Connection, session_id: str) -> list[dict]:
    """Fetch all steps for a session, ordered by step number.

    Each step contains the prompt sent to the LLM, the model's response,
    and the tool execution details.
    """
    cursor = db.execute(
        """SELECT step_number, phase, prompt_sent, model_response,
                  tool_called, tool_input, tool_output, duration_ms
           FROM steps
           WHERE session_id = ?
           ORDER BY step_number""",
        (session_id,),
    )
    columns = [d[0] for d in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def get_session_findings(db: sqlite3.Connection, session_id: str) -> list[dict]:
    """Fetch all findings for a session."""
    cursor = db.execute(
        """SELECT vuln_type, severity, url, parameter, evidence
           FROM findings
           WHERE session_id = ?
           ORDER BY id""",
        (session_id,),
    )
    columns = [d[0] for d in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def session_to_sharegpt(
    session: dict,
    steps: list[dict],
    findings: list[dict],
) -> dict:
    """Convert a session into ShareGPT multi-turn conversation format.

    Format compatible with Axolotl's 'sharegpt' dataset type:
    {
        "conversations": [
            {"from": "system", "value": "<system prompt>"},
            {"from": "human", "value": "<tool output / observation>"},
            {"from": "gpt", "value": "<LLM action JSON>"},
            ...
        ],
        "metadata": { ... }
    }

    The training signal is: given the system prompt and tool observations,
    generate the correct action JSON (run_tool, finding, done).
    """
    conversations = []

    # System message
    system_prompt = session.get("system_prompt") or ""
    if system_prompt:
        conversations.append({"from": "system", "value": system_prompt[:4000]})

    for i, step in enumerate(steps):
        prompt = step.get("prompt_sent") or ""
        model_response = step.get("model_response") or ""
        tool_output = step.get("tool_output") or ""
        tool_called = step.get("tool_called") or ""

        # Human turn: what was presented to the LLM
        if i == 0 and prompt:
            # First turn: initial prompt with target info
            conversations.append({"from": "human", "value": prompt[:3000]})
        elif tool_output:
            # Subsequent turns: tool execution result
            human_content = f"Tool: {tool_called}\n"
            if tool_output:
                # Truncate long tool outputs for training efficiency
                truncated_output = tool_output[:2000]
                if len(tool_output) > 2000:
                    truncated_output += f"\n[... {len(tool_output) - 2000} chars truncated ...]"
                human_content += f"Output:\n{truncated_output}"
            conversations.append({"from": "human", "value": human_content.strip()})
        elif prompt:
            conversations.append({"from": "human", "value": prompt[:3000]})

        # GPT turn: the LLM's action response (this is what we train on)
        if model_response:
            conversations.append({"from": "gpt", "value": model_response.strip()[:2000]})

    # Parse training insights if available
    insights_raw = session.get("training_insights")
    training_meta = {}
    if insights_raw:
        try:
            insights = json.loads(insights_raw) if isinstance(insights_raw, str) else insights_raw
            training_meta = {
                "quality_score": insights.get("quality_score"),
                "quality_grade": insights.get("quality_grade"),
                "training_value": insights.get("training_value"),
                "tool_coverage": insights.get("tool_coverage"),
            }
        except (json.JSONDecodeError, TypeError):
            pass

    return {
        "conversations": conversations,
        "metadata": {
            "session_id": session["id"],
            "target": session["target_url"],
            "model": session["model"],
            "session_type": normalize_session_type(session.get("session_type")),
            "total_findings": session["total_findings"],
            "total_steps": session["total_steps"],
            "duration_ms": session.get("total_duration_ms", 0),
            "findings_summary": [
                f"[{f['severity']}] {f['vuln_type']}: {f.get('url', '')}"
                for f in findings
            ],
            **training_meta,
        },
    }


def session_to_alpaca(
    session: dict,
    steps: list[dict],
    findings: list[dict],
    system_prompt: str,
) -> list[dict]:
    """Convert a session into Alpaca instruction-response pairs.

    Each step becomes one training example:
    {
        "instruction": "<system context>",
        "input": "<tool output / observation>",
        "output": "<LLM action JSON>"
    }

    This format is simpler and produces more training examples per session
    (one per step vs one per session for ShareGPT).
    """
    examples = []
    instruction = (system_prompt or "You are a penetration testing agent.")[:500]

    for step in steps:
        model_response = step.get("model_response", "")
        if not model_response:
            continue

        tool_output = step.get("tool_output", "")
        tool_called = step.get("tool_called", "")
        prompt = step.get("prompt_sent", "")

        # Build input context
        input_parts = []
        if prompt:
            input_parts.append(prompt[:1000])
        if tool_output:
            input_parts.append(f"Tool: {tool_called}\nOutput:\n{tool_output[:1500]}")

        examples.append({
            "instruction": instruction,
            "input": "\n\n".join(input_parts).strip(),
            "output": model_response.strip()[:2000],
            "metadata": {
                "session_id": session["id"],
                "step": step["step_number"],
                "tool": tool_called,
                "target": session["target_url"],
                "model": session["model"],
            },
        })

    return examples


def compute_stats(sessions: list[dict], total_examples: int) -> dict:
    """Compute summary statistics for the exported dataset."""
    models = {}
    targets = {}
    session_types = {}
    total_findings = 0

    for s in sessions:
        model = s.get("model", "unknown")
        models[model] = models.get(model, 0) + 1

        target = s.get("target_url", "unknown")
        targets[target] = targets.get(target, 0) + 1

        stype = normalize_session_type(s.get("session_type"))
        session_types[stype] = session_types.get(stype, 0) + 1

        total_findings += s.get("total_findings", 0)

    return {
        "sessions": len(sessions),
        "examples": total_examples,
        "total_findings": total_findings,
        "models": models,
        "targets": targets,
        "session_types": session_types,
    }


def export(
    format: str,
    min_findings: int,
    output_dir: str,
    model_filter: str = None,
    db_path: str = None,
):
    """Main export function.

    Args:
        format: Output format ('sharegpt' or 'alpaca')
        min_findings: Minimum findings per session to include
        output_dir: Directory to write output files
        model_filter: Optional model name substring filter
        db_path: Override default database path
    """
    actual_db_path = Path(db_path) if db_path else DB_PATH
    if not actual_db_path.exists():
        print(f"Error: Database not found at {actual_db_path}")
        print("Run some scans first to populate the database.")
        return

    db = sqlite3.connect(str(actual_db_path))
    db.row_factory = sqlite3.Row
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    sessions = get_successful_sessions(db, min_findings, model_filter)
    print(f"Found {len(sessions)} qualifying sessions (min_findings={min_findings})")

    if not sessions:
        print("No sessions match the criteria. Run more scans first.")
        db.close()
        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if format == "sharegpt":
        all_conversations = []
        for session in sessions:
            steps = get_session_steps(db, session["id"])
            findings = get_session_findings(db, session["id"])
            conv = session_to_sharegpt(session, steps, findings)

            # Filter: need at least 2 complete turns (system + 1 human/gpt pair)
            gpt_turns = sum(1 for c in conv["conversations"] if c["from"] == "gpt")
            if gpt_turns >= 2:
                all_conversations.append(conv)

        out_file = output_path / f"pentest_sharegpt_{timestamp}.jsonl"
        with open(out_file, "w") as f:
            for conv in all_conversations:
                f.write(json.dumps(conv, ensure_ascii=False) + "\n")

        stats = compute_stats(sessions, len(all_conversations))
        stats_file = output_path / f"pentest_sharegpt_{timestamp}_stats.json"
        with open(stats_file, "w") as f:
            json.dump(stats, f, indent=2)

        print(f"Exported {len(all_conversations)} conversations to {out_file}")
        print(f"Stats written to {stats_file}")
        print(f"  Models: {stats['models']}")
        print(f"  Targets: {stats['targets']}")
        print(f"  Total findings across sessions: {stats['total_findings']}")

    elif format == "alpaca":
        all_examples = []
        for session in sessions:
            steps = get_session_steps(db, session["id"])
            findings = get_session_findings(db, session["id"])
            system_prompt = session.get("system_prompt", "")
            examples = session_to_alpaca(session, steps, findings, system_prompt)
            all_examples.extend(examples)

        out_file = output_path / f"pentest_alpaca_{timestamp}.jsonl"
        with open(out_file, "w") as f:
            for ex in all_examples:
                f.write(json.dumps(ex, ensure_ascii=False) + "\n")

        stats = compute_stats(sessions, len(all_examples))
        stats_file = output_path / f"pentest_alpaca_{timestamp}_stats.json"
        with open(stats_file, "w") as f:
            json.dump(stats, f, indent=2)

        print(f"Exported {len(all_examples)} examples to {out_file}")
        print(f"Stats written to {stats_file}")
        print(f"  Models: {stats['models']}")
        print(f"  Total findings across sessions: {stats['total_findings']}")

    db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Export pentest agent sessions as QLoRA fine-tuning data"
    )
    parser.add_argument(
        "--format",
        choices=["sharegpt", "alpaca"],
        default="sharegpt",
        help="Output format (default: sharegpt)",
    )
    parser.add_argument(
        "--min-findings",
        type=int,
        default=1,
        help="Minimum findings per session to include (default: 1)",
    )
    parser.add_argument(
        "--output",
        default=str(OUTPUT_DIR),
        help=f"Output directory (default: {OUTPUT_DIR})",
    )
    parser.add_argument(
        "--model-filter",
        default=None,
        help="Filter sessions by model name substring (e.g., 'qwen2.5-coder')",
    )
    parser.add_argument(
        "--db",
        default=None,
        help=f"Database path (default: {DB_PATH})",
    )
    args = parser.parse_args()
    export(args.format, args.min_findings, args.output, args.model_filter, args.db)
