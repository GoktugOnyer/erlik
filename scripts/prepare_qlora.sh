#!/bin/bash
# Export training data and prepare for QLoRA fine-tuning
#
# Thesis: RQ2 (LoRA fine-tuning) and RQ3 (model size comparison)
#
# Prerequisites:
#   - Run several scan sessions to accumulate training data
#   - pip install axolotl (or use unsloth for 2x faster training)
#
# Usage:
#   ./scripts/prepare_qlora.sh
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

echo "=== Erlik Pentest Agent — Training Data Export ==="
echo ""

# Step 1: Export ShareGPT format (for Axolotl)
echo "[1/3] Exporting ShareGPT training data..."
python3 "$SCRIPT_DIR/export_training_data.py" \
    --format sharegpt \
    --min-findings 1 \
    --output "$PROJECT_DIR/data/training"
echo ""

# Step 2: Export Alpaca format (alternative)
echo "[2/3] Exporting Alpaca training data..."
python3 "$SCRIPT_DIR/export_training_data.py" \
    --format alpaca \
    --min-findings 1 \
    --output "$PROJECT_DIR/data/training"
echo ""

# Step 3: Summary
echo "[3/3] Training data ready"
echo ""
echo "Files in: $PROJECT_DIR/data/training/"
ls -lh "$PROJECT_DIR/data/training/" 2>/dev/null || echo "  (no files yet — run some scans first)"
echo ""
echo "=== Available QLoRA Configs ==="
echo ""
echo "  Model configs in scripts/qlora_configs/:"
for cfg in "$SCRIPT_DIR/qlora_configs/"*.yml; do
  if [ -f "$cfg" ]; then
    basename "$cfg"
    grep '^base_model:' "$cfg" | sed 's/^/    /'
    echo ""
  fi
done
echo ""
echo "=== Next Steps ==="
echo "  1. Review the exported JSONL files for quality"
echo "  2. Pick a config from scripts/qlora_configs/"
echo "  3. Train with Axolotl:  axolotl train scripts/qlora_configs/<config>.yml"
echo "  4. Or train with Unsloth for 2x speed (see unsloth.ai)"
echo "  5. Merge adapter:  axolotl merge scripts/qlora_configs/<config>.yml"
echo "  6. Convert to Ollama: ollama create erlik-pentest -f Modelfile"
echo ""
echo "For thesis experiments (RQ2/RQ3):"
echo "  - Train all 4 configs: 7B-Coder, 14B-Coder, 32B-Coder, 32B-Instruct"
echo "  - Compare fine-tuned vs baseline on Juice Shop (Tier 1) and DVWA (Tier 2)"
echo "  - Measure: detection rate, false positive rate, per-category discovery"
