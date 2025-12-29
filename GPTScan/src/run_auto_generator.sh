#!/bin/bash
# Launcher script for automated rule generation

set -e

cd "$(dirname "$0")"

echo "🚀 GPTScan Automated Rule Generator"
echo "===================================="
echo ""

# Check if Python 3.10 is available
if ! command -v python3.10 &> /dev/null; then
    echo "❌ Python 3.10 is required but not found"
    exit 1
fi

# Check if required packages are installed
echo "📦 Checking dependencies..."
python3.10 -c "import yaml" 2>/dev/null || {
    echo "Installing PyYAML..."
    pip install pyyaml
}

# Parse arguments
CONTRACTS_DIR="${1:-vulnerable-contracts}"
MAX_ITERATIONS="${2:-5}"

echo "📁 Contracts directory: $CONTRACTS_DIR"
echo "🔄 Max iterations: $MAX_ITERATIONS"
echo ""

# Run the auto rule generator
python3.10 auto_rule_generator.py \
    --contracts-dir "$CONTRACTS_DIR" \
    --rules-dir "rules" \
    --output "result.json" \
    --max-iterations "$MAX_ITERATIONS"

echo ""
echo "✅ Process complete!"
echo ""
echo "Check the results in result.json"
echo "Updated rules are in the rules/ directory"
