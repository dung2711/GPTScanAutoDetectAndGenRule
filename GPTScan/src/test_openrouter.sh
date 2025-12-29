#!/bin/bash

# Setup OpenRouter
export OPENAI_BASE_URL="https://openrouter.ai/api/v1"

# Show configuration
echo "✓ OpenRouter Configuration Set:"
echo "  API Key: ${OPENAI_API_KEY:0:20}..."
echo "  Base URL: $OPENAI_BASE_URL"
echo ""

# Run the auto generator
python3.10 auto_rule_generator.py "$@"
