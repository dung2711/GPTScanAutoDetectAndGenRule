#!/bin/bash

echo "🧪 Testing Updated Auto Rule Generator"
echo "======================================"
echo ""

# Check syntax
echo "1. Checking Python syntax..."
python3.10 -m py_compile auto_rule_generator.py
if [ $? -eq 0 ]; then
    echo "   ✓ Syntax OK"
else
    echo "   ✗ Syntax Error"
    exit 1
fi

echo ""
echo "2. Testing with vulnerable-contracts..."
python3.10 auto_rule_generator.py --contracts-dir vulnerable-contracts/ --max-iterations 1

echo ""
echo "3. Checking generated_rules directory..."
if [ -d "generated_rules" ]; then
    echo "   ✓ generated_rules/ created"
    ls -la generated_rules/
else
    echo "   ✗ generated_rules/ not found"
fi

echo ""
echo "Done!"
