#!/usr/bin/env python3
"""
Quick demo of the automated rule generator
"""

import subprocess
import sys

def demo():
    print("=" * 70)
    print(" AUTOMATED RULE GENERATOR - LIVE DEMO")
    print("=" * 70)
    print()
    print("This will demonstrate the automated rule generation system.")
    print()
    
    input("Press Enter to start the demo...")
    print()
    
    print("📁 Step 1: Showing current rule state...")
    print("-" * 70)
    subprocess.run([
        "python3.10", "-c",
        """
import yaml
with open('rules/UncheckedLowLevelCall.yml', 'r') as f:
    data = yaml.safe_load(f)
    print(f"Current functions: {len(data.get('functions', []))}")
"""
    ])
    print()
    
    input("Press Enter to run automated scanner...")
    print()
    
    print("🔍 Step 2: Running automated rule generator...")
    print("-" * 70)
    result = subprocess.run([
        "python3.10", "auto_rule_generator.py",
        "--contracts-dir", "contracts/unchecked_low_level_call",
        "--max-iterations", "1"
    ])
    print()
    
    print("📊 Step 3: Showing updated rule state...")
    print("-" * 70)
    subprocess.run([
        "python3.10", "-c",
        """
import yaml
with open('rules/UncheckedLowLevelCall.yml', 'r') as f:
    data = yaml.safe_load(f)
    functions = data.get('functions', [])
    print(f"Updated functions: {len(functions)}")
    print(f"Sample functions: {functions[:10]}")
"""
    ])
    print()
    
    print("=" * 70)
    print(" DEMO COMPLETE!")
    print("=" * 70)
    print()
    print("✅ The system automatically:")
    print("   - Scanned all contracts")
    print("   - Identified missing detections")
    print("   - Extracted function names")
    print("   - Updated rule files")
    print()
    print("You can now use this for bulk contract analysis!")
    print()

if __name__ == '__main__':
    try:
        demo()
    except KeyboardInterrupt:
        print("\n\nDemo cancelled.")
        sys.exit(0)
