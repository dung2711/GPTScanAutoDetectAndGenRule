#!/usr/bin/env python3
"""
Automated Rule Generator for GPTScan

This script automatically generates and updates detection rules based on
vulnerable contracts that are not being detected.

Usage:
    python3 auto_rule_generator.py --contracts-dir vulnerable-contracts/ --max-iterations 5
"""

import os
import re
import json
import yaml
import subprocess
import argparse
from pathlib import Path
from typing import Dict, List, Set, Tuple, Optional
from dataclasses import dataclass, field
from collections import defaultdict

try:
    import openai
    HAS_OPENAI = True
except ImportError:
    HAS_OPENAI = False
    print("Warning: openai not installed. AI-powered rule generation will not work.")
    print("Install with: pip install openai")


@dataclass
class ExpectedVulnerability:
    """Represents a vulnerability that should be detected in a contract"""
    file_path: str
    line_number: int
    vulnerability_type: str
    code_snippet: str


@dataclass
class DetectionResult:
    """Results from scanning a contract"""
    file_path: str
    detected_vulnerabilities: List[Dict] = field(default_factory=list)
    expected_vulnerabilities: List[ExpectedVulnerability] = field(default_factory=list)
    parser_errors: List[str] = field(default_factory=list)
    functions_extracted: int = 0


class AutoRuleGenerator:
    """Automatically generates and updates GPTScan detection rules"""
    
    def __init__(self, contracts_dir: str, rules_dir: str = "rules", output_dir: str = "result.json", use_ai: bool = True):
        self.contracts_dir = Path(contracts_dir)
        self.rules_dir = Path(rules_dir)
        self.generated_rules_dir = Path("generated_rules")
        self.generated_rules_dir.mkdir(exist_ok=True)
        self.output_file = output_dir
        self.use_ai = use_ai and HAS_OPENAI and os.getenv('OPENAI_API_KEY')
        
        if self.use_ai:
            openai.api_key = os.getenv('OPENAI_API_KEY')
            print("✅ AI-powered rule generation ENABLED (using GPT-4)")
        else:
            print("ℹ️  AI-powered rule generation DISABLED (pattern-based only)")
        
        self.vulnerability_patterns = {
            'UNCHECKED_LL_CALLS': ['UncheckedLowLevelCall', 'UncheckedSend'],
            'REENTRANCY': ['Reentrancy'],
            'INTEGER_OVERFLOW': ['IntegerOverflowAddition', 'IntegerOverflowMultiplication'],
            'SHORT_ADDRESS': ['ShortAddress'],
            'UNPROTECTED_TRANSFER': ['UnauthorizedTransfer'],
            'TIME_MANIPULATION': ['TimeManipulation'],
        }
        
    def extract_expected_vulnerabilities(self, file_path: Path) -> List[ExpectedVulnerability]:
        """Extract expected vulnerabilities from contract comments"""
        vulnerabilities = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
                
            for i, line in enumerate(lines, 1):
                # Look for vulnerability markers like: // <yes> <report> VULNERABILITY_TYPE
                match = re.search(r'<yes>\s*<report>\s*(\w+)', line, re.IGNORECASE)
                if match:
                    vuln_type = match.group(1)
                    
                    # Get the actual code (next non-comment line)
                    code_line = i
                    while code_line < len(lines):
                        next_line = lines[code_line].strip()
                        if next_line and not next_line.startswith('//'):
                            break
                        code_line += 1
                    
                    if code_line < len(lines):
                        code_snippet = lines[code_line].strip()
                        vulnerabilities.append(ExpectedVulnerability(
                            file_path=str(file_path),
                            line_number=code_line + 1,
                            vulnerability_type=vuln_type,
                            code_snippet=code_snippet
                        ))
        except Exception as e:
            print(f"Error reading {file_path}: {e}")
            
        return vulnerabilities
    
    def run_gptscan(self) -> Dict[str, DetectionResult]:
        """Run GPTScan on all contracts and collect results"""
        print("\n🔍 Running GPTScan...")
        
        # Run GPTScan
        cmd = f"python3.10 main.py -s {self.contracts_dir} -o {self.output_file}"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, cwd=".")
        
        # Parse results
        detection_results = {}
        
        # Load JSON results
        try:
            with open(self.output_file, 'r') as f:
                scan_results = json.load(f)
                
            # Group detections by file
            detections_by_file = defaultdict(list)
            for vuln in scan_results.get('results', []):
                # Handle both old format (name field) and new format (affectedFiles)
                file_path = vuln.get('name', '')
                if not file_path:
                    # New format with affectedFiles
                    affected_files = vuln.get('affectedFiles', [])
                    if affected_files:
                        file_path = affected_files[0].get('filePath', '')
                
                if file_path:
                    # Extract just the filename from full path
                    file_name = Path(file_path).name
                    detections_by_file[file_name].append(vuln)
            
            # Collect expected vulnerabilities for each file
            # Support both flat directory and subdirectories
            sol_files = list(self.contracts_dir.glob("*.sol")) + list(self.contracts_dir.glob("**/*.sol"))
            for contract_file in sol_files:
                file_name = contract_file.name
                expected = self.extract_expected_vulnerabilities(contract_file)
                
                detection_results[file_name] = DetectionResult(
                    file_path=str(contract_file),
                    detected_vulnerabilities=detections_by_file.get(file_name, []),
                    expected_vulnerabilities=expected
                )
                
        except Exception as e:
            print(f"Error parsing results: {e}")
            
        return detection_results
    
    def analyze_missing_detections(self, results: Dict[str, DetectionResult]) -> Dict[str, List[ExpectedVulnerability]]:
        """Identify vulnerabilities that were not detected"""
        missing = defaultdict(list)
        
        for file_name, result in results.items():
            # Build a set of (line_number, vuln_type) tuples for detected vulnerabilities
            detected_vulns = set()
            
            for detected in result.detected_vulnerabilities:
                vuln_code = detected.get('code', '')
                
                # Handle both old and new output formats
                # Old format: location.range.start.line
                # New format: affectedFiles[].range.start.line
                location = detected.get('location', {})
                line = location.get('range', {}).get('start', {}).get('line')
                if line and vuln_code:
                    detected_vulns.add((line, vuln_code))
                
                # New format with affectedFiles
                affected_files = detected.get('affectedFiles', [])
                for af in affected_files:
                    line = af.get('range', {}).get('start', {}).get('line')
                    if line and vuln_code:
                        detected_vulns.add((line, vuln_code))
            
            # Check each expected vulnerability
            for expected in result.expected_vulnerabilities:
                # Check if this specific vulnerability was detected (within +/- 5 lines tolerance)
                # Must match both line number AND vulnerability type
                found = False
                for detected_line, detected_type in detected_vulns:
                    # Map vulnerability types (expected format vs GPTScan format)
                    if abs(expected.line_number - detected_line) <= 5:
                        # Check if types match (case insensitive, handle variations)
                        expected_type_normalized = expected.vulnerability_type.lower().replace('_', '-')
                        detected_type_normalized = detected_type.lower().replace('_', '-')
                        if expected_type_normalized in detected_type_normalized or detected_type_normalized in expected_type_normalized:
                            found = True
                            break
                
                if not found:
                    missing[expected.vulnerability_type].append(expected)
        
        return missing
    
    def extract_function_names(self, vulnerabilities: List[ExpectedVulnerability]) -> Set[str]:
        """Extract function names from vulnerable code"""
        function_names = set()
        
        for vuln in vulnerabilities:
            try:
                with open(vuln.file_path, 'r') as f:
                    lines = f.readlines()
                
                # Search backwards from vulnerability line to find function declaration
                for i in range(vuln.line_number - 1, max(0, vuln.line_number - 50), -1):
                    line = lines[i]
                    # Match function declarations
                    match = re.search(r'function\s+(\w+)\s*\(', line)
                    if match:
                        function_names.add(match.group(1))
                        break
                    # Match fallback function
                    if re.search(r'function\s*\(\s*\)', line):
                        function_names.add('fallback')
                        break
            except Exception as e:
                print(f"Error extracting function name: {e}")
        
        return function_names
    
    def extract_vulnerability_patterns(self, vulnerabilities: List[ExpectedVulnerability]) -> Set[str]:
        """Extract common patterns from vulnerable code"""
        patterns = set()
        
        for vuln in vulnerabilities:
            code = vuln.code_snippet.lower()
            
            # Extract method calls
            if '.call' in code:
                patterns.add('.call')
            if '.call.value' in code:
                patterns.add('.call.value')
            if '.send' in code:
                patterns.add('.send')
            if '.delegatecall' in code:
                patterns.add('.delegatecall')
            if '.transfer' in code:
                patterns.add('.transfer')
            
        return patterns
    
    def generate_rule_with_gpt(self, vulnerabilities: List[ExpectedVulnerability], vuln_type: str) -> Dict:
        """Use GPT-4 to generate a complete detection rule from vulnerable code samples"""
        if not self.use_ai or not vulnerabilities:
            return None
        
        print(f"    🤖 Asking GPT-4 to generate a complete detection rule for {vuln_type}...")
        
        # Prepare code samples for GPT
        code_samples = []
        for vuln in vulnerabilities[:10]:  # Limit to 10 samples to avoid token limits
            try:
                with open(vuln.file_path, 'r') as f:
                    lines = f.readlines()
                # Get context around vulnerable line (10 lines before and after)
                start = max(0, vuln.line_number - 10)
                end = min(len(lines), vuln.line_number + 10)
                context = ''.join(lines[start:end])
                code_samples.append({
                    'code': context,
                    'file': Path(vuln.file_path).name,
                    'line': vuln.line_number
                })
            except:
                code_samples.append({
                    'code': vuln.code_snippet,
                    'file': Path(vuln.file_path).name,
                    'line': vuln.line_number
                })
        
        prompt = f"""You are a Solidity security expert. Your task is to generate a COMPLETE detection rule in YAML format for GPTScan.

# VULNERABILITY TYPE: {vuln_type}

# VULNERABLE CODE SAMPLES:
I have {len(vulnerabilities)} vulnerable contracts. Here are up to 10 representative examples:

"""
        for i, sample in enumerate(code_samples, 1):
            prompt += f"""## Example {i} ({sample['file']}:L{sample['line']}):
```solidity
{sample['code']}
```

"""
        
        prompt += f"""# YOUR TASK:
Generate a COMPLETE detection rule that will catch ALL these vulnerabilities.

# RULE STRUCTURE REQUIREMENTS:

1. **name**: Short kebab-case name (e.g., "unchecked-send", "bad-randomness", "reentrancy-attack")

2. **description**: Clear 1-2 sentence explanation of what this rule detects

3. **severity**: One of: CRITICAL, HIGH, MEDIUM, LOW

4. **swc_id**: SWC ID if applicable (e.g., "SWC-107", "SWC-120") or "CUSTOM" if no standard exists

5. **function_names**: List ALL function names found in the vulnerable code samples that contain this vulnerability
   - Extract EXACT function names from the examples above
   - Include constructors, public functions, internal functions
   - Be comprehensive - include all variations

6. **function_inside**: List of code patterns that MUST be present in vulnerable functions
   - Be SPECIFIC: Look for exact Solidity syntax patterns
   - Examples: ["block.timestamp", "block.number", ".call", ".delegatecall", "msg.sender.call"]
   - Include all variations you see in the samples

7. **function_not_inside**: List of patterns that indicate SAFE code (to avoid false positives)
   - Examples: ["require(", "assert(", "if (success)", "revert("]
   - Look for safety checks in the code that would make it NOT vulnerable

8. **property**: List of 2-4 human-readable descriptions of what the vulnerability does
   - Example: ["uses block properties for randomness", "no proper validation"]

# EXAMPLE OUTPUT FORMAT:
```yaml
name: {vuln_type.lower().replace('_', '-')}
description: "Detailed description of the vulnerability based on the code samples"
severity: HIGH
swc_id: SWC-XXX
property:
  - "first characteristic of the vulnerability"
  - "second characteristic of the vulnerability"
function_names:
  - functionName1
  - functionName2
  - constructorName
function_public: False
function_inside:
  - "pattern1"
  - "pattern2"
function_not_inside:
  - "require("
  - "assert("
```

# CRITICAL INSTRUCTIONS:
- Extract ACTUAL function names from the code samples above
- Extract ACTUAL patterns from the code samples above  
- Be SPECIFIC and ACCURATE - this rule will be used for automated detection
- The rule must catch ALL the examples provided
- The rule must NOT create false positives on safe code

Respond with ONLY valid JSON containing the complete rule:
{{
  "name": "vulnerability-name",
  "description": "Clear description",
  "severity": "HIGH",
  "swc_id": "SWC-XXX",
  "property": ["property1", "property2"],
  "function_names": ["func1", "func2"],
  "function_public": false,
  "function_inside": ["pattern1", "pattern2"],
  "function_not_inside": ["require(", "assert("],
  "reasoning": "Brief explanation of the detection strategy"
}}
"""
        
        try:
            # Set OpenRouter configuration for old openai library (v0.x)
            openai.api_key = os.getenv('OPENAI_API_KEY')
            openai.api_base = "https://openrouter.ai/api/v1"
            
            # Try GPT-4 first, fallback to cheaper model if credits are low
            model = os.getenv('OPENAI_MODEL', 'gpt-4')
            
            try:
                response = openai.ChatCompletion.create(
                    model=model,
                    messages=[
                        {"role": "system", "content": "You are a Solidity security expert. Respond ONLY with valid JSON, no markdown code blocks."},
                        {"role": "user", "content": prompt}
                    ],
                    temperature=0.2,
                    max_tokens=1000  # Reduced to use fewer credits
                )
            except Exception as e:
                # If credits low, try cheaper model
                if "402" in str(e) or "credits" in str(e).lower():
                    print(f"    ⚠️  Not enough credits for {model}, trying gpt-3.5-turbo...")
                    response = openai.ChatCompletion.create(
                        model="gpt-3.5-turbo",
                        messages=[
                            {"role": "system", "content": "You are a Solidity security expert. Respond ONLY with valid JSON, no markdown code blocks."},
                            {"role": "user", "content": prompt}
                        ],
                        temperature=0.2,
                        max_tokens=800
                    )
                else:
                    raise
            
            content = response.choices[0].message.content.strip()
            
            # Clean up response - remove markdown if present
            if '```json' in content:
                content = content.split('```json')[1].split('```')[0].strip()
            elif '```' in content:
                content = content.split('```')[1].split('```')[0].strip()
            
            rule_spec = json.loads(content)
            
            print(f"    ✅ GPT-4 rule generation complete:")
            print(f"       Rule: {rule_spec.get('name', 'N/A')}")
            print(f"       Severity: {rule_spec.get('severity', 'N/A')}")
            print(f"       Functions: {len(rule_spec.get('function_names', []))} detected")
            print(f"       Patterns: {len(rule_spec.get('function_inside', []))} patterns")
            if rule_spec.get('reasoning'):
                print(f"       Reasoning: {rule_spec['reasoning']}")
            
            return rule_spec
            
        except Exception as e:
            print(f"    ⚠️  GPT-4 rule generation failed: {e}")
            return None
    
    def extract_vulnerability_patterns(self, vulnerabilities: List[ExpectedVulnerability]) -> Set[str]:
        """Extract common patterns from vulnerable code"""
        patterns = set()
        
        for vuln in vulnerabilities:
            code = vuln.code_snippet.lower()
            
            # Extract method calls
            if '.call' in code:
                patterns.add('.call')
            if '.call.value' in code:
                patterns.add('.call.value')
            if '.send' in code:
                patterns.add('.send')
            if '.delegatecall' in code:
                patterns.add('.delegatecall')
            if '.transfer' in code:
                patterns.add('.transfer')
            
        return patterns
    
    def update_rule_with_functions(self, rule_file: Path, new_functions: Set[str], exclusions: List[str] = None) -> bool:
        """Update a rule file with new function names and optionally add exclusions"""
        try:
            with open(rule_file, 'r') as f:
                rule_data = yaml.safe_load(f)
            
            current_functions = set(rule_data.get('functions', []))
            updated_functions = current_functions.union(new_functions)
            
            changes_made = False
            
            # Update functions
            if updated_functions != current_functions:
                rule_data['functions'] = sorted(list(updated_functions))
                changes_made = True
                print(f"  ✅ Updated {rule_file.name} with {len(new_functions)} new functions")
            
            # Update exclusions if provided by GPT
            if exclusions:
                current_exclusions = set(rule_data.get('function_not_inside', []))
                new_exclusions = set(exclusions) - current_exclusions
                if new_exclusions:
                    all_exclusions = sorted(list(current_exclusions.union(new_exclusions)))
                    rule_data['function_not_inside'] = all_exclusions
                    changes_made = True
                    print(f"  ✅ Added {len(new_exclusions)} exclusion patterns to {rule_file.name}")
            
            if changes_made:
                with open(rule_file, 'w') as f:
                    yaml.dump(rule_data, f, default_flow_style=False, sort_keys=False)
                return True
            else:
                print(f"  ℹ️  No changes needed for {rule_file.name}")
                return False
                
        except Exception as e:
            print(f"  ❌ Error updating {rule_file}: {e}")
            return False
    
    def generate_rules_for_missing(self, missing: Dict[str, List[ExpectedVulnerability]], iteration: int) -> Dict[str, str]:
        """Generate NEW rules for each undetected vulnerability using GPT-4
        
        Returns:
            Dict mapping vulnerability_type to newly created rule name
        """
        created_rules = {}
        
        print("\n📝 Generating new detection rules for missing vulnerabilities...")
        
        for vuln_type, vulnerabilities in missing.items():
            if not vulnerabilities:
                continue
                
            print(f"\n  🔍 {vuln_type}: {len(vulnerabilities)} undetected cases")
            print(f"     Files: {', '.join(set(Path(v.file_path).name for v in vulnerabilities[:5]))}{'...' if len(vulnerabilities) > 5 else ''}")
            
            # Always use AI to generate a complete new rule
            if self.use_ai:
                # Add iteration number to rule name to allow retries
                rule_spec = self.generate_rule_with_gpt(vulnerabilities, vuln_type)
                
                if rule_spec:
                    # Add iteration suffix if this is a retry
                    if iteration > 1:
                        base_name = rule_spec.get('name', vuln_type.lower().replace('_', '-'))
                        rule_spec['name'] = f"{base_name}-v{iteration}"
                    
                    rule_name = rule_spec.get('name', vuln_type)
                    print(f"    🆕 Generating new rule: {rule_name}")
                    
                    if self.create_new_rule(rule_spec):
                        created_rules[vuln_type] = rule_name
                    else:
                        print(f"    ⚠️  Failed to create rule file")
                else:
                    print(f"    ⚠️  Failed to generate rule with GPT")
                    print(f"       GPT may need more context or different examples")
            else:
                print(f"    ⚠️  AI disabled - cannot generate rules without GPT")
                # Fallback: Create basic rule structure
                function_names = self.extract_function_names(vulnerabilities)
                patterns = self.extract_vulnerability_patterns(vulnerabilities)
                
                if function_names or patterns:
                    basic_rule = {
                        'name': f"{vuln_type.lower().replace('_', '-')}-v{iteration}",
                        'description': f'Auto-generated rule for {vuln_type}',
                        'severity': 'MEDIUM',
                        'swc_id': 'CUSTOM',
                        'property': [f'Contains {vuln_type} vulnerability'],
                        'function_names': list(function_names),
                        'function_public': False,
                        'function_inside': list(patterns),
                        'function_not_inside': []
                    }
                    if self.create_new_rule(basic_rule):
                        created_rules[vuln_type] = basic_rule['name']
        
        return created_rules
    
    def create_new_rule(self, rule_spec: Dict) -> bool:
        """Create a completely new rule file in generated_rules directory"""
        try:
            rule_name = rule_spec.get('name', 'unknown-rule')
            rule_file = self.generated_rules_dir / f"{rule_name}.yml"
            
            # Create new rule structure from GPT specification
            rule_data = {
                'name': rule_spec.get('name'),
                'property': rule_spec.get('property', []),
                'functions': sorted(list(rule_spec.get('function_names', []))),
                'function_public': rule_spec.get('function_public', False),
                'function_inside': sorted(list(rule_spec.get('function_inside', [])))
            }
            
            # Add exclusions if provided
            if rule_spec.get('function_not_inside'):
                rule_data['function_not_inside'] = rule_spec.get('function_not_inside')
            
            # Add required 'output' field for GPTScan
            swc_id = rule_spec.get('swc_id', 'CUSTOM')
            severity = rule_spec.get('severity', 'MEDIUM')
            description = rule_spec.get('description', f"Detects {rule_spec.get('name', 'vulnerability')}")
            
            # Format title as "SWC-XXX: Description" or "SEVERITY: Description"
            if swc_id and swc_id != 'CUSTOM':
                title = f"{swc_id}: {description}"
            else:
                title = f"{severity}: {description}"
            
            rule_data['output'] = {
                'title': title,
                'description': description,
                'recommendation': rule_spec.get('recommendation', 'Review and fix the identified vulnerability.')
            }
            
            # Add activate flag (required by GPTScan)
            rule_data['activate'] = 'yes'
            rule_data['check_only_modifier'] = False
            
            # Add static rule if patterns found
            if rule_spec.get('function_inside'):
                first_pattern = rule_spec['function_inside'][0].strip('.')
                rule_data['static'] = {
                    'format': 'not_need',
                    'rule': {
                        'name': 'in_code',
                        'args': [{'CONSTANT': first_pattern}]
                    }
                }
            
            with open(rule_file, 'w') as f:
                yaml.dump(rule_data, f, default_flow_style=False, sort_keys=False)
            
            print(f"    ✅ Created new rule: {rule_file.name}")
            print(f"       Location: {rule_file}")
            print(f"       Functions: {len(rule_data['functions'])}")
            print(f"       Patterns: {len(rule_data['function_inside'])}")
            if rule_spec.get('reasoning'):
                print(f"       Strategy: {rule_spec['reasoning']}")
            
            # Also copy to main rules directory so GPTScan can use it
            main_rule_file = self.rules_dir / f"{rule_name}.yml"
            with open(main_rule_file, 'w') as f:
                yaml.dump(rule_data, f, default_flow_style=False, sort_keys=False)
            print(f"    📋 Copied to main rules: {main_rule_file.name}")
            
            return True
            
        except Exception as e:
            print(f"    ❌ Error creating new rule: {e}")
            return False
    
    def print_summary(self, results: Dict[str, DetectionResult], iteration: int, missing: Dict[str, List[ExpectedVulnerability]] = None):
        """Print summary of detection results"""
        total_expected = sum(len(r.expected_vulnerabilities) for r in results.values())
        
        # Calculate actual detected count by subtracting missing from expected
        if missing is not None:
            total_missing = sum(len(v) for v in missing.values())
            total_actually_detected = total_expected - total_missing
        else:
            # Fallback: count total detections (may be inaccurate due to other vuln types)
            total_actually_detected = sum(len(r.detected_vulnerabilities) for r in results.values())
            total_missing = total_expected - total_actually_detected
        
        print(f"\n{'='*60}")
        print(f"Iteration {iteration} Summary")
        print(f"{'='*60}")
        print(f"Total contracts: {len(results)}")
        print(f"Expected vulnerabilities: {total_expected}")
        print(f"Detected vulnerabilities: {total_actually_detected}")
        print(f"Detection rate: {total_actually_detected/total_expected*100:.1f}%" if total_expected > 0 else "N/A")
        
    def run(self, max_iterations: int = 5) -> bool:
        """Run the automated rule generation process
        
        Iterates until all vulnerabilities are detected or max_iterations reached.
        Each iteration:
        1. Scans all contracts
        2. Identifies undetected vulnerabilities
        3. Asks GPT to generate new detection rules
        4. Re-scans to verify the rules work
        """
        print("🚀 Starting Automated Rule Generator")
        print(f"   Contracts directory: {self.contracts_dir}")
        print(f"   Rules directory: {self.rules_dir}")
        print(f"   Generated rules: {self.generated_rules_dir}")
        print(f"   Max iterations: {max_iterations}")
        print(f"   AI-powered: {'Yes (GPT-4)' if self.use_ai else 'No (pattern-based)'}")
        
        all_created_rules = []  # Track all rules created across iterations
        
        for iteration in range(1, max_iterations + 1):
            print(f"\n{'#'*60}")
            print(f"# Iteration {iteration}/{max_iterations}")
            print(f"{'#'*60}")
            
            # Run GPTScan with all rules (including newly created ones)
            results = self.run_gptscan()
            
            # Analyze results
            missing = self.analyze_missing_detections(results)
            
            # Print summary (pass missing to calculate accurate detection count)
            self.print_summary(results, iteration, missing)
            
            # Check if we're done
            total_missing = sum(len(v) for v in missing.values())
            if total_missing == 0:
                print("\n🎉 All vulnerabilities detected! Process complete.")
                if all_created_rules:
                    print(f"\n📋 Summary: Created {len(all_created_rules)} new rules:")
                    for rule_name in all_created_rules:
                        print(f"   ✓ {rule_name}.yml")
                return True
            
            print(f"\n⚠️  {total_missing} vulnerabilities still not detected")
            
            # Show which vulnerability types are still missing
            print(f"\n📊 Breakdown by vulnerability type:")
            for vuln_type, vulns in missing.items():
                print(f"   • {vuln_type}: {len(vulns)} undetected")
            
            # Generate new rules for missing vulnerabilities
            created_rules = self.generate_rules_for_missing(missing, iteration)
            
            if not created_rules:
                print("\n⚠️  No rules created in this iteration.")
                if iteration == 1:
                    print("   Possible issues:")
                    print("   - GPT API key not set or invalid")
                    print("   - Insufficient credits on OpenRouter")
                    print("   - Contracts use unsupported Solidity version")
                else:
                    print("   This may indicate:")
                    print("   - Previous rules need refinement (will retry in next iteration)")
                    print("   - Vulnerability pattern is too complex for current approach")
                    print("   - Parser cannot extract necessary code features")
                
                # If first iteration fails completely, stop
                if iteration == 1:
                    print("\n❌ Stopping: No rules could be generated.")
                    break
            else:
                print(f"\n✅ Created {len(created_rules)} new rules in this iteration:")
                for vuln_type, rule_name in created_rules.items():
                    print(f"   • {rule_name}.yml → detects {vuln_type}")
                    all_created_rules.append(rule_name)
                
                print(f"\n🔄 Re-scanning in next iteration to verify rules...")
        
        # Max iterations reached
        print(f"\n❌ Max iterations ({max_iterations}) reached without full detection.")
        
        if all_created_rules:
            print(f"\n📋 Generated {len(all_created_rules)} rules (saved in {self.generated_rules_dir}):")
            for rule_name in all_created_rules:
                print(f"   • {rule_name}.yml")
        
        # Final statistics
        results = self.run_gptscan()
        missing = self.analyze_missing_detections(results)
        total_expected = sum(len(r.expected_vulnerabilities) for r in results.values())
        total_missing = sum(len(v) for v in missing.values())
        total_detected = total_expected - total_missing
        print(f"\n📊 Final Detection Rate: {total_detected}/{total_expected} ({total_detected/total_expected*100:.1f}%)")
        
        return False


def main():
    parser = argparse.ArgumentParser(description='Automatically generate GPTScan detection rules')
    parser.add_argument('--contracts-dir', '-c', default='vulnerable-contracts',
                       help='Directory containing vulnerable contracts')
    parser.add_argument('--rules-dir', '-r', default='rules',
                       help='Directory containing rule files')
    parser.add_argument('--output', '-o', default='result.json',
                       help='Output file for scan results')
    parser.add_argument('--max-iterations', '-i', type=int, default=5,
                       help='Maximum number of iterations')
    parser.add_argument('--use-ai', '-a', action='store_true', default=True,
                       help='Use GPT-4 for intelligent rule generation (requires OPENAI_API_KEY)')
    parser.add_argument('--no-ai', action='store_false', dest='use_ai',
                       help='Disable AI and use pattern-based generation only')
    
    args = parser.parse_args()
    
    generator = AutoRuleGenerator(
        contracts_dir=args.contracts_dir,
        rules_dir=args.rules_dir,
        output_dir=args.output,
        use_ai=args.use_ai
    )
    
    success = generator.run(max_iterations=args.max_iterations)
    
    return 0 if success else 1


if __name__ == '__main__':
    exit(main())
