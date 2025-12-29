#!/usr/bin/env python3
"""
AI-Powered Rule Generator for GPTScan

Uses OpenAI to intelligently analyze vulnerable code and generate rules.
"""

import os
import json
from typing import List, Dict
from pathlib import Path

try:
    import openai
    HAS_OPENAI = True
except ImportError:
    HAS_OPENAI = False


class AIRuleGenerator:
    """Uses AI to generate detection rules from vulnerable code"""
    
    def __init__(self, api_key: str = None):
        if not HAS_OPENAI:
            raise ImportError("openai package required. Install with: pip install openai")
        
        self.api_key = api_key or os.getenv('OPENAI_API_KEY')
        if not self.api_key:
            raise ValueError("OpenAI API key required. Set OPENAI_API_KEY environment variable.")
        
        openai.api_key = self.api_key
    
    def analyze_vulnerable_code(self, code_snippets: List[str], vulnerability_type: str) -> Dict:
        """Use AI to analyze vulnerable code and suggest rule updates"""
        
        prompt = f"""You are a security expert analyzing Solidity smart contract vulnerabilities.

Vulnerability Type: {vulnerability_type}

Here are {len(code_snippets)} code snippets with this vulnerability:

"""
        for i, snippet in enumerate(code_snippets[:5], 1):  # Limit to 5 examples
            prompt += f"\nExample {i}:\n```solidity\n{snippet}\n```\n"
        
        prompt += """
Based on these examples, provide a JSON response with:
1. "function_names": List of function names that contain these vulnerabilities
2. "patterns": List of code patterns to detect (e.g., ".call", ".send", ".transfer")
3. "exclusions": List of patterns that should NOT be flagged (false positive patterns)

Format your response as valid JSON only, no additional text:
{
    "function_names": ["function1", "function2"],
    "patterns": [".call.value", ".send"],
    "exclusions": ["require(", "assert("]
}
"""
        
        try:
            response = openai.ChatCompletion.create(
                model="gpt-4",
                messages=[
                    {"role": "system", "content": "You are a Solidity security expert. Respond only with valid JSON."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.3,
                max_tokens=1000
            )
            
            content = response.choices[0].message.content.strip()
            
            # Extract JSON from response
            if '```json' in content:
                content = content.split('```json')[1].split('```')[0].strip()
            elif '```' in content:
                content = content.split('```')[1].split('```')[0].strip()
            
            analysis = json.loads(content)
            return analysis
            
        except Exception as e:
            print(f"AI analysis error: {e}")
            return {
                "function_names": [],
                "patterns": [],
                "exclusions": []
            }
    
    def generate_new_rule(self, vulnerability_type: str, analysis: Dict) -> str:
        """Generate a complete new rule YAML from AI analysis"""
        
        rule_name = vulnerability_type.lower().replace('_', '-')
        
        yaml_content = f"""name: {rule_name}
property:
  - function has {vulnerability_type.lower()}
  - without proper checks
functions:
"""
        for func in analysis.get('function_names', []):
            yaml_content += f"  - {func}\n"
        
        yaml_content += """function_public: False
function_inside:
"""
        for pattern in analysis.get('patterns', []):
            yaml_content += f'  - "{pattern}"\n'
        
        if analysis.get('exclusions'):
            yaml_content += """function_not_inside:
"""
            for exclusion in analysis['exclusions']:
                yaml_content += f'  - "{exclusion}"\n'
        
        yaml_content += """static:
  rule:
    name: in_code
    args:
      - CONSTANT: "vulnerable_pattern"
"""
        return yaml_content


def enhance_auto_generator_with_ai(contracts_dir: str, api_key: str = None):
    """Enhanced version of auto rule generator with AI capabilities"""
    
    if not HAS_OPENAI or not (api_key or os.getenv('OPENAI_API_KEY')):
        print("⚠️  OpenAI API not available. Using pattern-based generation only.")
        return None
    
    try:
        ai_generator = AIRuleGenerator(api_key)
        print("✅ AI-powered rule generation enabled")
        return ai_generator
    except Exception as e:
        print(f"⚠️  Could not initialize AI generator: {e}")
        return None
