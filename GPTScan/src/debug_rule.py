#!/usr/bin/env python3
import yaml
from antlr4helper import parseString
from antlr4helper.callgraph import CallGraph

# Load the rule
with open('rules/ApproveRaceCondition.yml') as f:
    rule = yaml.safe_load(f)

print("Rule:", rule['name'])
print("Functions filter:", rule.get('functions'))
print("function_inside:", rule.get('function_inside'))
print("function_not_inside:", rule.get('function_not_inside'))
print("function_public:", rule.get('function_public'))
print("function_parameters:", rule.get('function_parameters'))
print()

# Parse ERC20.sol
with open('vulnerable-contracts/ERC20.sol') as f:
    code = f.read()
    result = parseString(code)

# Find approve function
for contract in result['subcontracts']:
    if contract['name'] == 'ERC20':
        for func in contract['functions']:
            if func['name'] == 'approve':
                print("Found approve function:")
                print("  Name:", func['name'])
                print("  Visibility:", func['visibility'])
                
                # Get the actual source code
                with open('vulnerable-contracts/ERC20.sol') as f:
                    source_lines = f.read().splitlines()
                    start_line = int(func['loc']['start'].split(':')[0]) - 1
                    end_line = int(func['loc']['end'].split(':')[0])
                    func_text = "\n".join(source_lines[start_line:end_line])
                    
                print("\nFunction source:")
                print(func_text)
                print()
                
                func_text_without_def = func_text[func_text.index("{")+1:func_text.rindex("}")]
                print("Function body:")
                print(func_text_without_def)
                print()
                
                # Check filters
                func_name_flag = any(fn.lower() in func['name'].lower() for fn in rule['functions'])
                print(f"✓ Function name matches: {func_name_flag}")
                
                func_public_flag = func['visibility'] == 'public' or func['visibility'] == 'external'
                print(f"✓ Function is public/external: {func_public_flag}")
                
                # Check parameters
                param_text = func_text[func_text.index("(")+1:func_text.index(")")]
                print(f"\nParameters: '{param_text}'")
                func_param_flag = False
                for param in rule['function_parameters']:
                    for p in param_text.split(","):
                        if param.lower() in p.split(" ")[0].lower():
                            func_param_flag = True
                            break
                print(f"✓ Has address parameter: {func_param_flag}")
                
                # Check function_inside
                func_content_flag = False
                for content in rule['function_inside']:
                    if content.lower() in func_text_without_def.lower():
                        func_content_flag = True
                        print(f"✓ Found '{content}' in function body")
                        break
                print(f"✓ function_inside check: {func_content_flag}")
                
                # Check function_not_inside
                function_not_inside_flag = True
                for content in rule['function_not_inside']:
                    if content.lower() in func_text_without_def.lower():
                        function_not_inside_flag = False
                        print(f"✗ Found '{content}' in function body (should not be there)")
                        break
                print(f"✓ function_not_inside check: {function_not_inside_flag}")
                
                # Check modifier
                modifier_text = func_text[func_text.index(")"):func_text.index("{")]
                print(f"\nModifier text: '{modifier_text}'")
                check_only_modifier_flag = "only" not in modifier_text.lower()
                print(f"✓ No 'only' modifier: {check_only_modifier_flag}")
                
                print("\n" + "="*50)
                print("FINAL RESULT:")
                all_pass = (func_name_flag and func_param_flag and func_content_flag and 
                           func_public_flag and function_not_inside_flag and check_only_modifier_flag)
                print(f"Should be detected: {all_pass}")
