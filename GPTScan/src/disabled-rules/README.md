# Disabled GPTScan Rules

This directory contains custom rules that **cannot be used** due to GPTScan architectural limitations or parser incompatibilities.

---

## Rules in This Directory (4)

### 1. MissingBalanceUpdate.yml
- **Status:** ❌ Cannot Work
- **Reason:** Code sanitization removes array/mapping accessors
- **Issue:** `balances[msg.sender]` is sanitized to `balances`, making it impossible for GPT to distinguish between a mapping and a variable
- **Target Vulnerability:** Functions that transfer ETH/tokens based on balance mapping but don't reset the balance afterwards
- **Example:** `msg.sender.transfer(balances[msg.sender]);` without `balances[msg.sender] = 0`
- **Fix Required:** Modify GPTScan core to preserve `[msg.sender]` in code sent to GPT

---

### 2. ArrayLengthManipulation.yml
- **Status:** ❌ Cannot Work  
- **Reason:** Code sanitization removes array/mapping accessors
- **Issue:** `map[key] = value` is sanitized to `map = value`, breaking the detection pattern
- **Target Vulnerability:** Arbitrary storage writes via array length manipulation
- **Example:** `map[key] = userControlledValue` without bounds checking
- **Fix Required:** Modify GPTScan core to preserve `[key]` notation in code sent to GPT

---

### 3. UnprotectedInitializer.yml
- **Status:** ⏳ Cannot Test
- **Reason:** ANTLR parser fails on Solidity 0.4.9 inline assembly
- **Issue:** Parser error: "Identifier not found: invalidJumpLabel" when processing inline assembly code
- **Target Vulnerability:** Initialization functions (init, initWallet, initialize) without access control
- **Example:** `function initWallet() public { owner = msg.sender; }` - anyone can re-initialize
- **Test Contract:** parity_wallet_bug_1.sol (Solidity 0.4.9)
- **Note:** Rule is correctly designed but cannot be validated due to parser incompatibility
- **Fix Required:** Upgrade ANTLR parser to support Solidity 0.4.9 inline assembly syntax

---

### 4. IncorrectConstructorName.yml
- **Status:** ⏳ Cannot Test
- **Reason:** GPT conservatism when dummy code is added for parser compatibility
- **Issue:** Single-line functions are filtered out by analyze_pipeline.py:105, but expanding them with dummy code makes GPT think there's validation logic
- **Target Vulnerability:** Constructor name doesn't match contract name (pre-Solidity 0.5.0 issue)
- **Example:** 
  ```solidity
  contract Rubixi {
      function DynamicPyramid() public { owner = msg.sender; } // Wrong name!
  }
  ```
- **Test Contracts:** 
  - rubixi.sol (Solidity 0.4.15)
  - incorrect_constructor_name1.sol (Solidity 0.4.22)
- **Note:** Rule matches functions correctly but GPT produces false negatives
- **Fix Required:** 
  1. Remove single-line function filter, OR
  2. Train GPT to ignore dummy variables added solely for formatting

---

## Why These Rules Cannot Be Fixed

### Code Sanitization (2 rules)
GPTScan's architecture sanitizes code before sending to GPT to reduce token count and focus on logic. This process:
- Removes comments
- Removes array/mapping accessors: `[index]`, `[key]`, `[msg.sender]`
- Simplifies variable names

**Impact:** Rules requiring precise bracket notation cannot work without modifying GPTScan core code.

### Parser Limitations (1 rule)
The ANTLR parser used for extracting functions has limited Solidity version support:
- Works well: Solidity >= 0.5.0
- Struggles: Solidity 0.4.x (especially 0.4.9-0.4.15)
- Fails on: Inline assembly, certain fallback function syntaxes

**Impact:** Even though Falcon/Slither can parse these contracts for callgraph generation, the rule system cannot access those functions.

### GPT Conservatism (1 rule)
GPT-4 becomes conservative when seeing extra code:
- Original: `function kill() { selfdestruct(msg.sender); }` (1 line, filtered out)
- Expanded: `function kill() { address payable a = msg.sender; selfdestruct(a); }` (GPT: "There's validation!")

**Impact:** Cannot force detection on artificially expanded single-line functions.

---

## Alternative Detection Methods

For these vulnerability types, consider:

1. **Traditional Static Analysis:**
   - Slither, Mythril, or other tools that don't rely on GPT
   - Better for pattern matching on sanitized code

2. **Source Code Patterns:**
   - Use grep/regex on original source before sanitization
   - Example: `grep "balances\[msg\.sender\].*transfer" *.sol`

3. **Contract Upgrades:**
   - Update vulnerable contracts to Solidity >= 0.5.0
   - Modern Solidity prevents many of these issues at compiler level

4. **Manual Review:**
   - These 4 vulnerability types are well-documented (SWC registry)
   - Manual code review with checklist can catch them

---

## Rule Statistics

| Rule | Category | Reason | Can Be Fixed? |
|------|----------|--------|---------------|
| MissingBalanceUpdate.yml | State Management | Sanitization | Requires core changes |
| ArrayLengthManipulation.yml | Storage | Sanitization | Requires core changes |
| UnprotectedInitializer.yml | Access Control | Parser | Requires parser upgrade |
| IncorrectConstructorName.yml | Access Control | GPT + Filter | Requires architecture change |

---

## Working Rules Location

**8 working rules** remain in the parent directory:
- `/home/hoangdung/gptscan/GPTScan/src/rules/`

See `VULNERABILITY_DETECTION_REPORT.md` for comprehensive analysis of all rules.

---

**Last Updated:** December 5, 2025
