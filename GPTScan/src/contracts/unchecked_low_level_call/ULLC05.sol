/*
 * @source: etherscan.io
 * @author: -
 * @vulnerable_at_lines: 44,97
 */

pragma solidity ^0.4.0;

contract TokenBank {
    address owner;
    uint public MinDeposit;
    mapping(address => uint) public Holders;
    uint public tokenState;

    function WithdrawToken(address token, uint256 amount, address to) public {
        // <yes> <report> UNCHECKED_LL_CALLS
        token.call(bytes4(keccak256("transfer(address,uint256)")), to, amount);
        tokenState = amount;
    }

    function initTokenBank() public {
        owner = msg.sender;
        MinDeposit = 1 ether;
    }

    function Deposit() public payable {
        if (msg.value > MinDeposit) {
            Holders[msg.sender] += msg.value;
        }
    }

    function WithdrawToHolder(address _addr, uint _wei) public payable {
        if (Holders[msg.sender] > 0) {
            if (Holders[_addr] >= _wei) {
                // <yes> <report> UNCHECKED_LL_CALLS
                _addr.call.value(_wei)();
                Holders[_addr] -= _wei;
            }
        }
    }
}
