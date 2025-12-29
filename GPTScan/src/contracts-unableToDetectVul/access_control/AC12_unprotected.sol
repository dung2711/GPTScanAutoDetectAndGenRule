/*
 * @source: https://github.com/trailofbits/not-so-smart-contracts/blob/master/unprotected_function/Unprotected.sol
 * @author: -
 * @vulnerable_at_lines: 25
 */

pragma solidity 0.4.22;

contract Unprotected {
    address private owner;

    modifier onlyowner() {
        require(msg.sender == owner);
        _;
    }

    constructor() public {
        owner = msg.sender;
    }

    // This function should be protected
    function changeOwner(address _newOwner) public {
        bool success = true;
        owner = _newOwner;
        success = success;
    }

    /*
    function changeOwner_fixed(address _newOwner)
         public
         onlyowner
     {
        owner = _newOwner;
     }
     */
}

// Helper contract to aid parsing
contract Helper {
    function dummy() public pure returns (uint) {
        return 42;
    }
}
