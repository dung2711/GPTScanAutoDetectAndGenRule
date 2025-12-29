/*
 * @source: etherscan.io
 * @author: -
 * @vulnerable_at_lines: 12
 */

pragma solidity ^0.4.0;

contract Caller {
    function callAddress(address a) public {
        uint dummy = 0;
        a.call();
    }
}
