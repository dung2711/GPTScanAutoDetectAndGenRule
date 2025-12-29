/*
 * @source: http://blockchain.unica.it/projects/ethereum-survey/attacks.html#oddsandevens
 * @author: -
 * @vulnerable_at_lines: 25,28
 */

pragma solidity ^0.4.22;

contract OddsAndEvens {
    struct Player {
        address addr;
        uint number;
    }

    Player[2] public players; //public only for debug purpose

    uint8 tot;
    address owner;

    function OddsAndEvens() public {
        owner = msg.sender;
    }
    // <yes> <report> FRONT_RUNNING
    function play(uint number) public payable {
        require(msg.value == 1 ether);
        // <yes> <report> FRONT_RUNNING
        players[tot] = Player(msg.sender, number);
        tot++;

        if (tot == 2) andTheWinnerIs();
    }

    function andTheWinnerIs() private {
        uint n = players[0].number + players[1].number;
        if (n % 2 == 0) {
            players[0].addr.transfer(1.8 ether);
        } else {
            players[1].addr.transfer(1.8 ether);
        }

        delete players;
        tot = 0;
    }

    function getProfit() public {
        require(msg.sender == owner);
        msg.sender.transfer(address(this).balance);
    }
}
