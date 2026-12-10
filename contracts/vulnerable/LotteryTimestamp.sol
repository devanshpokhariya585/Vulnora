// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract LotteryTimestamp {
    address[] public players;

    function enter() external payable {
        require(msg.value == 0.1 ether, "Must send 0.1 ETH");
        players.push(msg.sender);
    }

    function pickWinner() external view returns (address) {
        require(players.length > 0, "No players");
        uint256 idx = block.timestamp % players.length;
        return players[idx];
    }

    function refundAll() external {
        for (uint256 i = 0; i < players.length; i++) {
            payable(players[i]).transfer(0.1 ether);
        }
    }
}
