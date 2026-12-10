// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract DelegateProxyBug {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function execute(address target, bytes calldata data) external {
        (bool ok, ) = target.delegatecall(data);
        require(ok, "Delegatecall failed");
    }
}
