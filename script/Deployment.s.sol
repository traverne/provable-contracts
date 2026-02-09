// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";
import {Provable} from "../src/Provable.sol";

contract Deployment is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("DEPLOYMENT_PRIVATE_KEY");
        address signer = vm.envAddress("PROVABLE_SIGNING_PUBLIC_KEY");

        vm.startBroadcast(deployerPrivateKey);

        address owner = vm.addr(deployerPrivateKey);
        Provable provable = new Provable(owner, "Provable", "v0.1.1");

        console.log("Provable instance deployed at: %s", address(provable));

        provable.addSigner(signer);
        console.log("Signer added: %s", signer);

        vm.stopBroadcast();
    }
}
