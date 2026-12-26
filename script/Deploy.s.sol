// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {WOTSVerifier} from "../src/WOTSVerifier.sol";
import {DBPreceptPermitRegistry} from "../src/DBPreceptPermitRegistry.sol";
import {DBPreceptPQWallet} from "../src/DBPreceptPQWallet.sol";

/// @title Deploy DBPrecept PQ Wallet to Polygon (chain ID 137)
/// @notice Deploys the three wallet contracts in one broadcast. The EntryPoint is NOT
///         deployed here — it uses the canonical ERC-4337 EntryPoint v0.7, already live
///         on Polygon at ENTRY_POINT_V07 (verified on-chain before this script was written).
///
/// @dev Deploy order and the wallet-address prediction:
///      The deployer makes exactly 3 CREATEs, in this order:
///        nonce N   -> WOTSVerifier
///        nonce N+1 -> DBPreceptPermitRegistry
///        nonce N+2 -> DBPreceptPQWallet
///      The registry's constructor needs the wallet address, so the wallet address is
///      predicted BEFORE the registry is deployed (vm.computeCreateAddress), and the
///      script asserts the prediction was right after deployment. If the assert fails,
///      the registry points at the wrong wallet and NOTHING will work — do not proceed.
///      Use a dedicated deployer wallet with no pending transactions so the nonce
///      cannot move between the prediction and the deploys.
///
///      Required env vars (see .env.example / DEPLOY.md):
///        PRIVATE_KEY            deployer private key (never commit it)
///        ISSUER                 address that may issue permits
///        INITIAL_WOTS_PK_HASH   bytes32, from script/GenerateKeys.s.sol
///        RECOVERY_KEY_HASH      bytes32, from script/GenerateKeys.s.sol
///        POLYGON_RPC_URL        passed with --rpc-url (not read here)
contract Deploy is Script {
    // Canonical ERC-4337 EntryPoint v0.7, already deployed on Polygon. Do NOT redeploy it.
    address internal constant ENTRY_POINT_V07 =
        0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        bytes32 initialWotsPkHash = vm.envBytes32("INITIAL_WOTS_PK_HASH");
        bytes32 recoveryKeyHash = vm.envBytes32("RECOVERY_KEY_HASH");
        bytes32 successorCommitment = vm.envBytes32("SUCCESSOR_COMMITMENT");
        bytes32 issuerPkHash = vm.envBytes32("ISSUER_PK_HASH");
        bytes32 issuerSuccessorCommitment = vm.envBytes32("ISSUER_SUCCESSOR_COMMITMENT");

        require(initialWotsPkHash != bytes32(0), "INITIAL_WOTS_PK_HASH is zero");
        require(recoveryKeyHash != bytes32(0), "RECOVERY_KEY_HASH is zero");

        address deployer = vm.addr(deployerKey);

        // Predict the wallet address: it is the deployer's 3rd CREATE in this run.
        uint256 startNonce = vm.getNonce(deployer);
        address predictedWallet = vm.computeCreateAddress(deployer, startNonce + 2);

        console.log("Deployer:         ", deployer);
        console.log("Deployer nonce:   ", startNonce);
        console.log("Predicted wallet: ", predictedWallet);

        vm.startBroadcast(deployerKey);

        WOTSVerifier verifier = new WOTSVerifier();
        DBPreceptPermitRegistry registry = new DBPreceptPermitRegistry(address(verifier), predictedWallet, issuerPkHash, issuerSuccessorCommitment);
        DBPreceptPQWallet wallet = new DBPreceptPQWallet(ENTRY_POINT_V07, address(verifier), address(registry), initialWotsPkHash, successorCommitment, recoveryKeyHash);

        vm.stopBroadcast();

        // --- Post-deployment verification ---
        require(address(wallet) == predictedWallet, "wallet address mismatch");
        require(wallet.currentWotsPkHash() == initialWotsPkHash, "pkHash mismatch");
        require(registry.issuerPkHash() == issuerPkHash, "issuer mismatch");
        require(registry.wallet() == address(wallet), "registry.wallet mismatch");

        console.log("WOTSVerifier:    ", address(verifier));
        console.log("PermitRegistry:  ", address(registry));
        console.log("PQWallet:        ", address(wallet));
        console.log("EntryPoint:      ", address(ENTRY_POINT_V07));
        console.log("Next: fund the wallet, issue a permit, then submit a UserOperation.");
    }
}
