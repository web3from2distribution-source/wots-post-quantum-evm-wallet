// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console} from "forge-std/Script.sol";

/// @title Generate the first WOTS+ keypair and recovery hash for deployment
/// @notice Run ONCE, OFFLINE, on a trusted machine, BEFORE deploying.
/// @dev SECURITY — READ THIS:
///      This script writes the wallet's secret key material to keys/wots-key-0.json.
///      That file is the keys to the wallet. NEVER commit it (it is gitignored),
///      NEVER share it, NEVER paste it anywhere, and back it up OFFLINE.
///      Anyone who holds it can sign as the wallet's first key.
///      The script NEVER logs the secret nodes. Only the two public commitments
///      below are printed — those are the only values that go into .env / Deploy.
///
///      Required env vars:
///        WOTS_SEED         bytes32, random. Generate with: openssl rand -hex 32
///        RECOVERY_SECRET   bytes32, random, DIFFERENT from WOTS_SEED.
///                          Generate with: openssl rand -hex 32
///
///      Outputs (printed, safe to copy into .env):
///        INITIAL_WOTS_PK_HASH   -> pkHash of the first WOTS public key
///        RECOVERY_KEY_HASH      -> keccak256(recoverySecret)
///
///      The secret key file keys/wots-key-0.json holds: seed, sk0..sk66,
///      pkHash, recoverySecret, recoveryKeyHash. Keep it offline and safe.
contract GenerateKeys is Script {
    uint256 internal constant MAX_STEP = 15;
    uint256 internal constant NUM_CHAINS = 67;

    function run() external {
        bytes32 seed = vm.envBytes32("WOTS_SEED");
        bytes32 recoverySecret = vm.envBytes32("RECOVERY_SECRET");
        require(seed != bytes32(0), "WOTS_SEED is zero");
        require(recoverySecret != bytes32(0), "RECOVERY_SECRET is zero");
        require(seed != recoverySecret, "WOTS_SEED and RECOVERY_SECRET must differ");

        bytes32[NUM_CHAINS] memory sk;
        bytes32[NUM_CHAINS] memory pkTips;
        for (uint256 i = 0; i < NUM_CHAINS; i++) {
            bytes32 secretNode = keccak256(abi.encodePacked(seed, i));
            sk[i] = secretNode;
            bytes32 cur = secretNode;
            for (uint256 s = 0; s < MAX_STEP; s++) {
                cur = keccak256(abi.encodePacked(cur));
            }
            pkTips[i] = cur;
        }
        bytes32 pkHash = keccak256(abi.encode(pkTips));
        bytes32 recoveryKeyHash = keccak256(abi.encodePacked(recoverySecret));

        // Write the secret key material to keys/wots-key-0.json (gitignored).
        string memory obj = "wots-key-0";
        string memory json = vm.serializeString(
            obj,
            "warning",
            "SECRET KEY MATERIAL - NEVER COMMIT, NEVER SHARE, BACK UP OFFLINE"
        );
        json = vm.serializeBytes32(obj, "seed", seed);
        for (uint256 i = 0; i < NUM_CHAINS; i++) {
            json = vm.serializeBytes32(obj, string.concat("sk", vm.toString(i)), sk[i]);
        }
        json = vm.serializeBytes32(obj, "pkHash", pkHash);
        json = vm.serializeBytes32(obj, "recoverySecret", recoverySecret);
        json = vm.serializeBytes32(obj, "recoveryKeyHash", recoveryKeyHash);
        vm.writeJson(json, "keys/wots-key-0.json");

        // ONLY the public commitments are printed. Secret nodes are never logged.
        console.log("Secret key material written to keys/wots-key-0.json");
        console.log("KEEP THAT FILE SAFE. Never commit it, never share it.");
        console.log("---- COPY THESE TWO VALUES INTO .env ----");
        console.log("INITIAL_WOTS_PK_HASH:");
        console.logBytes32(pkHash);
        console.log("RECOVERY_KEY_HASH:");
        console.logBytes32(recoveryKeyHash);
    }
}
