// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * @title WOTSVerifier
 * @notice Stateless WOTS+ (Winternitz One-Time Signature) verifier using Keccak-256.
 *
 * Parameters & Justification:
 * - Hash function: Keccak-256 (native EVM opcode, 32-byte / 256-bit output, no lattice or ECDSA assumptions).
 * - Winternitz parameter `w = 16` (4 bits per base-16 digit; max single-chain hash steps = w - 1 = 15).
 *   `w = 16` balances signature size and on-chain Keccak-256 loop cost on Polygon (chain ID 137).
 * - Message hash length: 256 bits (64 nibbles of 4 bits each -> `LEN1 = 64`).
 * - Checksum nibbles: `LEN2 = 3` nibbles (12 bits, max value `0x0FFF = 4095`).
 *   Max possible checksum for 64 nibbles with max digit 15 is `64 * 15 = 960` (`0x03C0`), which always fits in 3 nibbles.
 * - Total WOTS+ chains: `NUM_CHAINS = LEN1 + LEN2 = 67`.
 * - Signature layout: `abi.encode(bytes32[67] sigChains)` -> `67 * 32 = 2,144` bytes.
 * - Public key representation: `pkHash = keccak256(abi.encode(bytes32[67] chainTips))` (32-byte commitment).
 *
 * Forward chain convention:
 * - Each chain `i` starts at secret node `sk[i]` (off-chain) and hashes forward `w - 1 = 15` steps to reach `pk[i]`.
 * - Given digit `d_i` in `0..15`, the signature reveals `sig[i] = H^(d_i)(sk[i])`.
 * - Verification completes the remaining `(w - 1) - d_i = 15 - d_i` Keccak-256 steps from `sig[i]` to reconstruct `pk[i]`,
 *   then checks `keccak256(abi.encode(reconstructedPk)) == expectedPkHash`.
 */
contract WOTSVerifier {
    uint256 public constant W = 16;
    uint256 public constant MAX_STEP = W - 1; // 15
    uint256 public constant LEN1 = 64; // 256 bits / 4 bits per nibble
    uint256 public constant LEN2 = 3; // 3 nibbles = 12 bits (max 4095 >= 64 * 15 = 960)
    uint256 public constant NUM_CHAINS = LEN1 + LEN2; // 67
    uint256 public constant SIGNATURE_BYTES = NUM_CHAINS * 32; // 2,144 bytes

    /**
     * @notice Verifies a WOTS+ signature over `messageHash` against `expectedPkHash`.
     * @param messageHash 32-byte digest of the message/UserOperation being authorized.
     * @param signature ABI-encoded `bytes32[67]` one-time signature chain elements (exact 2,144 bytes).
     * @param expectedPkHash Expected Keccak-256 hash of the ABI-encoded `bytes32[67]` public key tips.
     * @return valid True if and only if the signature reconstructs `expectedPkHash`.
     */
    function verify(
        bytes32 messageHash,
        bytes calldata signature,
        bytes32 expectedPkHash
    ) external pure returns (bool valid) {
        if (expectedPkHash == bytes32(0) || signature.length != SIGNATURE_BYTES) {
            return false;
        }

        bytes32[NUM_CHAINS] memory sigChains;
        assembly {
            // Decode exact 67 32-byte words (2,144 bytes) from signature calldata
            calldatacopy(sigChains, signature.offset, 2144)
        }

        uint256[NUM_CHAINS] memory stepsRemaining;
        uint256 checksum = 0;

        // Extract 64 4-bit digits from `messageHash`
        for (uint256 i = 0; i < LEN1; i++) {
            uint256 shift = 252 - (i * 4);
            uint256 digit = (uint256(messageHash) >> shift) & 0x0f;
            checksum += (MAX_STEP - digit);
            stepsRemaining[i] = MAX_STEP - digit;
        }

        // Encode checksum into the remaining 3 nibbles (12 bits total, big-endian nibble order)
        for (uint256 j = 0; j < LEN2; j++) {
            uint256 cShift = 8 - (j * 4);
            uint256 cDigit = (checksum >> cShift) & 0x0f;
            stepsRemaining[LEN1 + j] = MAX_STEP - cDigit;
        }

        bytes32[NUM_CHAINS] memory reconstructedTips;
        for (uint256 k = 0; k < NUM_CHAINS; k++) {
            bytes32 current = sigChains[k];
            uint256 rem = stepsRemaining[k];
            for (uint256 s = 0; s < rem; s++) {
                current = keccak256(abi.encodePacked(current));
            }
            reconstructedTips[k] = current;
        }

        bytes32 computedPkHash = keccak256(abi.encode(reconstructedTips));
        return computedPkHash == expectedPkHash;
    }
}