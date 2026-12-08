// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "forge-std/Test.sol";
import "../src/WOTSVerifier.sol";

contract WOTSVerifierTest is Test {
    WOTSVerifier verifier;

    function setUp() public {
        verifier = new WOTSVerifier();
    }

    function hashN(bytes32 x, uint256 n) internal pure returns (bytes32) {
        bytes32 cur = x;
        for (uint256 i = 0; i < n; i++) {
            cur = keccak256(abi.encodePacked(cur));
        }
        return cur;
    }

    // Build a keypair from a seed: sk[i] = keccak256(seed, i), pk[i] = H^15(sk[i])
    function makeKeypair(bytes32 seed) internal pure returns (bytes32 pkHash, bytes32[67] memory sk) {
        bytes32[67] memory pk;
        for (uint256 i = 0; i < 67; i++) {
            sk[i] = keccak256(abi.encode(seed, i));
            pk[i] = hashN(sk[i], 15);
        }
        pkHash = keccak256(abi.encode(pk));
    }

    // Sign a message hash with the secret key (big-endian checksum, matching the verifier)
    function sign(bytes32 messageHash, bytes32[67] memory sk) internal pure returns (bytes memory sig) {
        bytes32[67] memory sigChains;
        uint256 checksum = 0;
        uint256[67] memory digits;
        for (uint256 i = 0; i < 64; i++) {
            uint256 shift = 252 - (i * 4);
            uint256 digit = (uint256(messageHash) >> shift) & 0x0f;
            digits[i] = digit;
            checksum += (15 - digit);
        }
        for (uint256 j = 0; j < 3; j++) {
            uint256 cShift = 8 - (j * 4);
            digits[64 + j] = (checksum >> cShift) & 0x0f;
        }
        for (uint256 k = 0; k < 67; k++) {
            sigChains[k] = hashN(sk[k], digits[k]);
        }
        sig = abi.encode(sigChains);
    }

    function testVerifyValid() public {
        bytes32 seed = keccak256("test-seed-1");
        bytes32 messageHash = keccak256("hello pq wallet");
        (bytes32 pkHash, bytes32[67] memory sk) = makeKeypair(seed);
        bytes memory sig = sign(messageHash, sk);
        assertEq(sig.length, 2144, "sig must be 2144 bytes");
        assertTrue(verifier.verify(messageHash, sig, pkHash), "valid sig must verify");
    }

    function testVerifyValidDifferentMessage() public {
        bytes32 seed = keccak256("test-seed-2");
        bytes32 messageHash = keccak256("another message");
        (bytes32 pkHash, bytes32[67] memory sk) = makeKeypair(seed);
        bytes memory sig = sign(messageHash, sk);
        assertTrue(verifier.verify(messageHash, sig, pkHash), "valid sig must verify");
    }

    function testVerifyWrongSignature() public {
        bytes32 seed = keccak256("test-seed-3");
        bytes32 messageHash = keccak256("hello pq wallet");
        (bytes32 pkHash, bytes32[67] memory sk) = makeKeypair(seed);
        bytes memory sig = sign(messageHash, sk);
        // Flip one byte in the first chain element
        sig[10] = bytes1(uint8(sig[10]) ^ 0x01);
        assertFalse(verifier.verify(messageHash, sig, pkHash), "tampered sig must fail");
    }

    function testVerifyWrongMessage() public {
        bytes32 seed = keccak256("test-seed-4");
        bytes32 messageHash = keccak256("hello pq wallet");
        (bytes32 pkHash, bytes32[67] memory sk) = makeKeypair(seed);
        bytes memory sig = sign(messageHash, sk);
        assertFalse(verifier.verify(keccak256("different"), sig, pkHash), "wrong message must fail");
    }

    function testVerifyWrongPkHash() public {
        bytes32 seed = keccak256("test-seed-5");
        bytes32 messageHash = keccak256("hello pq wallet");
        (bytes32 pkHash, bytes32[67] memory sk) = makeKeypair(seed);
        bytes memory sig = sign(messageHash, sk);
        assertFalse(verifier.verify(messageHash, sig, keccak256("wrong pk")), "wrong pkHash must fail");
        assertFalse(verifier.verify(messageHash, sig, bytes32(0)), "zero pkHash must fail");
    }

    function testVerifyShortSignature() public {
        bytes32 seed = keccak256("test-seed-6");
        bytes32 messageHash = keccak256("hello pq wallet");
        (bytes32 pkHash, bytes32[67] memory sk) = makeKeypair(seed);
        bytes memory sig = sign(messageHash, sk);
        bytes memory shortSig = new bytes(100);
        for (uint256 i = 0; i < 100; i++) shortSig[i] = sig[i];
        assertFalse(verifier.verify(messageHash, shortSig, pkHash), "short sig must fail");
    }

    function testVerifyZeroDigitEdge() public {
        // Message hash of all zeros: every digit is 0, checksum is max (960).
        bytes32 seed = keccak256("test-seed-7");
        bytes32 messageHash = bytes32(0);
        (bytes32 pkHash, bytes32[67] memory sk) = makeKeypair(seed);
        bytes memory sig = sign(messageHash, sk);
        assertTrue(verifier.verify(messageHash, sig, pkHash), "all-zero message must verify");
    }

    function testVerifyMaxDigitEdge() public {
        // Message hash of all 0xff: every digit is 15, checksum is 0.
        bytes32 seed = keccak256("test-seed-8");
        bytes32 messageHash = bytes32(type(uint256).max);
        (bytes32 pkHash, bytes32[67] memory sk) = makeKeypair(seed);
        bytes memory sig = sign(messageHash, sk);
        assertTrue(verifier.verify(messageHash, sig, pkHash), "all-ones message must verify");
    }
}
