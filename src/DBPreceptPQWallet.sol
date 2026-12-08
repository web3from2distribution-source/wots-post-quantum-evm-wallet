// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

interface IWOTSVerifier {
    function verify(
        bytes32 messageHash,
        bytes calldata signature,
        bytes32 expectedPkHash
    ) external pure returns (bool);
}

interface IPermitRegistry {
    function usePermit(
        uint256 nonce,
        address callerSpender,
        address recipient,
        address asset,
        uint256 amount
    ) external;
}

/**
 * @dev Minimal ERC-4337 v0.7 PackedUserOperation layout.
 */
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/**
 * @title DBPreceptPQWallet
 * @notice Post-quantum ERC-4337 (EntryPoint v0.7) smart contract wallet for Polygon (chain ID 137).
 *
 * - Uses WOTS+ (Keccak-256) verification only; zero ECDSA in authorization path.
 * - Rotates WOTS public key hash (`currentWotsPkHash`) and increments `wotsIndex` on every valid
 *   signature check, even if subsequent execution reverts.
 * - Tracks used signature commitments (`usedSignatureDigests`) so a signature cannot be replayed or
 *   reused after a failed/stuck submission.
 * - Provides a non-ECDSA recovery mechanism (`replaceStuckOperation`) authorized by a Keccak-256
 *   preimage (`recoveryKeyHash`) to clear/advance a stuck pending operation without asking the
 *   exposed main WOTS key to sign again.
 * - All value transfers must go through `permitRegistry.usePermit(...)`.
 */
contract DBPreceptPQWallet {
    using SafeERC20 for IERC20;

    uint256 public constant POLYGON_CHAIN_ID = 137;
    uint256 public constant SIG_VALIDATION_SUCCESS = 0;
    uint256 public constant SIG_VALIDATION_FAILED = 1;
    address public constant NATIVE_POL = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);

    address public immutable entryPoint;
    IWOTSVerifier public immutable wotsVerifier;
    IPermitRegistry public immutable permitRegistry;

    bytes32 public currentWotsPkHash;
    uint256 public wotsIndex;

    // Tracks pending operation digest that was signed/validated but may have failed or stalled
    bytes32 public pendingOperationDigest;

    // Keccak-256 hash of a dedicated recovery secret/key (never uses ECDSA)
    bytes32 public recoveryKeyHash;

    // Prevents reusing any WOTS signature payload + userOpHash pair
    mapping(bytes32 => bool) public usedSignatureDigests;

    event KeyRotated(
        uint256 indexed previousIndex,
        uint256 indexed newIndex,
        bytes32 indexed previousPkHash,
        bytes32 newPkHash
    );
    event PendingOperationRecorded(bytes32 indexed userOpHash, uint256 indexed wotsIndex);
    event StuckOperationCleared(
        bytes32 indexed clearedDigest,
        uint256 indexed newWotsIndex,
        bytes32 newPkHash
    );
    event RecoveryKeyUpdated(bytes32 indexed previousRecoveryHash, bytes32 indexed newRecoveryHash);
    event ValueTransferred(address indexed asset, address indexed recipient, uint256 amount);

    error OnlyEntryPoint();
    error OnlyPermitRegistry();
    error WrongChainId(uint256 currentChainId);
    error ZeroAddress();
    error ZeroHash();
    error InvalidRecoveryProof();
    error NoPendingOperation();
    error NativeTransferFailed();

    modifier onlyEntryPoint() {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        _;
    }

    modifier onlyPermitRegistry() {
        if (msg.sender != address(permitRegistry)) revert OnlyPermitRegistry();
        _;
    }

    constructor(
        address entryPointAddress,
        address wotsVerifierAddress,
        address permitRegistryAddress,
        bytes32 initialWotsPkHash,
        bytes32 initialRecoveryKeyHash
    ) {
        if (
            entryPointAddress == address(0) ||
            wotsVerifierAddress == address(0) ||
            permitRegistryAddress == address(0)
        ) {
            revert ZeroAddress();
        }
        if (initialWotsPkHash == bytes32(0) || initialRecoveryKeyHash == bytes32(0)) {
            revert ZeroHash();
        }

        entryPoint = entryPointAddress;
        wotsVerifier = IWOTSVerifier(wotsVerifierAddress);
        permitRegistry = IPermitRegistry(permitRegistryAddress);
        currentWotsPkHash = initialWotsPkHash;
        recoveryKeyHash = initialRecoveryKeyHash;
    }

    receive() external payable {}

    /**
     * @notice ERC-4337 v0.7 validation entry point.
     * @dev Signature bytes must encode `(bytes wotsSig, bytes32 nextWotsPkHash)`.
     *      Advances the WOTS key during validation so reuse is impossible even if execution reverts.
     */
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external onlyEntryPoint returns (uint256 validationData) {
        if (block.chainid != POLYGON_CHAIN_ID) revert WrongChainId(block.chainid);

        (bytes memory wotsSig, bytes32 nextPkHash) = abi.decode(userOp.signature, (bytes, bytes32));
        bytes32 sigDigest = keccak256(abi.encode(userOpHash, wotsSig));

        if (usedSignatureDigests[sigDigest] || nextPkHash == bytes32(0)) {
            _payPrefund(missingAccountFunds);
            return SIG_VALIDATION_FAILED;
        }

        bool ok = wotsVerifier.verify(userOpHash, wotsSig, currentWotsPkHash);
        if (!ok) {
            _payPrefund(missingAccountFunds);
            return SIG_VALIDATION_FAILED;
        }

        // Mark signature digest used and rotate WOTS key BEFORE execution
        usedSignatureDigests[sigDigest] = true;
        pendingOperationDigest = userOpHash;

        bytes32 oldPkHash = currentWotsPkHash;
        uint256 oldIndex = wotsIndex;
        uint256 newIndex = oldIndex + 1;

        currentWotsPkHash = nextPkHash;
        wotsIndex = newIndex;

        emit KeyRotated(oldIndex, newIndex, oldPkHash, nextPkHash);
        emit PendingOperationRecorded(userOpHash, newIndex);

        _payPrefund(missingAccountFunds);
        return SIG_VALIDATION_SUCCESS;
    }

    /**
     * @notice Executes a single permitted spend through the DBPreceptPermitRegistry.
     */
    function executePermittedSpend(
        uint256 permitNonce,
        address spender,
        address recipient,
        address asset,
        uint256 amount
    ) external onlyEntryPoint {
        if (block.chainid != POLYGON_CHAIN_ID) revert WrongChainId(block.chainid);

        pendingOperationDigest = bytes32(0);
        permitRegistry.usePermit(permitNonce, spender, recipient, asset, amount);
    }

    /**
     * @notice Called exclusively by `permitRegistry.usePermit(...)` after `spent` has been updated.
     */
    function executePermittedTransfer(
        address asset,
        address recipient,
        uint256 amount
    ) external onlyPermitRegistry {
        if (recipient == address(0) || asset == address(0)) revert ZeroAddress();

        emit ValueTransferred(asset, recipient, amount);

        if (asset == NATIVE_POL) {
            (bool success, ) = payable(recipient).call{value: amount}("");
            if (!success) revert NativeTransferFailed();
        } else {
            IERC20(asset).safeTransfer(recipient, amount);
        }
    }

    /**
     * @notice Clears a stuck/unsubmitted operation and sets a fresh WOTS public key hash
     *         using the dedicated recovery secret without requiring the exposed main WOTS key.
     */
    function replaceStuckOperation(
        bytes32 recoverySecret,
        bytes32 replacementWotsPkHash
    ) external {
        if (block.chainid != POLYGON_CHAIN_ID) revert WrongChainId(block.chainid);
        if (pendingOperationDigest == bytes32(0)) revert NoPendingOperation();
        if (replacementWotsPkHash == bytes32(0)) revert ZeroHash();
        if (keccak256(abi.encodePacked(recoverySecret)) != recoveryKeyHash) {
            revert InvalidRecoveryProof();
        }

        bytes32 cleared = pendingOperationDigest;
        pendingOperationDigest = bytes32(0);

        bytes32 oldPkHash = currentWotsPkHash;
        uint256 oldIndex = wotsIndex;
        uint256 newIndex = oldIndex + 1;

        currentWotsPkHash = replacementWotsPkHash;
        wotsIndex = newIndex;

        emit StuckOperationCleared(cleared, newIndex, replacementWotsPkHash);
        emit KeyRotated(oldIndex, newIndex, oldPkHash, replacementWotsPkHash);
    }

    /**
     * @notice Rotates the recovery key hash when supplied with the valid current recovery secret.
     */
    function rotateRecoveryKey(
        bytes32 currentRecoverySecret,
        bytes32 newRecoveryKeyHash
    ) external {
        if (newRecoveryKeyHash == bytes32(0)) revert ZeroHash();
        if (keccak256(abi.encodePacked(currentRecoverySecret)) != recoveryKeyHash) {
            revert InvalidRecoveryProof();
        }
        bytes32 prev = recoveryKeyHash;
        recoveryKeyHash = newRecoveryKeyHash;
        emit RecoveryKeyUpdated(prev, newRecoveryKeyHash);
    }

    function _payPrefund(uint256 missingAccountFunds) internal {
        if (missingAccountFunds > 0) {
            (bool success, ) = payable(entryPoint).call{value: missingAccountFunds}("");
            if (!success) revert NativeTransferFailed();
        }
    }
}