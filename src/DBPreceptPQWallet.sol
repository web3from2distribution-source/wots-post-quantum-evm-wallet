// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC1155} from "@openzeppelin/contracts/token/ERC1155/IERC1155.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {PermitKind} from "./DBPreceptPermitRegistry.sol";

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
    function useNFTPermit(
        uint256 nonce,
        address callerSpender,
        address recipient,
        address nftContract,
        uint256 tokenId,
        uint256 amount,
        PermitKind kind
    ) external;
    function useSwapPermit(
        uint256 nonce,
        address callerSpender,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 amount
    ) external;
}

/**
 * @notice Circle CCTP V2 TokenMessenger (same address on every chain).
 * @dev V1 was deprecated by Circle (deprecation completed Dec 1, 2026;
 *      `depositForBurn` is disabled on V1). V2 is the only live interface.
 */
interface ITokenMessengerV2 {
    function depositForBurn(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        address burnToken,
        bytes32 destinationCaller,
        uint256 maxFee,
        uint32 minFinalityThreshold
    ) external returns (uint64 nonce);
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
 * - All value transfers must go through `permitRegistry.usePermit(...)` (fungible),
 *   `useNFTPermit(...)` (NFTs), or `useSwapPermit(...)` (cross-chain USDC).
 *
 * Holdings: POL + ERC-20s + NFTs on Polygon ONLY. The wallet never holds assets
 * on any other chain. Cross-chain swaps burn USDC on Polygon through Circle
 * CCTP V2 and mint it on the destination chain to an address the user
 * specifies; the wallet never receives or holds the destination output.
 *
 * Cross-chain safety: the swap path calls exactly ONE hardcoded address
 * (CCTP TokenMessengerV2) with exactly ONE function (`depositForBurn`), for
 * exactly ONE asset (native USDC on Polygon). There is no generic call, no
 * arbitrary target, and no way to spend anything except through a permit.
 */
contract DBPreceptPQWallet is IERC721Receiver, IERC1155Receiver {
    using SafeERC20 for IERC20;

    uint256 public constant POLYGON_CHAIN_ID = 137;
    uint256 public constant SIG_VALIDATION_SUCCESS = 0;
    uint256 public constant SIG_VALIDATION_FAILED = 1;
    address public constant NATIVE_POL = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);

    /// @notice Native USDC on Polygon — the only asset the cross-chain swap supports.
    address public constant USDC_POLYGON = address(0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359);
    /// @notice Circle CCTP V2 TokenMessenger (same address on every chain, CREATE2-deployed).
    address public constant CCTP_TOKEN_MESSENGER_V2 =
        address(0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d);
    /// @notice CCTP domain id for Polygon PoS (source chain).
    uint32 public constant CCTP_POLYGON_DOMAIN = 7;
    /// @notice CCTP V2 finality threshold: 2000 = standard transfer (free, ~13-19 min).
    /// @dev 1000 = fast transfer (needs maxFee > 0). This wallet always uses standard.
    uint32 public constant CCTP_STANDARD_FINALITY = 2000;

    address public immutable entryPoint;
    IWOTSVerifier public immutable wotsVerifier;
    IPermitRegistry public immutable permitRegistry;

    bytes32 public currentWotsPkHash;
    uint256 public wotsIndex;

    // Tracks pending operation digest that was signed/validated but may have failed or stalled
    bytes32 public pendingOperationDigest;

    // Keccak-256 hash of a dedicated recovery secret/key (never uses ECDSA).
    // Set once in the constructor and immutable: the recovery secret cannot
    // be rotated after deployment.
    bytes32 public immutable recoveryKeyHash;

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
    event ValueTransferred(address indexed asset, address indexed recipient, uint256 amount);
    event NFTTransferred(
        address indexed nftContract,
        address indexed recipient,
        uint256 indexed tokenId,
        uint256 amount,
        PermitKind kind
    );
    event CrossChainSwapInitiated(
        uint32 indexed destinationDomain,
        bytes32 indexed mintRecipient,
        uint256 amount,
        uint64 cctpNonce
    );

    error OnlyEntryPoint();
    error OnlyPermitRegistry();
    error WrongChainId(uint256 currentChainId);
    error ZeroAddress();
    error ZeroHash();
    error ZeroAmount();
    error InvalidPermitKind();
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
     * @notice Executes a single permitted NFT send through the registry.
     * @dev EntryPoint only. The permit must name this exact NFT contract,
     *      tokenId, and kind; the registry enforces it before any transfer.
     */
    function executePermittedNFTSend(
        uint256 permitNonce,
        address spender,
        address recipient,
        address nftContract,
        uint256 tokenId,
        uint256 amount,
        PermitKind kind
    ) external onlyEntryPoint {
        if (block.chainid != POLYGON_CHAIN_ID) revert WrongChainId(block.chainid);

        pendingOperationDigest = bytes32(0);
        permitRegistry.useNFTPermit(
            permitNonce, spender, recipient, nftContract, tokenId, amount, kind
        );
    }

    /**
     * @notice Called exclusively by `permitRegistry.useNFTPermit(...)` after `spent` has been updated.
     * @dev ERC721 always moves exactly 1 token (the registry enforces cap == 1).
     *      ERC1155 moves `amount` of `tokenId`.
     */
    function executePermittedNFTTransfer(
        address nftContract,
        address recipient,
        uint256 tokenId,
        uint256 amount,
        PermitKind kind
    ) external onlyPermitRegistry {
        if (recipient == address(0) || nftContract == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();

        emit NFTTransferred(nftContract, recipient, tokenId, amount, kind);

        if (kind == PermitKind.ERC721) {
            IERC721(nftContract).safeTransferFrom(address(this), recipient, tokenId);
        } else if (kind == PermitKind.ERC1155) {
            IERC1155(nftContract).safeTransferFrom(
                address(this), recipient, tokenId, amount, ""
            );
        } else {
            revert InvalidPermitKind();
        }
    }

    /**
     * @notice Executes a single permitted cross-chain USDC swap through the registry.
     * @dev EntryPoint only. The permit must be a fungible permit bound to native
     *      USDC on Polygon. `destinationDomain` is a Circle CCTP domain id
     *      (e.g. 0 = Ethereum, 6 = Base, 3 = Arbitrum); `mintRecipient` is the
     *      destination address as bytes32 (an EVM address left-padded to 32 bytes).
     *      The USDC is burned on Polygon and minted on the destination chain to
     *      `mintRecipient`. This wallet never receives or holds the output.
     */
    function executePermittedSwap(
        uint256 permitNonce,
        address spender,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 amount
    ) external onlyEntryPoint {
        if (block.chainid != POLYGON_CHAIN_ID) revert WrongChainId(block.chainid);

        pendingOperationDigest = bytes32(0);
        permitRegistry.useSwapPermit(
            permitNonce, spender, destinationDomain, mintRecipient, amount
        );
    }

    /**
     * @notice Called exclusively by `permitRegistry.useSwapPermit(...)` after `spent` has been updated.
     * @dev Approves CCTP V2 for exactly `amount`, then burns the USDC via
     *      `depositForBurn` (standard transfer: destinationCaller = anyone,
     *      maxFee = 0, finality 2000). The ONLY external call this function ever
     *      makes is to the hardcoded TokenMessengerV2, and only `depositForBurn`.
     */
    function executePermittedSwapTransfer(
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 amount
    ) external onlyPermitRegistry {
        if (mintRecipient == bytes32(0)) revert ZeroHash();
        if (amount == 0) revert ZeroAmount();

        IERC20(USDC_POLYGON).forceApprove(CCTP_TOKEN_MESSENGER_V2, amount);
        uint64 cctpNonce = ITokenMessengerV2(CCTP_TOKEN_MESSENGER_V2).depositForBurn(
            amount,
            destinationDomain,
            mintRecipient,
            USDC_POLYGON,
            bytes32(0), // destinationCaller: anyone may relay the destination mint
            0, // maxFee: 0 = standard transfer, no fast-transfer fee
            CCTP_STANDARD_FINALITY // 2000 = standard finality
        );

        emit CrossChainSwapInitiated(destinationDomain, mintRecipient, amount, cctpNonce);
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

    // ------------------------------------------------------------------
    // NFT receiving: the wallet accepts NFTs sent via safeTransferFrom.
    // ------------------------------------------------------------------

    function onERC721Received(
        address,
        address,
        uint256,
        bytes calldata
    ) external pure override returns (bytes4) {
        return IERC721Receiver.onERC721Received.selector;
    }

    function onERC1155Received(
        address,
        address,
        uint256,
        uint256,
        bytes calldata
    ) external pure override returns (bytes4) {
        return IERC1155Receiver.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external pure override returns (bytes4) {
        return IERC1155Receiver.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId ||
            interfaceId == type(IERC721Receiver).interfaceId ||
            interfaceId == type(IERC1155Receiver).interfaceId;
    }

    function _payPrefund(uint256 missingAccountFunds) internal {
        if (missingAccountFunds > 0) {
            (bool success, ) = payable(entryPoint).call{value: missingAccountFunds}("");
            if (!success) revert NativeTransferFailed();
        }
    }
}
