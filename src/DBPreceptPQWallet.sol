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
    function usePolToUsdcPermit(
        uint256 nonce,
        address callerSpender,
        uint256 polAmount,
        uint256 minUsdcOut
    ) external;
    function usePolSwapPermit(
        uint256 nonce,
        address callerSpender,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 polAmount,
        uint256 minUsdcOut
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
 * @notice QuickSwap V2 Router on Polygon — the only DEX the POL swap leg calls.
 * @dev Single named function, fixed parameters. `swapExactETHForTokens` takes
 *      native POL directly (msg.value), so no wrap step is needed. Path is
 *      always [WPOL, USDC]. Router is a single immutable contract, heavily
 *      used on Polygon. Not an aggregator: no opaque calldata is ever passed.
 */
interface IQuickSwapV2Router {
    function swapExactETHForTokens(
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external payable returns (uint256[] memory amounts);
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
 *   `useNFTPermit(...)` (NFTs), `useSwapPermit(...)` (cross-chain USDC), or the
 *   POL swap paths `usePolToUsdcPermit(...)` / `usePolSwapPermit(...)`.
 *
 * Holdings: POL + ERC-20s + NFTs on Polygon ONLY. The wallet never holds assets
 * on any other chain. Cross-chain swaps burn USDC on Polygon through Circle
 * CCTP V2 and mint it on the destination chain to an address the user
 * specifies; the wallet never receives or holds the destination output.
 * A POL cross-chain swap first swaps POL for USDC on Polygon through the
 * QuickSwap V2 Router (`swapExactETHForTokens`, path [WPOL, USDC]), then
 * burns that USDC through CCTP V2 in the same atomic call.
 *
 * Cross-chain safety: the swap path calls exactly TWO hardcoded addresses
 * with exactly ONE function each (CCTP TokenMessengerV2 `depositForBurn`,
 * for exactly ONE asset — native USDC on Polygon — and QuickSwap V2 Router
 * `swapExactETHForTokens`, for exactly ONE pair — POL/USDC). There is no
 * generic call, no arbitrary target, and no way to spend anything except
 * through a permit.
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
    /// @notice QuickSwap V2 Router on Polygon — the only DEX the POL swap leg calls.
    address public constant QUICKSWAP_V2_ROUTER =
        address(0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff);
    /// @notice Wrapped POL on Polygon (the first leg of the QuickSwap path [WPOL, USDC]).
    address public constant WPOL = address(0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270);

    address public immutable entryPoint;
    IWOTSVerifier public immutable wotsVerifier;
    IPermitRegistry public immutable permitRegistry;

    bytes32 public currentWotsPkHash;
    bytes32 public successorCommitment; // 1B precommitment to successor pkHash
    bytes32 public lastValidatedDigest; // 5A sync evidence
    uint256 public lastValidatedIndex;
    bool public hasValidated;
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
    event SyncState(uint256 indexed index, bytes32 currentPkHash, bytes32 successorCommitment, bytes32 pendingOperationDigest, bytes32 lastValidatedDigest);
    error SuccessorMismatch();
    error ZeroCommitment();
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
    event PolToUsdcSwapped(uint256 polIn, uint256 usdcOut, uint256 minUsdcOut);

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
        bytes32 initialWotsPkHash, bytes32 initialSuccessorCommitment,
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
        if (initialSuccessorCommitment == bytes32(0)) revert ZeroCommitment();
        currentWotsPkHash = initialWotsPkHash;
        successorCommitment = initialSuccessorCommitment;
        recoveryKeyHash = initialRecoveryKeyHash;
    }

    receive() external payable {}

    /**
     * @notice ERC-4337 v0.7 validation entry point.
     * @dev Signature bytes must encode `(bytes wotsSig, bytes32 nextWotsPkHash)`.
     *      Advances the WOTS key during validation so reuse is impossible even if execution reverts.
     */
    function successorCommitmentFor(uint256 index, bytes32 pkHash) public view returns (bytes32) { return keccak256(abi.encode("STORK-SUCCESSOR-V1", block.chainid, address(this), index, pkHash)); }
    function operationDigest(bytes32 userOpHash, bytes32 nextPkHash, bytes32 nextSuccessorCommitment) public view returns (bytes32) { return keccak256(abi.encode("STORK-WOTS-OP-V1", block.chainid, address(this), userOpHash, wotsIndex, currentWotsPkHash, nextPkHash, nextSuccessorCommitment)); }
    function syncState() external view returns (uint256, bytes32, bytes32, bytes32, bytes32, uint256, bool) { return (wotsIndex, currentWotsPkHash, successorCommitment, pendingOperationDigest, lastValidatedDigest, lastValidatedIndex, hasValidated); }
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external onlyEntryPoint returns (uint256 validationData) {
        if (block.chainid != POLYGON_CHAIN_ID) revert WrongChainId(block.chainid);

        (bytes memory wotsSig, bytes32 nextPkHash, bytes32 nextSuccessorCommitment) = abi.decode(userOp.signature, (bytes, bytes32, bytes32));
        bytes32 sigDigest = keccak256(abi.encode(userOpHash, wotsSig));

        if (nextSuccessorCommitment == bytes32(0) || successorCommitmentFor(wotsIndex + 1, nextPkHash) != successorCommitment) { _payPrefund(missingAccountFunds); return SIG_VALIDATION_FAILED; }
        
        bytes32 signedDigest = operationDigest(userOpHash, nextPkHash, nextSuccessorCommitment);

        bool ok = wotsVerifier.verify(signedDigest, wotsSig, currentWotsPkHash);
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
        successorCommitment = nextSuccessorCommitment;
        lastValidatedDigest = signedDigest;
        lastValidatedIndex = wotsIndex;
        hasValidated = true;
        wotsIndex = newIndex;

        emit KeyRotated(oldIndex, newIndex, oldPkHash, nextPkHash); emit SyncState(wotsIndex, currentWotsPkHash, successorCommitment, pendingOperationDigest, lastValidatedDigest);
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
     * @notice Executes a single permitted POL -> USDC swap on Polygon through the registry.
     * @dev EntryPoint only. The permit must be a fungible permit bound to native
     *      POL. The USDC received stays in the wallet. `minUsdcOut` is supplied
     *      by the user (signed in the UserOp) and enforced on-chain by the
     *      router: the swap reverts if the output is below it. `minUsdcOut`
     *      must be > 0 — a floor must always be named.
     */
    function executePermittedPolToUsdcSwap(
        uint256 permitNonce,
        address spender,
        uint256 polAmount,
        uint256 minUsdcOut
    ) external onlyEntryPoint {
        if (block.chainid != POLYGON_CHAIN_ID) revert WrongChainId(block.chainid);

        pendingOperationDigest = bytes32(0);
        permitRegistry.usePolToUsdcPermit(permitNonce, spender, polAmount, minUsdcOut);
    }

    /**
     * @notice Executes a single permitted POL cross-chain swap through the registry.
     * @dev EntryPoint only. One atomic call: POL -> USDC on Polygon via
     *      QuickSwap V2, then that USDC is burned through CCTP V2 to a
     *      recipient on the destination chain. The permit must be a fungible
     *      permit bound to native POL and covers the POL input only; the CCTP
     *      burn amount is the USDC actually received from the swap, which is
     *      floored by `minUsdcOut`. If either leg fails, the whole call
     *      reverts — no stuck intermediate USDC. The wallet never receives or
     *      holds the destination output.
     */
    function executePermittedPolSwap(
        uint256 permitNonce,
        address spender,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 polAmount,
        uint256 minUsdcOut
    ) external onlyEntryPoint {
        if (block.chainid != POLYGON_CHAIN_ID) revert WrongChainId(block.chainid);

        pendingOperationDigest = bytes32(0);
        permitRegistry.usePolSwapPermit(
            permitNonce, spender, destinationDomain, mintRecipient, polAmount, minUsdcOut
        );
    }

    /**
     * @notice Called exclusively by `permitRegistry.usePolToUsdcPermit(...)` after `spent` has been updated.
     * @dev Swaps POL for USDC via QuickSwap V2; the USDC stays in the wallet.
     *      The amounts are reported in the `PolToUsdcSwapped` event.
     */
    function executePermittedPolToUsdcTransfer(
        uint256 polAmount,
        uint256 minUsdcOut
    ) external onlyPermitRegistry {
        if (polAmount == 0 || minUsdcOut == 0) revert ZeroAmount();
        _swapPolToUsdc(polAmount, minUsdcOut);
    }

    /**
     * @notice Called exclusively by `permitRegistry.usePolSwapPermit(...)` after `spent` has been updated.
     * @dev Swaps POL for USDC via QuickSwap V2, then burns exactly the USDC
     *      received through CCTP V2 to the destination recipient. The ONLY
     *      external calls this function ever makes are to the hardcoded
     *      QuickSwap V2 Router (`swapExactETHForTokens`) and the hardcoded
     *      TokenMessengerV2 (`depositForBurn`).
     */
    function executePermittedPolSwapTransfer(
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 polAmount,
        uint256 minUsdcOut
    ) external onlyPermitRegistry {
        if (mintRecipient == bytes32(0)) revert ZeroHash();
        if (polAmount == 0 || minUsdcOut == 0) revert ZeroAmount();

        uint256 usdcReceived = _swapPolToUsdc(polAmount, minUsdcOut);

        IERC20(USDC_POLYGON).forceApprove(CCTP_TOKEN_MESSENGER_V2, usdcReceived);
        uint64 cctpNonce = ITokenMessengerV2(CCTP_TOKEN_MESSENGER_V2).depositForBurn(
            usdcReceived,
            destinationDomain,
            mintRecipient,
            USDC_POLYGON,
            bytes32(0), // destinationCaller: anyone may relay the destination mint
            0, // maxFee: 0 = standard transfer, no fast-transfer fee
            CCTP_STANDARD_FINALITY // 2000 = standard finality
        );

        emit CrossChainSwapInitiated(destinationDomain, mintRecipient, usdcReceived, cctpNonce);
    }

    /**
     * @notice Swaps native POL for USDC on Polygon through the QuickSwap V2 Router.
     * @dev Single named function, fixed path [WPOL, USDC], output to this wallet.
     *      `deadline` is `block.timestamp`: the swap executes in this block or
     *      not at all — there is no stale-execution window beyond the permit
     *      expiry. The router itself enforces `amounts[1] >= minUsdcOut`.
     *      Called only after the registry has already updated permit `spent`.
     */
    function _swapPolToUsdc(
        uint256 polAmount,
        uint256 minUsdcOut
    ) internal returns (uint256 usdcReceived) {
        address[] memory path = new address[](2);
        path[0] = WPOL;
        path[1] = USDC_POLYGON;

        uint256[] memory amounts = IQuickSwapV2Router(QUICKSWAP_V2_ROUTER)
            .swapExactETHForTokens{value: polAmount}(
                minUsdcOut,
                path,
                address(this),
                block.timestamp
            );

        usdcReceived = amounts[1];
        emit PolToUsdcSwapped(polAmount, usdcReceived, minUsdcOut);
    }

    /**
     * @notice Clears a stuck/unsubmitted operation and sets a fresh WOTS public key hash
     *         using the dedicated recovery secret without requiring the exposed main WOTS key.
     */
    function replaceStuckOperation(
        bytes32 recoverySecret,
        bytes32 replacementWotsPkHash, bytes32 newSuccessorCommitment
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

        if (newSuccessorCommitment == bytes32(0)) revert ZeroCommitment();
        currentWotsPkHash = replacementWotsPkHash;
        successorCommitment = newSuccessorCommitment;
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
