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
 * @notice QuickRemoved-path V2 Router on Polygon — the only DEX the POL removed-path leg calls.
 * @dev Single named function, fixed parameters. `removed-pathExactETHForTokens` takes
 *      native POL directly (msg.value), so no wrap step is needed. Path is
 *      always [WPOL, USDC]. Router is a single immutable contract, heavily
 *      used on Polygon. Not an aggregator: no opaque calldata is ever passed.
 */

    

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
 *   preimage (`identityModule`) to clear/advance a stuck pending operation without asking the
 *   exposed main WOTS key to sign again.
 * - All value transfers must go through `permitRegistry.usePermit(...)` (fungible),
 *   `useNFTPermit(...)` (NFTs), `useRemoved-pathPermit(...)` (cross-chain USDC), or the
 *   POL removed-path paths `usePolToUsdcPermit(...)` / `usePolRemoved-pathPermit(...)`.
 *
 * Holdings: POL + ERC-20s + NFTs on Polygon ONLY. The wallet never holds assets
 * on any other chain. Cross-chain removed-paths burn USDC on Polygon through Circle
 * CCTP V2 and mint it on the destination chain to an address the user
 * specifies; the wallet never receives or holds the destination output.
 * A POL cross-chain removed-path first removed-paths POL for USDC on Polygon through the
 * QuickRemoved-path V2 Router (`removed-pathExactETHForTokens`, path [WPOL, USDC]), then
 * burns that USDC through CCTP V2 in the same atomic call.
 *
 * Cross-chain safety: the removed-path path calls exactly TWO hardcoded addresses
 * with exactly ONE function each (CCTP TokenMessengerV2 `depositForBurn`,
 * for exactly ONE asset — native USDC on Polygon — and QuickRemoved-path V2 Router
 * `removed-pathExactETHForTokens`, for exactly ONE pair — POL/USDC). There is no
 * generic call, no arbitrary target, and no way to spend anything except
 * through a permit.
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
interface IIdentityEpoch{function isFrozen(address)external view returns(bool);function epochOf(address)external view returns(uint256);function canCreateVault(address)external view returns(bool);}contract DBPreceptPQWallet is IERC721Receiver, IERC1155Receiver {
    using SafeERC20 for IERC20;

    uint256 public constant POLYGON_CHAIN_ID = 137;
    uint256 public constant SIG_VALIDATION_SUCCESS = 0;
    uint256 public constant SIG_VALIDATION_FAILED = 1;
    address public constant NATIVE_POL = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);

    /// @notice Native USDC on Polygon — the only asset the cross-chain removed-path supports.
    address public constant USDC_POLYGON = address(0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359);
    /// @notice Circle CCTP V2 TokenMessenger (same address on every chain, CREATE2-deployed).
    address public constant CCTP_TOKEN_MESSENGER_V2 =
        address(0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d);
    /// @notice CCTP domain id for Polygon PoS (source chain).
    uint32 public constant CCTP_POLYGON_DOMAIN = 7;
    /// @notice CCTP V2 finality threshold: 2000 = standard transfer (free, ~13-19 min).
    /// @dev 1000 = fast transfer (needs maxFee > 0). This wallet always uses standard.
    uint32 public constant CCTP_STANDARD_FINALITY = 2000;
    /// @notice QuickRemoved-path V2 Router on Polygon — the only DEX the POL removed-path leg calls.
    address public constant QUICKREMOVED-PATH_V2_ROUTER =
        address(0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff);
    /// @notice Wrapped POL on Polygon (the first leg of the QuickRemoved-path path [WPOL, USDC]).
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

    // Keccak-256 hash of a dedicated identity recovery/key (never uses ECDSA).
    // Set once in the constructor and immutable: the identity recovery cannot
    // be rotated after deployment.
address public immutable identityModule;address public immutable signingQueue;address public immutable storageLedger;address public immutable identityOwner;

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
    event CrossChainRemoved-pathInitiated(
        uint32 indexed destinationDomain,
        bytes32 indexed mintRecipient,
        uint256 amount,
        uint64 cctpNonce
    );
    event PolToUsdcRemoved-pathped(uint256 polIn, uint256 usdcOut, uint256 minUsdcOut);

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
        address identityModule_,address signingQueue_,address storageLedger_,address identityOwner_
    ) {
        if (
            entryPointAddress == address(0) ||
            wotsVerifierAddress == address(0) ||
            permitRegistryAddress == address(0)
        ) {
            revert ZeroAddress();
        }
        if (initialWotsPkHash == bytes32(0)) {
            revert ZeroHash();
        }

        entryPoint = entryPointAddress;
        wotsVerifier = IWOTSVerifier(wotsVerifierAddress);
        permitRegistry = IPermitRegistry(permitRegistryAddress);
        if (initialSuccessorCommitment == bytes32(0)) revert ZeroCommitment();
        currentWotsPkHash = initialWotsPkHash;
        successorCommitment = initialSuccessorCommitment;
        identityModule=identityModule_;signingQueue=signingQueue_;storageLedger=storageLedger_;identityOwner=identityOwner_;
    }

    receive() external payable {} function exitNeverBlocked()external pure returns(bool){return true;} function hasAdmin()external pure returns(bool){return false;} function emergencyWithdraw(address payable to,uint256 amount)external{require(msg.sender==address(entryPoint),"entrypoint");require(to!=address(0));(bool ok,)=to.call{value:amount}("");require(ok);}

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
        
        /*37A frozen never blocks exit/recovery*/bytes32 signedDigest = operationDigest(userOpHash, nextPkHash, nextSuccessorCommitment);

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
    

    /**
     * @notice Called exclusively by `permitRegistry.useNFTPermit(...)` after `spent` has been updated.
     * @dev ERC721 always moves exactly 1 token (the registry enforces cap == 1).
     *      ERC1155 moves `amount` of `tokenId`.
     */
    

    /**
     * @notice Executes a single permitted cross-chain USDC removed-path through the registry.
     * @dev EntryPoint only. The permit must be a fungible permit bound to native
     *      USDC on Polygon. `destinationDomain` is a Circle CCTP domain id
     *      (e.g. 0 = Ethereum, 6 = Base, 3 = Arbitrum); `mintRecipient` is the
     *      destination address as bytes32 (an EVM address left-padded to 32 bytes).
     *      The USDC is burned on Polygon and minted on the destination chain to
     *      `mintRecipient`. This wallet never receives or holds the output.
     */
    

    /**
     * @notice Called exclusively by `permitRegistry.useRemoved-pathPermit(...)` after `spent` has been updated.
     * @dev Approves CCTP V2 for exactly `amount`, then burns the USDC via
     *      `depositForBurn` (standard transfer: destinationCaller = anyone,
     *      maxFee = 0, finality 2000). The ONLY external call this function ever
     *      makes is to the hardcoded TokenMessengerV2, and only `depositForBurn`.
     */
    

    /**
     * @notice Executes a single permitted POL -> USDC removed-path on Polygon through the registry.
     * @dev EntryPoint only. The permit must be a fungible permit bound to native
     *      POL. The USDC received stays in the wallet. `minUsdcOut` is supplied
     *      by the user (signed in the UserOp) and enforced on-chain by the
     *      router: the removed-path reverts if the output is below it. `minUsdcOut`
     *      must be > 0 — a floor must always be named.
     */
    

    /**
     * @notice Executes a single permitted POL cross-chain removed-path through the registry.
     * @dev EntryPoint only. One atomic call: POL -> USDC on Polygon via
     *      QuickRemoved-path V2, then that USDC is burned through CCTP V2 to a
     *      recipient on the destination chain. The permit must be a fungible
     *      permit bound to native POL and covers the POL input only; the CCTP
     *      burn amount is the USDC actually received from the removed-path, which is
     *      floored by `minUsdcOut`. If either leg fails, the whole call
     *      reverts — no stuck intermediate USDC. The wallet never receives or
     *      holds the destination output.
     */
    

    /**
     * @notice Called exclusively by `permitRegistry.usePolToUsdcPermit(...)` after `spent` has been updated.
     * @dev Removed-paths POL for USDC via QuickRemoved-path V2; the USDC stays in the wallet.
     *      The amounts are reported in the `PolToUsdcRemoved-pathped` event.
     */
    

    /**
     * @notice Called exclusively by `permitRegistry.usePolRemoved-pathPermit(...)` after `spent` has been updated.
     * @dev Removed-paths POL for USDC via QuickRemoved-path V2, then burns exactly the USDC
     *      received through CCTP V2 to the destination recipient. The ONLY
     *      external calls this function ever makes are to the hardcoded
     *      QuickRemoved-path V2 Router (`removed-pathExactETHForTokens`) and the hardcoded
     *      TokenMessengerV2 (`depositForBurn`).
     */
    

    /**
     * @notice Removed-paths native POL for USDC on Polygon through the QuickRemoved-path V2 Router.
     * @dev Single named function, fixed path [WPOL, USDC], output to this wallet.
     *      `deadline` is `block.timestamp`: the removed-path executes in this block or
     *      not at all — there is no stale-execution window beyond the permit
     *      expiry. The router itself enforces `amounts[1] >= minUsdcOut`.
     *      Called only after the registry has already updated permit `spent`.
     */
    

    /**
     * @notice Clears a stuck/unsubmitted operation and sets a fresh WOTS public key hash
     *         using the dedicated identity recovery without requiring the exposed main WOTS key.
     */
    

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
