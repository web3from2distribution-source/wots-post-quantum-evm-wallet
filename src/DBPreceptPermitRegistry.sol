// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * @notice Kind of asset a permit governs.
 * @dev Fungible covers native POL and ERC-20s (the original permit type).
 *      ERC721 / ERC1155 cover NFTs: the permit additionally pins a tokenId.
 */
enum PermitKind {
    Fungible,
    ERC721,
    ERC1155
}

/**
 * @title DBPreceptPermitRegistry
 * @notice Enforces DBPrecept Standard permits for a wallet.
 *
 * Asset Binding Design (Option A — Bound Asset on Permit):
 * Each `Permit` records a `asset` address. When a permit is first used via `usePermit(...)`,
 * `asset` is locked to `asset`. Any subsequent `usePermit(...)` call with a different `asset`
 * reverts with `AssetMismatch()`, ensuring a permit used for one asset (e.g., USDC) can never be
 * spent as another asset (e.g., POL).
 *
 * NFT permits (issued via `issueNFT`): a tokenId is meaningless without its
 * contract, so an NFT permit pins BOTH the NFT contract (`asset`) and the
 * `tokenId` at issuance — stricter than the fungible first-use binding, and
 * deliberate: it prevents the named spender from using the permit on a
 * different collection's token that happens to share the same tokenId.
 * ERC721 permits must have cap == 1 (exactly one token, once). ERC1155
 * permits carry a quantity cap like fungibles.
 *
 * Cross-chain removed-paths (via `useRemoved-pathPermit`): the permit is an ordinary fungible
 * permit bound to native USDC on Polygon. The registry only enforces the
 * permit (cap / expiry / spender); the wallet performs the CCTP V2 burn.
 * The wallet never holds assets on any other chain.
 *
 * POL cross-chain removed-paths (via `usePolRemoved-pathPermit`): the permit is an ordinary
 * fungible permit bound to native POL. The registry enforces it; the wallet
 * first removed-paths POL for USDC on Polygon (QuickRemoved-path V2) and then burns that
 * USDC through CCTP V2 in the same atomic call. `usePolToUsdcPermit` is the
 * standalone first leg (USDC stays in the wallet). The permit covers the POL
 * input only; the USDC actually received is floored by a user-supplied
 * `minUsdcOut` enforced on-chain by the router.
 */
import {WOTSVerifier} from "./WOTSVerifier.sol";
contract DBPreceptPermitRegistry {
    address public constant NATIVE_POL = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);
    address public constant USDC_POLYGON = address(0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359);

    struct Permit {
        address spender; address recipient; bytes32 recipientHash;
        address asset;
        uint256 cap;
        uint256 spent;
        uint64 expiry;
        uint256 nonce;
        bool revoked;
        PermitKind kind;
        uint256 tokenId;
    }

    WOTSVerifier public immutable verifier;
    bytes32 public issuerPkHash; bytes32 public issuerSuccessorCommitment; uint256 public issuerIndex; bytes32 public lastIssuerDigest;
    mapping(bytes32 => bool) public usedIssuerDigest;
    event IssuerRotated(uint256 indexed newIndex, bytes32 newPkHash, bytes32 successorCommitment, bytes32 digest);
    error BadIssuerAuth(); error RecipientMismatch();
    address public immutable wallet;
    uint256 public nextNonce;

    mapping(uint256 => Permit) public permits;

    event PermitIssued(
        uint256 indexed nonce,
        address indexed spender,
        uint256 cap,
        uint64 expiry
    );
    event PermitNFTIssued(
        uint256 indexed nonce,
        address indexed spender,
        address indexed nftContract,
        PermitKind kind,
        uint256 tokenId,
        uint256 cap,
        uint64 expiry
    );
    event PermitAssetBound(uint256 indexed nonce, address indexed asset);
    event PermitUsed(
        uint256 indexed nonce,
        address indexed spender,
        address indexed recipient,
        address asset,
        uint256 amount,
        uint256 remainingAfter
    );
    event PermitRevoked(uint256 indexed nonce, address indexed revokedBy);

    error NotIssuer();
    error NotWallet();
    error NotAuthorizedToRevoke();
    error ZeroAddress();
    error ZeroCap();
    error ExpiredTimestamp();
    error PermitNotFound();
    error PermitRevokedError();
    error PermitExpiredError();
    error InvalidSpender();
    error AssetMismatch();
    error InsufficientRemainingCap();
    error InvalidPermitKind();
    error TokenIdMismatch();
    error InvalidCapForERC721();

    

    modifier onlyWallet() {
        if (msg.sender != wallet) revert NotWallet();
        _;
    }

    constructor(address _verifier, address _wallet, bytes32 _issuerPkHash, bytes32 _issuerSuccessorCommitment) { if (_verifier==address(0)||_wallet==address(0)||_issuerPkHash==bytes32(0)||_issuerSuccessorCommitment==bytes32(0)) revert ZeroAddress(); verifier=WOTSVerifier(_verifier); wallet=_wallet; issuerPkHash=_issuerPkHash; issuerSuccessorCommitment=_issuerSuccessorCommitment; nextNonce=1; }

    /**
     * @notice Issues a new bounded, expiring, revocable permit. Issuer only.
     * @dev Fungible permits only (POL / ERC-20). The asset binds on first use.
     */
    function issuerSuccessorCommitmentFor(uint256 index, bytes32 pkHash) public view returns (bytes32) { return keccak256(abi.encode("STORK-ISSUER-SUCCESSOR-V1", block.chainid, address(this), wallet, index, pkHash)); }
    function issuerDigest(bytes32 actionHash, bytes32 nextPkHash, bytes32 nextCommitment) public view returns (bytes32) { return keccak256(abi.encode("STORK-ISSUER-V1", block.chainid, address(this), wallet, issuerIndex, issuerPkHash, nextPkHash, nextCommitment, actionHash)); }
    function issuerSyncState() external view returns (uint256, bytes32, bytes32, bytes32) { return (issuerIndex, issuerPkHash, issuerSuccessorCommitment, lastIssuerDigest); }
    function _authorizeIssuer(bytes32 actionHash, bytes calldata auth) internal {
        (bytes memory sig, bytes32 nextPkHash, bytes32 nextCommitment) = abi.decode(auth, (bytes, bytes32, bytes32));
        if (nextPkHash == bytes32(0) || nextCommitment == bytes32(0)) revert BadIssuerAuth();
        if (issuerSuccessorCommitmentFor(issuerIndex + 1, nextPkHash) != issuerSuccessorCommitment) revert BadIssuerAuth();
        bytes32 digest = issuerDigest(actionHash, nextPkHash, nextCommitment);
        if (usedIssuerDigest[digest] || !verifier.verify(digest, sig, issuerPkHash)) revert BadIssuerAuth();
        usedIssuerDigest[digest] = true; lastIssuerDigest = digest; issuerPkHash = nextPkHash; issuerSuccessorCommitment = nextCommitment; issuerIndex += 1;
        emit IssuerRotated(issuerIndex, issuerPkHash, issuerSuccessorCommitment, digest);
    }
    function issue(
        address spender,
        uint256 cap,
        uint64 expiry
    , address asset_, address recipient, bytes calldata issuerAuth) external returns (uint256 nonce) { if (spender == address(0) || recipient == address(0) || asset_ == address(0)) revert ZeroAddress(); if (cap == 0) revert ZeroCap(); if (expiry <= block.timestamp) revert ExpiredTimestamp(); _authorizeIssuer(keccak256(abi.encode("issue", spender, asset_, recipient, cap, expiry, nextNonce)), issuerAuth); 
        if (spender == address(0) || recipient == address(0) || asset_ == address(0)) revert ZeroAddress();
        if (cap == 0) revert ZeroCap();
        if (expiry <= block.timestamp) revert ExpiredTimestamp();

        nonce = nextNonce;
        unchecked {
            nextNonce = nonce + 1;
        }

        permits[nonce] = Permit({
            spender: spender, recipient: recipient, recipientHash: bytes32(uint256(uint160(recipient))),
            asset: asset_,
            cap: cap,
            spent: 0,
            expiry: expiry,
            nonce: nonce,
            revoked: false,
            kind: PermitKind.Fungible,
            tokenId: 0
        });

        emit PermitIssued(nonce, spender, cap, expiry);
    }

    /**
     * @notice Issues a permit for a specific NFT. Issuer only.
     * @dev Pins the NFT contract AND the tokenId at issuance (see header note).
     *      ERC721 permits must have cap == 1. ERC1155 permits carry a quantity cap.
     */
    

    /**
     * @notice Permanently revokes a permit. Callable by current issuer or the permit's named spender.
     */
    function permitSpent(uint256 nonce) external view returns (uint256) { return permits[nonce].spent; } function revokeWithWots(uint256 nonce, bytes calldata issuerAuth) external { _authorizeIssuer(keccak256(abi.encode("revoke", uint64(nonce))), issuerAuth); Permit storage p = permits[nonce]; if (p.nonce == 0) revert PermitNotFound(); p.revoked = true; emit PermitRevoked(nonce, msg.sender); } function revoke(uint256 nonce) external {
        Permit storage p = permits[nonce];
        if (p.nonce == 0) revert PermitNotFound();
        if (msg.sender != p.spender) revert NotAuthorizedToRevoke();

        p.revoked = true;
        emit PermitRevoked(nonce, msg.sender);
    }

    /**
     * @notice Shared permit validation + spend accounting for all consumption paths.
     * @dev Validates existence, revocation, expiry, spender, and asset binding,
     *      then increments `spent`. Callers emit `PermitUsed` and perform the
     *      transfer. Effects (spent update) happen before any external call.
     */
    function _consumePermit(
        uint256 nonce,
        address callerSpender,
        address asset, bytes32 recipientHash,
        uint256 amount
    ) internal returns (Permit storage p) {
        p = permits[nonce];
        if (p.nonce == 0) revert PermitNotFound();
        if (p.revoked) revert PermitRevokedError();
        if (block.timestamp > p.expiry) revert PermitExpiredError();
        if (callerSpender != p.spender) revert InvalidSpender();

        if (p.asset != asset) revert AssetMismatch(); if (recipientHash != bytes32(0) && p.recipientHash != recipientHash) revert RecipientMismatch();

        uint256 rem = p.cap - p.spent;
        if (amount > rem) revert InsufficientRemainingCap();

        p.spent += amount;
    }

    /**
     * @notice Consumes permit allowance first, then instructs the wallet to transfer POL or ERC-20.
     * @dev Callable only by the associated wallet contract after UserOp validation.
     */
    function usePermit(
        uint256 nonce,
        address callerSpender,
        address recipient,
        address asset,
        uint256 amount
    ) external onlyWallet {
        if (recipient == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroCap();

        // Fungible spends only: an NFT permit cannot be spent as tokens.
        if (permits[nonce].kind != PermitKind.Fungible) revert InvalidPermitKind();

        Permit storage p = _consumePermit(nonce, callerSpender, asset, bytes32(uint256(uint160(recipient))), amount);

        emit PermitUsed(nonce, callerSpender, recipient, asset, amount, p.cap - p.spent);

        IDBPreceptSpendTarget(wallet).executePermittedTransfer(asset, recipient, amount);
    }

    /**
     * @notice Consumes an NFT permit, then instructs the wallet to transfer the NFT.
     * @dev Callable only by the associated wallet contract after UserOp validation.
     *      The permit's kind and tokenId must match exactly; the NFT contract was
     *      pinned at issuance and is enforced by the asset-binding check.
     */
    

    /**
     * @notice Consumes a fungible USDC permit, then instructs the wallet to burn
     *         the USDC through CCTP V2 to a recipient on the destination chain.
     * @dev Callable only by the associated wallet contract after UserOp validation.
     *      The permit must be a fungible permit bound to native USDC on Polygon.
     *      The `recipient` in the emitted `PermitUsed` event is the EVM
     *      destination address (low 160 bits of `mintRecipient`); the wallet
     *      emits the full cross-chain details separately.
     */
    

    /**
     * @notice Consumes a fungible POL permit, then instructs the wallet to removed-path
     *         the POL for USDC on Polygon via QuickRemoved-path V2. The USDC stays in
     *         the wallet. The permit must be a fungible permit bound to native
     *         POL (a permit already bound to another asset reverts).
     */
    

    /**
     * @notice Consumes a fungible POL permit, then instructs the wallet to removed-path
     *         the POL for USDC on Polygon and burn that USDC through CCTP V2 to
     *         a recipient on the destination chain — one atomic call. The permit
     *         must be a fungible permit bound to native POL and covers the POL
     *         input only; the CCTP burn amount is the USDC actually received
     *         from the removed-path, floored by `minUsdcOut`. The `recipient` in the
     *         emitted `PermitUsed` event is the EVM destination address (low
     *         160 bits of `mintRecipient`).
     */
    

    function remaining(uint256 nonce) external view returns (uint256) {
        Permit storage p = permits[nonce];
        if (p.nonce == 0 || p.revoked || block.timestamp > p.expiry) {
            return 0;
        }
        return p.cap - p.spent;
    }

    function isValid(uint256 nonce) external view returns (bool) {
        Permit storage p = permits[nonce];
        if (p.nonce == 0 || p.revoked) return false;
        if (block.timestamp > p.expiry) return false;
        return p.spent < p.cap;
    }
}

interface IDBPreceptSpendTarget {
    function executePermittedTransfer(address asset, address recipient, uint256 amount) external;
    
    
    
    
}
