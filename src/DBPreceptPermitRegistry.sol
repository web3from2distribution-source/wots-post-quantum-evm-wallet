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
 * Each `Permit` records a `boundAsset` address. When a permit is first used via `usePermit(...)`,
 * `boundAsset` is locked to `asset`. Any subsequent `usePermit(...)` call with a different `asset`
 * reverts with `AssetMismatch()`, ensuring a permit used for one asset (e.g., USDC) can never be
 * spent as another asset (e.g., POL).
 *
 * NFT permits (issued via `issueNFT`): a tokenId is meaningless without its
 * contract, so an NFT permit pins BOTH the NFT contract (`boundAsset`) and the
 * `tokenId` at issuance — stricter than the fungible first-use binding, and
 * deliberate: it prevents the named spender from using the permit on a
 * different collection's token that happens to share the same tokenId.
 * ERC721 permits must have cap == 1 (exactly one token, once). ERC1155
 * permits carry a quantity cap like fungibles.
 *
 * Cross-chain swaps (via `useSwapPermit`): the permit is an ordinary fungible
 * permit bound to native USDC on Polygon. The registry only enforces the
 * permit (cap / expiry / spender); the wallet performs the CCTP V2 burn.
 * The wallet never holds assets on any other chain.
 *
 * POL cross-chain swaps (via `usePolSwapPermit`): the permit is an ordinary
 * fungible permit bound to native POL. The registry enforces it; the wallet
 * first swaps POL for USDC on Polygon (QuickSwap V2) and then burns that
 * USDC through CCTP V2 in the same atomic call. `usePolToUsdcPermit` is the
 * standalone first leg (USDC stays in the wallet). The permit covers the POL
 * input only; the USDC actually received is floored by a user-supplied
 * `minUsdcOut` enforced on-chain by the router.
 */
contract DBPreceptPermitRegistry {
    address public constant NATIVE_POL = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);
    address public constant USDC_POLYGON = address(0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359);

    struct Permit {
        address spender;
        address boundAsset;
        uint256 cap;
        uint256 spent;
        uint64 expiry;
        uint256 nonce;
        bool revoked;
        PermitKind kind;
        uint256 tokenId;
    }

    address public immutable issuer;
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

    modifier onlyIssuer() {
        if (msg.sender != issuer) revert NotIssuer();
        _;
    }

    modifier onlyWallet() {
        if (msg.sender != wallet) revert NotWallet();
        _;
    }

    constructor(address initialIssuer, address walletAddress) {
        if (initialIssuer == address(0) || walletAddress == address(0)) revert ZeroAddress();
        issuer = initialIssuer;
        wallet = walletAddress;
        nextNonce = 1;
    }

    /**
     * @notice Issues a new bounded, expiring, revocable permit. Issuer only.
     * @dev Fungible permits only (POL / ERC-20). The asset binds on first use.
     */
    function issue(
        address spender,
        uint256 cap,
        uint64 expiry
    ) external onlyIssuer returns (uint256 nonce) {
        if (spender == address(0)) revert ZeroAddress();
        if (cap == 0) revert ZeroCap();
        if (expiry <= block.timestamp) revert ExpiredTimestamp();

        nonce = nextNonce;
        unchecked {
            nextNonce = nonce + 1;
        }

        permits[nonce] = Permit({
            spender: spender,
            boundAsset: address(0),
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
    function issueNFT(
        address spender,
        address nftContract,
        PermitKind kind,
        uint256 tokenId,
        uint256 cap,
        uint64 expiry
    ) external onlyIssuer returns (uint256 nonce) {
        if (spender == address(0) || nftContract == address(0)) revert ZeroAddress();
        if (kind == PermitKind.Fungible) revert InvalidPermitKind();
        if (cap == 0) revert ZeroCap();
        if (kind == PermitKind.ERC721 && cap != 1) revert InvalidCapForERC721();
        if (expiry <= block.timestamp) revert ExpiredTimestamp();

        nonce = nextNonce;
        unchecked {
            nextNonce = nonce + 1;
        }

        permits[nonce] = Permit({
            spender: spender,
            boundAsset: nftContract,
            cap: cap,
            spent: 0,
            expiry: expiry,
            nonce: nonce,
            revoked: false,
            kind: kind,
            tokenId: tokenId
        });

        emit PermitNFTIssued(nonce, spender, nftContract, kind, tokenId, cap, expiry);
    }

    /**
     * @notice Permanently revokes a permit. Callable by current issuer or the permit's named spender.
     */
    function revoke(uint256 nonce) external {
        Permit storage p = permits[nonce];
        if (p.nonce == 0) revert PermitNotFound();
        if (msg.sender != issuer && msg.sender != p.spender) revert NotAuthorizedToRevoke();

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
        address asset,
        uint256 amount
    ) internal returns (Permit storage p) {
        p = permits[nonce];
        if (p.nonce == 0) revert PermitNotFound();
        if (p.revoked) revert PermitRevokedError();
        if (block.timestamp > p.expiry) revert PermitExpiredError();
        if (callerSpender != p.spender) revert InvalidSpender();

        if (p.boundAsset == address(0)) {
            p.boundAsset = asset;
            emit PermitAssetBound(nonce, asset);
        } else if (p.boundAsset != asset) {
            revert AssetMismatch();
        }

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
        if (recipient == address(0) || asset == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroCap();

        // Fungible spends only: an NFT permit cannot be spent as tokens.
        if (permits[nonce].kind != PermitKind.Fungible) revert InvalidPermitKind();

        Permit storage p = _consumePermit(nonce, callerSpender, asset, amount);

        emit PermitUsed(nonce, callerSpender, recipient, asset, amount, p.cap - p.spent);

        IDBPreceptSpendTarget(wallet).executePermittedTransfer(asset, recipient, amount);
    }

    /**
     * @notice Consumes an NFT permit, then instructs the wallet to transfer the NFT.
     * @dev Callable only by the associated wallet contract after UserOp validation.
     *      The permit's kind and tokenId must match exactly; the NFT contract was
     *      pinned at issuance and is enforced by the asset-binding check.
     */
    function useNFTPermit(
        uint256 nonce,
        address callerSpender,
        address recipient,
        address nftContract,
        uint256 tokenId,
        uint256 amount,
        PermitKind kind
    ) external onlyWallet {
        if (recipient == address(0) || nftContract == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroCap();
        if (kind == PermitKind.Fungible) revert InvalidPermitKind();

        Permit storage p = permits[nonce];
        if (p.nonce == 0) revert PermitNotFound();
        if (p.kind != kind) revert InvalidPermitKind();
        if (p.tokenId != tokenId) revert TokenIdMismatch();

        _consumePermit(nonce, callerSpender, nftContract, amount);

        emit PermitUsed(nonce, callerSpender, recipient, nftContract, amount, p.cap - p.spent);

        IDBPreceptSpendTarget(wallet).executePermittedNFTTransfer(
            nftContract, recipient, tokenId, amount, kind
        );
    }

    /**
     * @notice Consumes a fungible USDC permit, then instructs the wallet to burn
     *         the USDC through CCTP V2 to a recipient on the destination chain.
     * @dev Callable only by the associated wallet contract after UserOp validation.
     *      The permit must be a fungible permit bound to native USDC on Polygon.
     *      The `recipient` in the emitted `PermitUsed` event is the EVM
     *      destination address (low 160 bits of `mintRecipient`); the wallet
     *      emits the full cross-chain details separately.
     */
    function useSwapPermit(
        uint256 nonce,
        address callerSpender,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 amount
    ) external onlyWallet {
        if (mintRecipient == bytes32(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroCap();

        Permit storage p = permits[nonce];
        if (p.nonce == 0) revert PermitNotFound();
        if (p.kind != PermitKind.Fungible) revert InvalidPermitKind();

        _consumePermit(nonce, callerSpender, USDC_POLYGON, amount);

        address destinationRecipient = address(uint160(uint256(mintRecipient)));
        emit PermitUsed(
            nonce, callerSpender, destinationRecipient, USDC_POLYGON, amount, p.cap - p.spent
        );

        IDBPreceptSpendTarget(wallet).executePermittedSwapTransfer(
            destinationDomain, mintRecipient, amount
        );
    }

    /**
     * @notice Consumes a fungible POL permit, then instructs the wallet to swap
     *         the POL for USDC on Polygon via QuickSwap V2. The USDC stays in
     *         the wallet. The permit must be a fungible permit bound to native
     *         POL (a permit already bound to another asset reverts).
     */
    function usePolToUsdcPermit(
        uint256 nonce,
        address callerSpender,
        uint256 polAmount,
        uint256 minUsdcOut
    ) external onlyWallet {
        if (polAmount == 0) revert ZeroCap();
        if (minUsdcOut == 0) revert ZeroCap();

        Permit storage p = permits[nonce];
        if (p.nonce == 0) revert PermitNotFound();
        if (p.kind != PermitKind.Fungible) revert InvalidPermitKind();

        _consumePermit(nonce, callerSpender, NATIVE_POL, polAmount);

        emit PermitUsed(
            nonce, callerSpender, wallet, NATIVE_POL, polAmount, p.cap - p.spent
        );

        IDBPreceptSpendTarget(wallet).executePermittedPolToUsdcTransfer(polAmount, minUsdcOut);
    }

    /**
     * @notice Consumes a fungible POL permit, then instructs the wallet to swap
     *         the POL for USDC on Polygon and burn that USDC through CCTP V2 to
     *         a recipient on the destination chain — one atomic call. The permit
     *         must be a fungible permit bound to native POL and covers the POL
     *         input only; the CCTP burn amount is the USDC actually received
     *         from the swap, floored by `minUsdcOut`. The `recipient` in the
     *         emitted `PermitUsed` event is the EVM destination address (low
     *         160 bits of `mintRecipient`).
     */
    function usePolSwapPermit(
        uint256 nonce,
        address callerSpender,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 polAmount,
        uint256 minUsdcOut
    ) external onlyWallet {
        if (mintRecipient == bytes32(0)) revert ZeroAddress();
        if (polAmount == 0) revert ZeroCap();
        if (minUsdcOut == 0) revert ZeroCap();

        Permit storage p = permits[nonce];
        if (p.nonce == 0) revert PermitNotFound();
        if (p.kind != PermitKind.Fungible) revert InvalidPermitKind();

        _consumePermit(nonce, callerSpender, NATIVE_POL, polAmount);

        address destinationRecipient = address(uint160(uint256(mintRecipient)));
        emit PermitUsed(
            nonce, callerSpender, destinationRecipient, NATIVE_POL, polAmount, p.cap - p.spent
        );

        IDBPreceptSpendTarget(wallet).executePermittedPolSwapTransfer(
            destinationDomain, mintRecipient, polAmount, minUsdcOut
        );
    }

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
    function executePermittedNFTTransfer(
        address nftContract,
        address recipient,
        uint256 tokenId,
        uint256 amount,
        PermitKind kind
    ) external;
    function executePermittedSwapTransfer(
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 amount
    ) external;
    function executePermittedPolToUsdcTransfer(
        uint256 polAmount,
        uint256 minUsdcOut
    ) external;
    function executePermittedPolSwapTransfer(
        uint32 destinationDomain,
        bytes32 mintRecipient,
        uint256 polAmount,
        uint256 minUsdcOut
    ) external;
}
