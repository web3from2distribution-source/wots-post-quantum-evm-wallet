// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * @title DBPreceptPermitRegistry
 * @notice Enforces DBPrecept Standard permits and one-way kill switch for a wallet.
 *
 * Asset Binding Design (Option A — Bound Asset on Permit):
 * Each `Permit` records a `boundAsset` address. When a permit is first used via `usePermit(...)`,
 * `boundAsset` is locked to `asset`. Any subsequent `usePermit(...)` call with a different `asset`
 * reverts with `AssetMismatch()`, ensuring a permit used for one asset (e.g., USDC) can never be
 * spent as another asset (e.g., POL).
 */
contract DBPreceptPermitRegistry {
    address public constant NATIVE_POL = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);

    struct Permit {
        address spender;
        address boundAsset;
        uint256 cap;
        uint256 spent;
        uint64 expiry;
        uint256 nonce;
        bool revoked;
    }

    address public issuer;
    address public immutable wallet;
    bool public paused;
    uint256 public nextNonce;

    mapping(uint256 => Permit) public permits;

    event PermitIssued(
        uint256 indexed nonce,
        address indexed spender,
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
    event IssuerRotated(address indexed previousIssuer, address indexed newIssuer);
    event PausedForever(address indexed triggeredBy);

    error NotIssuer();
    error NotWallet();
    error NotAuthorizedToRevoke();
    error ZeroAddress();
    error ZeroCap();
    error ExpiredTimestamp();
    error WalletPaused();
    error PermitNotFound();
    error PermitRevokedError();
    error PermitExpiredError();
    error InvalidSpender();
    error AssetMismatch();
    error InsufficientRemainingCap();

    modifier onlyIssuer() {
        if (msg.sender != issuer) revert NotIssuer();
        _;
    }

    modifier onlyWallet() {
        if (msg.sender != wallet) revert NotWallet();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert WalletPaused();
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
     */
    function issue(
        address spender,
        uint256 cap,
        uint64 expiry
    ) external onlyIssuer whenNotPaused returns (uint256 nonce) {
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
            revoked: false
        });

        emit PermitIssued(nonce, spender, cap, expiry);
    }

    /**
     * @notice Rotates the issuer role to a new address. Old issuer loses issuance authority immediately.
     */
    function rotateIssuer(address newIssuer) external onlyIssuer whenNotPaused {
        if (newIssuer == address(0)) revert ZeroAddress();
        address previous = issuer;
        issuer = newIssuer;
        emit IssuerRotated(previous, newIssuer);
    }

    /**
     * @notice Irreversible one-way kill switch. Once called, the wallet can never spend again.
     */
    function pause() external onlyIssuer {
        if (!paused) {
            paused = true;
            emit PausedForever(msg.sender);
        }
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
     * @notice Consumes permit allowance first, then instructs the wallet to transfer POL or ERC-20.
     * @dev Callable only by the associated wallet contract after UserOp validation.
     */
    function usePermit(
        uint256 nonce,
        address callerSpender,
        address recipient,
        address asset,
        uint256 amount
    ) external onlyWallet whenNotPaused {
        if (recipient == address(0) || asset == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroCap();

        Permit storage p = permits[nonce];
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

        // EFFECTS before INTERACTIONS: update `spent` before any transfer occurs
        uint256 newSpent = p.spent + amount;
        p.spent = newSpent;

        emit PermitUsed(
            nonce,
            callerSpender,
            recipient,
            asset,
            amount,
            p.cap - newSpent
        );

        IDBPreceptSpendTarget(wallet).executePermittedTransfer(asset, recipient, amount);
    }

    function remaining(uint256 nonce) external view returns (uint256) {
        Permit storage p = permits[nonce];
        if (p.nonce == 0 || p.revoked || block.timestamp > p.expiry) {
            return 0;
        }
        return p.cap - p.spent;
    }

    function isValid(uint256 nonce) external view returns (bool) {
        if (paused) return false;
        Permit storage p = permits[nonce];
        if (p.nonce == 0 || p.revoked) return false;
        if (block.timestamp > p.expiry) return false;
        return p.spent < p.cap;
    }
}

interface IDBPreceptSpendTarget {
    function executePermittedTransfer(address asset, address recipient, uint256 amount) external;
}