// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {DBPreceptPermitRegistry} from "pqwallet/DBPreceptPermitRegistry.sol";
import {DBPreceptPQWallet} from "pqwallet/DBPreceptPQWallet.sol";

/**
 * @title StorkWalletFactory
 * @notice Deploys a fresh (DBPreceptPermitRegistry + DBPreceptPQWallet) pair in ONE call,
 *         so anyone can create their own Stork Wallet instead of the app showing one
 *         single wallet to every visitor.
 *
 * @dev HOW THE CIRCULAR DEPENDENCY IS SOLVED (nonce prediction, no CREATE2)
 *
 *      The registry's constructor needs the wallet address, and the wallet's
 *      constructor needs the registry address. Neither address can be computed
 *      from the other, so CREATE2 for both is NOT sufficient on its own: each
 *      CREATE2 init-code hash would depend on the other's address.
 *
 *      Instead this factory uses plain CREATE with nonce prediction:
 *
 *        - A contract's CREATE address depends ONLY on (deployer address, deployer nonce).
 *          It does NOT depend on constructor arguments or on any other contract.
 *        - This factory performs exactly TWO creates per pair, and NO other creates
 *          anywhere in the contract. A freshly deployed contract starts with nonce 1,
 *          so pair `pairId` (0-based) always lands at:
 *              registry nonce = 1 + 2 * pairId   (first CREATE of the pair)
 *              wallet   nonce = 2 + 2 * pairId   (second CREATE of the pair)
 *        - `createWallet` therefore knows BOTH addresses before deploying either:
 *          it deploys the registry FIRST, passing it the predicted wallet address,
 *          then deploys the wallet, passing it the real registry address.
 *        - The prediction is not trusted blindly: after each CREATE the factory
 *          requires the deployed address to equal the prediction, and after both
 *          deploys it requires registry.wallet() == wallet AND
 *          wallet.permitRegistry() == registry, reverting otherwise. If the
 *          factory's nonce ever drifted (e.g. a future edit added another CREATE),
 *          every createWallet call would revert instead of deploying a miswired pair.
 *
 *      The RLP encoding used to compute CREATE addresses is implemented in
 *      `_computeCreateAddress` and is tested against Foundry's
 *      `vm.computeCreateAddress` cheatcode (the ground truth) for pairs 0, 1 and 2.
 *
 *      REMIX NOTE: the `pqwallet/...` imports below are a Foundry remapping to
 *      `../wots-wallet-deploy/src/`. In Remix, upload WOTSVerifier.sol,
 *      DBPreceptPermitRegistry.sol and DBPreceptPQWallet.sol into the SAME
 *      Remix folder as this file and change both imports to `./...sol`.
 *      Nothing else in this file changes.
 *
 *      ISSUER: the registry issuer of each new pair is `msg.sender` (the creator),
 *      NOT the factory and NOT the Office. Each creator controls only their own pair.
 *
 *      FEES: the wallet and registry contracts themselves charge no fee. The only
 *      money that can ever move here is the optional factory-level `creationFee`
 *      (default 0). When it is 0 the creator pays gas only. When the owner sets it
 *      above 0, the fee is forwarded to `feeRecipient` and any excess msg.value is
 *      refunded to the creator. The gate choice (0 / fee / membership / allowlist)
 *      is the Office's decision and has NOT been made — do not assume a fee.
 *
 *      STATUS: built and tested locally with Foundry. NOT deployed, NOT audited.
 */
contract StorkWalletFactory {
    address public immutable entryPoint;
    address public immutable wotsVerifier;

    address public owner;
    uint256 public creationFee; // default 0 — creator pays gas only
    address public feeRecipient;

    uint256 public pairCount;
    address[] public wallets;
    address[] public registries;

    mapping(bytes32 => bool) public usedWotsPkHash;
    mapping(address => address) public registryOfWallet;
    mapping(address => address) public walletOfRegistry;

    event WalletCreated(
        address indexed creator,
        address wallet,
        address registry,
        bytes32 wotsPkHash
    );
    event CreationFeeUpdated(uint256 previousFee, uint256 newFee);
    event FeeRecipientUpdated(address indexed previousRecipient, address indexed newRecipient);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    error OnlyOwner();
    error ZeroAddress();
    error ZeroHash();
    error DuplicateWotsPkHash();
    error InsufficientFee(uint256 required, uint256 sent);
    error FeeTransferFailed();
    error RefundFailed();
    error PredictionMismatch(address predicted, address actual);
    error WiringMismatch();

    modifier onlyOwner() {
        if (msg.sender != owner) revert OnlyOwner();
        _;
    }

    constructor(address entryPoint_, address wotsVerifier_, address feeRecipient_) {
        if (entryPoint_ == address(0) || wotsVerifier_ == address(0) || feeRecipient_ == address(0)) {
            revert ZeroAddress();
        }
        entryPoint = entryPoint_;
        wotsVerifier = wotsVerifier_;
        feeRecipient = feeRecipient_;
        owner = msg.sender;
        creationFee = 0;
    }

    // ------------------------------------------------------------------
    // Prediction helpers
    // ------------------------------------------------------------------

    /**
     * @notice Address the registry of pair `pairId` will have (0-based).
     * @dev Registry is the first CREATE of the pair: factory nonce 1 + 2*pairId.
     */
    function predictRegistryAddress(uint256 pairId) public view returns (address) {
        return _computeCreateAddress(address(this), 1 + 2 * pairId);
    }

    /**
     * @notice Address the wallet of pair `pairId` will have (0-based).
     * @dev Wallet is the second CREATE of the pair: factory nonce 2 + 2*pairId.
     */
    function predictWalletAddress(uint256 pairId) public view returns (address) {
        return _computeCreateAddress(address(this), 2 + 2 * pairId);
    }

    /// @notice Registry address of the NEXT pair to be created.
    function predictNextRegistryAddress() external view returns (address) {
        return predictRegistryAddress(pairCount);
    }

    /// @notice Wallet address of the NEXT pair to be created.
    function predictNextWalletAddress() external view returns (address) {
        return predictWalletAddress(pairCount);
    }

    // ------------------------------------------------------------------
    // Creation
    // ------------------------------------------------------------------

    /**
     * @notice Deploy a fresh (registry + wallet) pair for the caller.
     * @param initialWotsPkHash  keccak256 hash of the creator's first WOTS public key (Key 0).
     * @param initialRecoveryKeyHash keccak256(recovery secret). Secrets never go on-chain.
     * @return wallet   The new DBPreceptPQWallet address.
     * @return registry The new DBPreceptPermitRegistry address (issuer = msg.sender).
     */
    function createWallet(bytes32 initialWotsPkHash, bytes32 initialRecoveryKeyHash)
        external
        payable
        returns (address wallet, address registry)
    {
        if (initialWotsPkHash == bytes32(0) || initialRecoveryKeyHash == bytes32(0)) {
            revert ZeroHash();
        }
        if (usedWotsPkHash[initialWotsPkHash]) revert DuplicateWotsPkHash();
        if (msg.value < creationFee) revert InsufficientFee(creationFee, msg.value);

        uint256 pairId = pairCount;
        address predictedRegistry = predictRegistryAddress(pairId);
        address predictedWallet = predictWalletAddress(pairId);

        // Mark the key hash used BEFORE any external call, so a re-entrant
        // createWallet with the same key reverts instead of deploying twice.
        usedWotsPkHash[initialWotsPkHash] = true;

        // 1) Registry first, pointed at the PREDICTED wallet address.
        registry = address(new DBPreceptPermitRegistry(msg.sender, predictedWallet));
        if (registry != predictedRegistry) {
            revert PredictionMismatch(predictedRegistry, registry);
        }

        // 2) Wallet second, pointed at the REAL registry address.
        wallet = address(
            new DBPreceptPQWallet(
                entryPoint, wotsVerifier, registry, initialWotsPkHash, initialRecoveryKeyHash
            )
        );
        if (wallet != predictedWallet) {
            revert PredictionMismatch(predictedWallet, wallet);
        }

        // 3) Verify the wiring in both directions on-chain, or revert everything.
        if (
            DBPreceptPermitRegistry(registry).wallet() != wallet ||
            address(DBPreceptPQWallet(payable(wallet)).permitRegistry()) != registry
        ) {
            revert WiringMismatch();
        }

        // 4) Fee handling happens AFTER the deploys, so a failed fee transfer
        //    reverts the whole creation (no half-created pair, no stuck funds).
        //    A re-entrant call here cannot succeed: the key hash is already
        //    marked used, and the factory nonce has already advanced by 2, so
        //    the re-entrant call's predictions would mismatch and revert.
        uint256 fee = creationFee;
        if (fee > 0) {
            (bool feeOk, ) = payable(feeRecipient).call{value: fee}("");
            if (!feeOk) revert FeeTransferFailed();
        }
        uint256 excess = msg.value - fee;
        if (excess > 0) {
            (bool refundOk, ) = payable(msg.sender).call{value: excess}("");
            if (!refundOk) revert RefundFailed();
        }

        wallets.push(wallet);
        registries.push(registry);
        registryOfWallet[wallet] = registry;
        walletOfRegistry[registry] = wallet;
        unchecked {
            pairCount = pairId + 1;
        }

        emit WalletCreated(msg.sender, wallet, registry, initialWotsPkHash);
    }

    // ------------------------------------------------------------------
    // Owner controls
    // ------------------------------------------------------------------

    /// @notice Set the creation fee (0 = gas only). Owner only. No fee is set by default.
    function setCreationFee(uint256 newFee) external onlyOwner {
        uint256 previous = creationFee;
        creationFee = newFee;
        emit CreationFeeUpdated(previous, newFee);
    }

    /// @notice Change where creation fees go. Owner only.
    function setFeeRecipient(address newRecipient) external onlyOwner {
        if (newRecipient == address(0)) revert ZeroAddress();
        address previous = feeRecipient;
        feeRecipient = newRecipient;
        emit FeeRecipientUpdated(previous, newRecipient);
    }

    /// @notice Transfer factory ownership (e.g. to the Office pay wallet). Owner only.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        address previous = owner;
        owner = newOwner;
        emit OwnershipTransferred(previous, newOwner);
    }

    // ------------------------------------------------------------------
    // CREATE address math (RLP) — tested against vm.computeCreateAddress
    // ------------------------------------------------------------------

    /// @notice CREATE address for `deployer` at `nonce`, per the Yellow Paper.
    function _computeCreateAddress(address deployer, uint256 nonce)
        internal
        pure
        returns (address)
    {
        // RLP([deployer, nonce]): deployer is 20 bytes -> 0x94 prefix;
        // nonce is minimal big-endian, empty for 0, single byte as-is if < 0x80.
        bytes memory nonceBytes = _toMinimalBytes(nonce);
        bytes memory nonceEncoded;
        if (nonceBytes.length == 0) {
            nonceEncoded = hex"80";
        } else if (nonceBytes.length == 1 && uint8(nonceBytes[0]) < 0x80) {
            nonceEncoded = nonceBytes;
        } else {
            nonceEncoded = abi.encodePacked(bytes1(uint8(0x80 + nonceBytes.length)), nonceBytes);
        }
        bytes memory payload = abi.encodePacked(
            bytes1(0x94), deployer, nonceEncoded
        );
        bytes memory encoded;
        if (payload.length < 56) {
            encoded = abi.encodePacked(bytes1(uint8(0xc0 + payload.length)), payload);
        } else {
            bytes memory lenBytes = _toMinimalBytes(payload.length);
            encoded = abi.encodePacked(
                bytes1(uint8(0xf7 + lenBytes.length)), lenBytes, payload
            );
        }
        return address(uint160(uint256(keccak256(encoded))));
    }

    function _toMinimalBytes(uint256 value) internal pure returns (bytes memory) {
        if (value == 0) return new bytes(0);
        uint256 len;
        uint256 v = value;
        while (v > 0) {
            len++;
            v >>= 8;
        }
        bytes memory out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[len - 1 - i] = bytes1(uint8(value >> (8 * i)));
        }
        return out;
    }
}
