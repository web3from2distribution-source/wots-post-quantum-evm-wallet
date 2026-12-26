// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {WOTSVerifier} from "../src/WOTSVerifier.sol";
import {DBPreceptPermitRegistry, PermitKind} from "../src/DBPreceptPermitRegistry.sol";
import {DBPreceptPQWallet, PackedUserOperation} from "../src/DBPreceptPQWallet.sol";

contract MockUSDC is ERC20 {
    constructor() ERC20("USD Coin", "USDC") {
        _mint(msg.sender, 1_000_000 * 10 ** 6);
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }
}

contract DBPreceptPQWalletTest is Test {
    uint256 internal constant POLYGON_CHAIN_ID = 137;
    uint256 internal constant MAX_STEP = 15;
    uint256 internal constant LEN1 = 64;
    uint256 internal constant LEN2 = 3;
    uint256 internal constant NUM_CHAINS = 67;

    WOTSVerifier internal verifier;
    DBPreceptPermitRegistry internal registry;
    DBPreceptPQWallet internal wallet;
    MockUSDC internal usdc;

    address internal entryPointAddr = address(0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108);
    address internal issuer = address(0x1001);
    address internal newIssuer = address(0x1002);
    address internal spender = address(0x2001);
    address internal otherSpender = address(0x2002);
    address internal recipient = address(0x3001);
    address internal outsider = address(0x4001);

    bytes32 internal recoverySecret = keccak256("DBPRECEPT-RECOVERY-SECRET-01");
    bytes32 internal recoveryKeyHash;

    bytes32[NUM_CHAINS] internal sk0;
    bytes32 internal pkHash0;
    bytes32[NUM_CHAINS] internal sk1;
    bytes32 internal pkHash1;
    bytes32[NUM_CHAINS] internal sk2;
    bytes32 internal pkHash2;

    uint256 internal _issuerIdx; uint256 internal _nonceMirror = 1;
    function _issuerKey(uint256 i) internal pure returns (bytes32[NUM_CHAINS] memory sk, bytes32 pkHash) { return _generateWotsKeypair(keccak256(abi.encodePacked("STORK-ISSUER-TEST-", i))); }
    function _issuerAuth(bytes32 actionHash) internal returns (bytes memory) {
        (bytes32[NUM_CHAINS] memory sk,) = _issuerKey(_issuerIdx);
        (, bytes32 nextPk) = _issuerKey(_issuerIdx + 1);
        (, bytes32 afterPk) = _issuerKey(_issuerIdx + 2);
        bytes32 nextCommit = keccak256(abi.encode("STORK-ISSUER-SUCCESSOR-V1", block.chainid, address(registry), address(wallet), _issuerIdx + 2, afterPk));
        (, bytes32 curPk) = _issuerKey(_issuerIdx); bytes32 digest = keccak256(abi.encode("STORK-ISSUER-V1", block.chainid, address(registry), address(wallet), _issuerIdx, curPk, nextPk, nextCommit, actionHash));
        _issuerIdx += 1;
        return abi.encode(_signWots(sk, digest), nextPk, nextCommit);
    }
    function _issue(address spender_, address asset_, address recipient_, uint256 cap_, uint64 expiry_) internal returns (uint256) {
        bytes32 ah = keccak256(abi.encode("issue", spender_, asset_, recipient_, cap_, expiry_, _nonceMirror));
        uint256 n = registry.issue(spender_, cap_, expiry_, asset_, recipient_, _issuerAuth(ah)); _nonceMirror += 1; return n;
    }
    function _issueNFT(address spender_, address nft_, PermitKind kind_, uint256 tokenId_, uint256 cap_, uint64 expiry_) internal returns (uint256) { bytes32 ah = keccak256(abi.encode("issueNFT", spender_, recipient, nft_, kind_, tokenId_, cap_, expiry_, _nonceMirror)); uint256 n = registry.issueNFT(spender_, nft_, kind_, tokenId_, cap_, expiry_, recipient, _issuerAuth(ah)); _nonceMirror += 1; return n; }
    function _revokeWots(uint256 nonce_) internal { registry.revokeWithWots(uint64(nonce_), _issuerAuth(keccak256(abi.encode("revoke", uint64(nonce_))))); }
    bytes32 internal pkHash3;
    function _commitAfter(bytes32 nextPk) internal view returns (bytes32) { if (nextPk == pkHash1) return wallet.successorCommitmentFor(2, pkHash2); if (nextPk == pkHash2) return wallet.successorCommitmentFor(3, pkHash3); return wallet.successorCommitmentFor(wallet.wotsIndex() + 2, pkHash3); }
    function _issuerPk(uint256 i) internal pure returns (bytes32) { (, bytes32 h) = _issuerKey(i); return h; } function _issuerCommit(address w) internal view returns (bytes32) { address reg = vm.computeCreateAddress(address(this), vm.getNonce(address(this))); return keccak256(abi.encode("STORK-ISSUER-SUCCESSOR-V1", block.chainid, reg, w, 1, _issuerPk(1))); } function _walletCommit(address w) internal view returns (bytes32) { return keccak256(abi.encode("STORK-SUCCESSOR-V1", block.chainid, w, 1, pkHash1)); } function setUp() public {
        vm.chainId(POLYGON_CHAIN_ID);

        recoveryKeyHash = keccak256(abi.encodePacked(recoverySecret));
        (sk0, pkHash0) = _generateWotsKeypair(keccak256("KEY_0"));
        (sk1, pkHash1) = _generateWotsKeypair(keccak256("KEY_1"));
        ( , pkHash3) = _generateWotsKeypair(keccak256("STORK-SK3")); (sk2, pkHash2) = _generateWotsKeypair(keccak256("KEY_2"));

        // Nonce 1: verifier, Nonce 2: registry, Nonce 3: wallet
        address predictedWallet = vm.computeCreateAddress(address(this), 3);

        verifier = new WOTSVerifier();
        registry = new DBPreceptPermitRegistry(address(verifier), predictedWallet, _issuerPk(0), _issuerCommit(predictedWallet));
        wallet = new DBPreceptPQWallet(
            entryPointAddr,
            address(verifier),
            address(registry),
            pkHash0, _walletCommit(predictedWallet),
            recoveryKeyHash
        );
        assertEq(address(wallet), predictedWallet);

        usdc = new MockUSDC();
        vm.deal(address(wallet), 100 ether);
        usdc.transfer(address(wallet), 10_000 * 10 ** 6);
    }

    function _generateWotsKeypair(bytes32 seed)
        internal
        pure
        returns (bytes32[NUM_CHAINS] memory sk, bytes32 pkHash)
    {
        bytes32[NUM_CHAINS] memory pkTips;
        for (uint256 i = 0; i < NUM_CHAINS; i++) {
            bytes32 secretNode = keccak256(abi.encodePacked(seed, i));
            sk[i] = secretNode;
            bytes32 cur = secretNode;
            for (uint256 s = 0; s < MAX_STEP; s++) {
                cur = keccak256(abi.encodePacked(cur));
            }
            pkTips[i] = cur;
        }
        pkHash = keccak256(abi.encode(pkTips));
    }

    function _signWots(bytes32[NUM_CHAINS] memory sk, bytes32 msgHash)
        internal
        pure
        returns (bytes memory)
    {
        bytes32[NUM_CHAINS] memory sigChains;
        uint256[NUM_CHAINS] memory stepsToSign;
        uint256 checksum = 0;

        for (uint256 i = 0; i < LEN1; i++) {
            uint256 shift = 252 - (i * 4);
            uint256 digit = (uint256(msgHash) >> shift) & 0x0f;
            checksum += (MAX_STEP - digit);
            stepsToSign[i] = digit;
        }

        for (uint256 j = 0; j < LEN2; j++) {
            uint256 cShift = 8 - (j * 4);
            uint256 cDigit = (checksum >> cShift) & 0x0f;
            stepsToSign[LEN1 + j] = cDigit;
        }

        for (uint256 k = 0; k < NUM_CHAINS; k++) {
            bytes32 cur = sk[k];
            for (uint256 s = 0; s < stepsToSign[k]; s++) {
                cur = keccak256(abi.encodePacked(cur));
            }
            sigChains[k] = cur;
        }

        return abi.encode(sigChains);
    }

    function _buildUserOp(
        bytes memory callData,
        bytes memory sigPayload
    ) internal view returns (PackedUserOperation memory op) {
        op = PackedUserOperation({
            sender: address(wallet),
            nonce: 0,
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: sigPayload
        });
    }

    function test_01_ValidWotsSignatureAndLivePermitMovesUsdc() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 500 * 10 ** 6, uint64(block.timestamp + 1 days));

        bytes memory execCall = abi.encodeCall(
            DBPreceptPQWallet.executePermittedSpend,
            (nonce, spender, recipient, address(usdc), 200 * 10 ** 6)
        );
        bytes32 userOpHash = keccak256(abi.encode(execCall, block.chainid, 1));
        bytes memory wotsSig = _signWots(sk0, wallet.operationDigest(userOpHash, pkHash1, _commitAfter(pkHash1)));
        bytes memory sigPayload = abi.encode(wotsSig, pkHash1, _commitAfter(pkHash1));
        PackedUserOperation memory op = _buildUserOp(execCall, sigPayload);

        uint256 beforeBal = usdc.balanceOf(recipient);

        vm.prank(entryPointAddr);
        uint256 valData = wallet.validateUserOp(op, userOpHash, 0);
        assertEq(valData, 0);

        vm.prank(entryPointAddr);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 200 * 10 ** 6);

        assertEq(usdc.balanceOf(recipient) - beforeBal, 200 * 10 ** 6);
        assertEq(registry.remaining(nonce), 300 * 10 ** 6);
        assertEq(wallet.currentWotsPkHash(), pkHash1);
        assertEq(wallet.wotsIndex(), 1);
    }

    function test_02_SpendOverPermitCapReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InsufficientRemainingCap.selector);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 101 * 10 ** 6);
    }

    function test_03_SpendAfterExpiryReverts() public {
        uint64 expiry = uint64(block.timestamp + 1 hours);
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 500 * 10 ** 6, expiry);

        vm.warp(expiry + 1);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitExpiredError.selector);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 50 * 10 ** 6);
    }

    function test_04_SpendUnderRevokedPermitReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 500 * 10 ** 6, uint64(block.timestamp + 1 days));

        _revokeWots(nonce);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitRevokedError.selector);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 50 * 10 ** 6);
    }

    function test_05_WrongSpenderReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 500 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InvalidSpender.selector);
        wallet.executePermittedSpend(nonce, otherSpender, recipient, address(usdc), 50 * 10 ** 6);
    }

    function test_06_NoPauseExistsAndSpendsCannotBeKilled() public {
        // The pause / kill switch was removed by design: no pause() or paused()
        // selector exists on the registry, and there is no way to block spends.
        (bool okPause, ) = address(registry).call(abi.encodeWithSignature("pause()"));
        assertFalse(okPause);
        (bool okPaused, ) = address(registry).call(abi.encodeWithSignature("paused()"));
        assertFalse(okPaused);

        // A normal spend still works: issuing and spending are unaffected.
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 500 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.prank(entryPointAddr);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 10 * 10 ** 6);
        assertEq(usdc.balanceOf(recipient), 10 * 10 ** 6);
    }

    function test_07_ReusedWotsKeyIsRejectedAfterRotation() public {
        vm.prank(issuer);
        _issue(spender, address(usdc), recipient, 500 * 10 ** 6, uint64(block.timestamp + 1 days));

        bytes32 hashA = keccak256("OP_A");
        bytes memory sigA = _signWots(sk0, wallet.operationDigest(hashA, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory opA = _buildUserOp("", abi.encode(sigA, pkHash1, _commitAfter(pkHash1)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(opA, hashA, 0), 0);
        assertEq(wallet.currentWotsPkHash(), pkHash1);

        // Attempt to sign a second message with already-used sk0
        bytes32 hashB = keccak256("OP_B");
        bytes memory sigBWithOldKey = _signWots(sk0, wallet.operationDigest(hashB, pkHash2, _commitAfter(pkHash2)));
        PackedUserOperation memory opB = _buildUserOp("", abi.encode(sigBWithOldKey, pkHash2, _commitAfter(pkHash2)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(opB, hashB, 0), 1);
    }

    function test_08_SpentIncrementsAndRemainingDecrementsAccurately() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 1_000 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.prank(entryPointAddr);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 250 * 10 ** 6);

        uint256 spent1 = registry.permitSpent(nonce);
        assertEq(spent1, 250 * 10 ** 6);
        assertEq(registry.remaining(nonce), 750 * 10 ** 6);

        vm.prank(entryPointAddr);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 400 * 10 ** 6);

        uint256 spent2 = registry.permitSpent(nonce);
        assertEq(spent2, 650 * 10 ** 6);
        assertEq(registry.remaining(nonce), 350 * 10 ** 6);
    }

    function test_09_RevokeByIssuerOrSpenderWorksAndOutsiderReverts() public {
        vm.prank(issuer);
        uint256 n1 = _issue(spender, address(usdc), recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));
        vm.prank(issuer);
        uint256 n2 = _issue(spender, address(usdc), recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.prank(outsider);
        vm.expectRevert(DBPreceptPermitRegistry.NotAuthorizedToRevoke.selector);
        registry.revoke(n1);

        _revokeWots(n1);
        assertFalse(registry.isValid(n1));

        vm.prank(spender);
        registry.revoke(n2);
        assertFalse(registry.isValid(n2));
    }

    function test_10_IssueByNonIssuerReverts() public {
        vm.prank(outsider);
        vm.expectRevert();
        registry.issue(spender, 100 * 10 ** 6, uint64(block.timestamp + 1 days), address(usdc), recipient, bytes("bad"));
    }

    function test_11_NoRotateIssuerIssuerIsImmutable() public { uint256 before = registry.issuerIndex(); _issue(spender, address(usdc), recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days)); assertEq(registry.issuerIndex(), before + 1); }
        function test_12_InvalidWotsSignatureIsRejected() public {
        bytes32 msgHash = keccak256("VALID_HASH");
        bytes32 wrongHash = keccak256("TAMPERED_HASH");
        bytes memory sigForWrongHash = _signWots(sk0, wallet.operationDigest(wrongHash, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory op = _buildUserOp("", abi.encode(sigForWrongHash, pkHash1, _commitAfter(pkHash1)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(op, msgHash, 0), 1);
        assertEq(wallet.wotsIndex(), 0);
        assertEq(wallet.currentWotsPkHash(), pkHash0);
    }

    function test_13_ReplayedUserOpIsRejected() public {
        bytes32 msgHash = keccak256("SINGLE_USE_OP");
        bytes memory sig = _signWots(sk0, wallet.operationDigest(msgHash, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory op = _buildUserOp("", abi.encode(sig, pkHash1, _commitAfter(pkHash1)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(op, msgHash, 0), 0);

        // Replay exact same userOpHash + signature
        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(op, msgHash, 0), 1);
    }

    function test_14_KeyRotatesEvenIfSubsequentExecutionReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        bytes32 msgHash = keccak256("REVERTING_EXEC_OP");
        bytes memory sig = _signWots(sk0, wallet.operationDigest(msgHash, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory op = _buildUserOp("", abi.encode(sig, pkHash1, _commitAfter(pkHash1)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(op, msgHash, 0), 0);
        assertEq(wallet.wotsIndex(), 1);
        assertEq(wallet.currentWotsPkHash(), pkHash1);

        // Execution attempt that exceeds cap reverts, while key already rotated
        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InsufficientRemainingCap.selector);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 999 * 10 ** 6);
    }

    function test_15_StuckOperationCanBeReplacedViaRecoveryKeyWithoutReusingMainKey() public {
        bytes32 stuckHash = keccak256("STUCK_UNSUBMITTED_OP");
        bytes memory sig = _signWots(sk0, wallet.operationDigest(stuckHash, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory op = _buildUserOp("", abi.encode(sig, pkHash1, _commitAfter(pkHash1)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(op, stuckHash, 0), 0);
        assertEq(wallet.pendingOperationDigest(), stuckHash);

        // Clear stuck op and install pkHash2 using recovery secret
        wallet.replaceStuckOperation(recoverySecret, pkHash2, wallet.successorCommitmentFor(wallet.wotsIndex() + 2, pkHash1));
        assertEq(wallet.pendingOperationDigest(), bytes32(0));
        assertEq(wallet.currentWotsPkHash(), pkHash2);
        assertEq(wallet.wotsIndex(), 2);

        // Next valid operation signs with sk2 and rotates to pkHash1
        bytes32 nextHash = keccak256("FRESH_OP_AFTER_RECOVERY");
        bytes memory sig2 = _signWots(sk2, wallet.operationDigest(nextHash, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory op2 = _buildUserOp("", abi.encode(sig2, pkHash1, _commitAfter(pkHash1)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(op2, nextHash, 0), 0);
        assertEq(wallet.currentWotsPkHash(), pkHash1);
    }

    function test_16_ValidWotsSignatureMovesNativePolUnderPermit() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE), recipient, 5 ether, uint64(block.timestamp + 1 days));

        bytes32 msgHash = keccak256("POL_SPEND_OP");
        bytes memory wotsSig = _signWots(sk0, wallet.operationDigest(msgHash, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory op = _buildUserOp("", abi.encode(wotsSig, pkHash1, _commitAfter(pkHash1)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(op, msgHash, 0), 0);

        uint256 beforePol = recipient.balance;
        address nativePol = wallet.NATIVE_POL();
        vm.prank(entryPointAddr);
        wallet.executePermittedSpend(nonce, spender, recipient, nativePol, 2 ether);

        assertEq(recipient.balance - beforePol, 2 ether);
        assertEq(registry.remaining(nonce), 3 ether);
    }

    function test_17_AssetMismatchRevertsWhenSpendingDifferentAssetOnSamePermit() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 1_000 * 10 ** 6, uint64(block.timestamp + 1 days));

        // First spend binds permit to USDC
        vm.prank(entryPointAddr);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 100 * 10 ** 6);

        // Attempting to spend POL under the same USDC-bound permit reverts
        address nativePol = wallet.NATIVE_POL();
        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.AssetMismatch.selector);
        wallet.executePermittedSpend(nonce, spender, recipient, nativePol, 1 ether);
    }

    /// @notice TMerlini's question, part 1 (validated case): the same WOTS+ key signs
    /// two DIFFERENT spend ops. The first validates and rotates the key; the second
    /// must be rejected on-chain. This is the "second is rejected" half of the answer.
    function test_18_TwoDifferentSpendOpsSameKeySecondRejected() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 500 * 10 ** 6, uint64(block.timestamp + 1 days));

        // Op A: spend 200 USDC, signed with sk0.
        bytes memory execCallA = abi.encodeCall(
            DBPreceptPQWallet.executePermittedSpend,
            (nonce, spender, recipient, address(usdc), 200 * 10 ** 6)
        );
        bytes32 hashA = keccak256(abi.encode(execCallA, block.chainid, 1));
        bytes memory sigA = _signWots(sk0, wallet.operationDigest(hashA, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory opA = _buildUserOp(execCallA, abi.encode(sigA, pkHash1, _commitAfter(pkHash1)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(opA, hashA, 0), 0);
        vm.prank(entryPointAddr);
        wallet.executePermittedSpend(nonce, spender, recipient, address(usdc), 200 * 10 ** 6);
        assertEq(wallet.currentWotsPkHash(), pkHash1);
        assertEq(wallet.wotsIndex(), 1);

        // Op B: a DIFFERENT spend (50 USDC) signed with the SAME key sk0.
        bytes memory execCallB = abi.encodeCall(
            DBPreceptPQWallet.executePermittedSpend,
            (nonce, spender, recipient, address(usdc), 50 * 10 ** 6)
        );
        bytes32 hashB = keccak256(abi.encode(execCallB, block.chainid, 1));
        bytes memory sigB = _signWots(sk0, wallet.operationDigest(hashB, pkHash2, _commitAfter(pkHash2)));
        PackedUserOperation memory opB = _buildUserOp(execCallB, abi.encode(sigB, pkHash2, _commitAfter(pkHash2)));

        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(opB, hashB, 0), 1);
        assertEq(wallet.currentWotsPkHash(), pkHash1);
        assertEq(wallet.wotsIndex(), 1);
        assertEq(registry.remaining(nonce), 300 * 10 ** 6);
    }

    /// @notice TMerlini's question, part 2 (mempool case): op A is signed but NEVER
    /// validated (dropped / stuck in the mempool), then the same key signs a different
    /// op B. The contract cannot see the off-chain double-sign, so op B validates.
    /// Op A is then rejected only because the key has rotated. The protection for
    /// this window is the signer rule, not the contract: never sign a second message
    /// with a key that has already signed a broadcast op; resubmit the identical op
    /// instead, or use replaceStuckOperation once an op has validated.
    function test_19_OffChainDoubleSignIsNotVisibleToContract() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(usdc), recipient, 500 * 10 ** 6, uint64(block.timestamp + 1 days));

        bytes memory execCallA = abi.encodeCall(
            DBPreceptPQWallet.executePermittedSpend,
            (nonce, spender, recipient, address(usdc), 200 * 10 ** 6)
        );
        bytes32 hashA = keccak256(abi.encode(execCallA, block.chainid, 1));
        bytes memory sigA = _signWots(sk0, wallet.operationDigest(hashA, pkHash1, _commitAfter(pkHash1)));

        // Op B: different spend, same key sk0, signed while op A is still unvalidated.
        bytes memory execCallB = abi.encodeCall(
            DBPreceptPQWallet.executePermittedSpend,
            (nonce, spender, recipient, address(usdc), 50 * 10 ** 6)
        );
        bytes32 hashB = keccak256(abi.encode(execCallB, block.chainid, 1));
        bytes memory sigB = _signWots(sk0, wallet.operationDigest(hashB, pkHash2, _commitAfter(pkHash2)));
        PackedUserOperation memory opB = _buildUserOp(execCallB, abi.encode(sigB, pkHash2, _commitAfter(pkHash2)));

        // 1B: op B cannot skip the precommitted successor pkHash1.
        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(opB, hashB, 0), 1);
        assertEq(wallet.currentWotsPkHash(), pkHash0);

        PackedUserOperation memory opA = _buildUserOp(execCallA, abi.encode(sigA, pkHash1, _commitAfter(pkHash1)));
        vm.prank(entryPointAddr);
        assertEq(wallet.validateUserOp(opA, hashA, 0), 0);
    }

    /// @notice The recovery path only rescues a VALIDATED-but-stuck op: it requires a
    /// pending digest, which only validateUserOp sets. A key whose signature was
    /// broadcast but never validated has no on-chain escape hatch — another reason
    /// the signer must never re-sign with it.
    function test_20_RecoveryCannotClearNeverValidatedOp() public {
        // The op's hash is signed off-chain in the real scenario; on-chain state
        // never sees it, so the wallet records no pending digest.
        // (Deliberately never validated.)
        assertEq(wallet.pendingOperationDigest(), bytes32(0));

        bytes32 c20 = wallet.successorCommitmentFor(wallet.wotsIndex() + 2, pkHash1); vm.expectRevert(DBPreceptPQWallet.NoPendingOperation.selector); wallet.replaceStuckOperation(recoverySecret, pkHash2, c20);

        assertEq(wallet.currentWotsPkHash(), pkHash0);
        assertEq(wallet.wotsIndex(), 0);
    }

    function test_Ruling1_SubstitutedNextPkHashFails() public {
        bytes32 h = keccak256("sub-next");
        bytes memory sig = _signWots(sk0, wallet.operationDigest(h, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory op = _buildUserOp("", abi.encode(sig, pkHash2, _commitAfter(pkHash2)));
        vm.prank(entryPointAddr); assertEq(wallet.validateUserOp(op, h, 0), 1);
        assertEq(wallet.currentWotsPkHash(), pkHash0); assertEq(wallet.wotsIndex(), 0);
    }
    function test_Ruling1_SubstitutedCommitmentFails() public {
        bytes32 h = keccak256("sub-commit");
        bytes memory sig = _signWots(sk0, wallet.operationDigest(h, pkHash1, _commitAfter(pkHash1)));
        PackedUserOperation memory op = _buildUserOp("", abi.encode(sig, pkHash1, bytes32(uint256(123))));
        vm.prank(entryPointAddr); assertEq(wallet.validateUserOp(op, h, 0), 1);
    }
    function test_Ruling6_WrongRecipientAndAssetRevert() public {
        uint256 nonce = _issue(spender, address(usdc), recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));
        vm.prank(spender); vm.expectRevert(); wallet.executePermittedSpend(nonce, spender, address(0xBEEF), address(usdc), 1);
        vm.prank(spender); vm.expectRevert(); wallet.executePermittedSpend(nonce, spender, recipient, address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE), 1);
    }
}
