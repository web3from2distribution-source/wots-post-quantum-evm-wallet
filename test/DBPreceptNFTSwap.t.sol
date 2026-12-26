// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {ERC1155} from "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {WOTSVerifier} from "../src/WOTSVerifier.sol";
import {DBPreceptPermitRegistry, PermitKind} from "../src/DBPreceptPermitRegistry.sol";
import {DBPreceptPQWallet} from "../src/DBPreceptPQWallet.sol";

// Mock USDC with a public mint. Its runtime code is etched at the REAL
// Polygon USDC address in setUp, so the wallet's hardcoded USDC constant
// points at live (mock) token code in tests.
contract MockUSDC2 is ERC20 {
    constructor() ERC20("USD Coin", "USDC") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract MockNFT721 is ERC721 {
    constructor() ERC721("MockNFT721", "MN721") {}

    function mint(address to, uint256 tokenId) external {
        _mint(to, tokenId);
    }
}

contract MockNFT1155 is ERC1155 {
    constructor() ERC1155("") {}

    function mint(address to, uint256 id, uint256 amount) external {
        _mint(to, id, amount, "");
    }
}

// Mock CCTP V2 TokenMessenger. Its runtime code is etched at the REAL
// TokenMessengerV2 address in setUp, so the wallet's hardcoded bridge
// constant points at live (mock) bridge code in tests. It pulls the burn
// token from the caller (simulating the burn) and records the call.
contract MockCCTP {
    event DepositForBurnCalled(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        address burnToken
    );

    uint256 public lastAmount;
    uint32 public lastDomain;
    bytes32 public lastRecipient;
    address public lastBurnToken;
    uint64 public callCount;

    function depositForBurn(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        address burnToken,
        bytes32 /*destinationCaller*/,
        uint256 /*maxFee*/,
        uint32 /*minFinalityThreshold*/
    ) external returns (uint64) {
        IERC20(burnToken).transferFrom(msg.sender, address(this), amount);
        lastAmount = amount;
        lastDomain = destinationDomain;
        lastRecipient = mintRecipient;
        lastBurnToken = burnToken;
        callCount += 1;
        emit DepositForBurnCalled(amount, destinationDomain, mintRecipient, burnToken);
        return 1;
    }
}

contract DBPreceptNFTSwapTest is Test {
    uint256 internal constant POLYGON_CHAIN_ID = 137;

    // Real mainnet addresses the wallet hardcodes (etched with mock code in tests).
    address internal constant USDC_REAL = 0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359;
    address internal constant CCTP_V2 = 0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d;

    // CCTP domain ids: Ethereum 0, Base 6, Arbitrum 3.
    uint32 internal constant DOMAIN_BASE = 6;
    uint32 internal constant DOMAIN_ETH = 0;

    WOTSVerifier internal verifier;
    DBPreceptPermitRegistry internal registry;
    DBPreceptPQWallet internal wallet;
    MockNFT721 internal nft721;
    MockNFT1155 internal nft1155;

    address internal entryPointAddr = address(0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108);
    address internal issuer = address(0x1001);
    address internal spender = address(0x2001);
    address internal otherSpender = address(0x2002);
    address internal recipient = address(0x3001);

    bytes32 internal recoverySecret = keccak256("DBPRECEPT-RECOVERY-SECRET-01");
    bytes32 internal recoveryKeyHash;
    bytes32 internal pkHash0 = keccak256("KEY_0");

    uint256 internal _issuerIdx; uint256 internal _nonceMirror = 1;
    uint256 internal constant NUM_CHAINS = 67; function _issuerKey(uint256 i) internal pure returns (bytes32[NUM_CHAINS] memory sk, bytes32 pkHash) { return _generateWotsKeypair(keccak256(abi.encodePacked("STORK-ISSUER-TEST-", i))); }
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
    function _issuerPk(uint256 i) internal pure returns (bytes32) { (, bytes32 h) = _issuerKey(i); return h; } function _issuerCommit(address w) internal view returns (bytes32) { address reg = vm.computeCreateAddress(address(this), vm.getNonce(address(this))); return keccak256(abi.encode("STORK-ISSUER-SUCCESSOR-V1", block.chainid, reg, w, 1, _issuerPk(1))); } function _walletCommit(address w) internal view returns (bytes32) { return keccak256(abi.encode("STORK-SUCCESSOR-V1", block.chainid, w, 1, _issuerPk(99))); }     uint256 internal constant MAX_STEP = 15; uint256 internal constant LEN1 = 64; uint256 internal constant LEN2 = 3; function _generateWotsKeypair(bytes32 seed)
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

    function setUp() public {
        vm.chainId(POLYGON_CHAIN_ID);

        recoveryKeyHash = keccak256(abi.encodePacked(recoverySecret));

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

        // Etch mock USDC at the real Polygon USDC address and fund the wallet.
        MockUSDC2 usdcImpl = new MockUSDC2();
        vm.etch(USDC_REAL, address(usdcImpl).code);
        MockUSDC2(USDC_REAL).mint(address(wallet), 10_000 * 10 ** 6);

        // Etch mock CCTP V2 at the real TokenMessengerV2 address.
        MockCCTP cctpImpl = new MockCCTP();
        vm.etch(CCTP_V2, address(cctpImpl).code);

        // NFTs owned by the wallet.
        nft721 = new MockNFT721();
        nft721.mint(address(wallet), 1);
        nft721.mint(address(wallet), 2);
        nft1155 = new MockNFT1155();
        nft1155.mint(address(wallet), 5, 100);

        vm.deal(address(wallet), 100 ether);
    }

    function _bytes32Addr(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    // ------------------------------------------------------------------
    // NFT send — happy paths
    // ------------------------------------------------------------------

    function test_NFT721SendUnderValidPermit() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 1, 1, uint64(block.timestamp + 1 days)
        );

        vm.prank(entryPointAddr);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft721), 1, 1, PermitKind.ERC721
        );

        assertEq(nft721.ownerOf(1), recipient);
        assertEq(registry.remaining(nonce), 0);
        assertFalse(registry.isValid(nonce));
    }

    function test_NFT1155SendUnderValidPermit() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft1155), PermitKind.ERC1155, 5, 100, uint64(block.timestamp + 1 days)
        );

        vm.prank(entryPointAddr);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft1155), 5, 30, PermitKind.ERC1155
        );

        assertEq(nft1155.balanceOf(recipient, 5), 30);
        assertEq(nft1155.balanceOf(address(wallet), 5), 70);
        assertEq(registry.remaining(nonce), 70);
        assertTrue(registry.isValid(nonce));
    }

    function test_NFT1155SendRestOfCapThenPermitExhausted() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft1155), PermitKind.ERC1155, 5, 100, uint64(block.timestamp + 1 days)
        );

        vm.prank(entryPointAddr);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft1155), 5, 30, PermitKind.ERC1155
        );
        vm.prank(entryPointAddr);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft1155), 5, 70, PermitKind.ERC1155
        );

        assertEq(nft1155.balanceOf(recipient, 5), 100);
        assertEq(registry.remaining(nonce), 0);
        assertFalse(registry.isValid(nonce));
    }

    // ------------------------------------------------------------------
    // NFT send — rejections
    // ------------------------------------------------------------------

    function test_NFTSendWithoutPermitReverts() public {
        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitNotFound.selector);
        wallet.executePermittedNFTSend(
            999, spender, recipient, address(nft721), 1, 1, PermitKind.ERC721
        );
    }

    function test_NFTSendWrongTokenIdReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 1, 1, uint64(block.timestamp + 1 days)
        );

        // Permit is for tokenId 1; attempting tokenId 2 must fail.
        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.TokenIdMismatch.selector);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft721), 2, 1, PermitKind.ERC721
        );

        // Token 1 is still owned by the wallet; nothing moved.
        assertEq(nft721.ownerOf(1), address(wallet));
    }

    function test_NFTSendExpiredPermitReverts() public {
        uint64 expiry = uint64(block.timestamp + 1 hours);
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 1, 1, expiry
        );

        vm.warp(expiry + 1);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitExpiredError.selector);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft721), 1, 1, PermitKind.ERC721
        );
        assertEq(nft721.ownerOf(1), address(wallet));
    }

    function test_NFTSendWrongKindReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 1, 1, uint64(block.timestamp + 1 days)
        );

        // Permit is ERC721; attempting to spend it as ERC1155 must fail.
        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InvalidPermitKind.selector);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft721), 1, 1, PermitKind.ERC1155
        );
    }

    function test_NFTSendWrongSpenderReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 1, 1, uint64(block.timestamp + 1 days)
        );

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InvalidSpender.selector);
        wallet.executePermittedNFTSend(
            nonce, otherSpender, recipient, address(nft721), 1, 1, PermitKind.ERC721
        );
    }

    function test_NFTSendRevokedPermitReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 1, 1, uint64(block.timestamp + 1 days)
        );

        _revokeWots(nonce);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitRevokedError.selector);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft721), 1, 1, PermitKind.ERC721
        );
    }

    function test_NFTSendOverCapReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft1155), PermitKind.ERC1155, 5, 10, uint64(block.timestamp + 1 days)
        );

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InsufficientRemainingCap.selector);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft1155), 5, 11, PermitKind.ERC1155
        );
    }

    function test_NFTSendWrongCollectionReverts() public {
        // Permit pins the collection at issuance: a permit for nft721 cannot
        // move a token from nft1155 even if the tokenId matches.
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 5, 1, uint64(block.timestamp + 1 days)
        );

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.AssetMismatch.selector);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft1155), 5, 1, PermitKind.ERC721
        );
    }

    function test_IssueNFTWithFungibleKindReverts() public {
        vm.prank(issuer);
        vm.expectRevert(DBPreceptPermitRegistry.InvalidPermitKind.selector);
        _issueNFT(
            spender, address(nft721), PermitKind.Fungible, 1, 1, uint64(block.timestamp + 1 days)
        );
    }

    function test_IssueNFT721WithCapNotOneReverts() public {
        vm.prank(issuer);
        vm.expectRevert(DBPreceptPermitRegistry.InvalidCapForERC721.selector);
        _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 1, 2, uint64(block.timestamp + 1 days)
        );
    }

    // ------------------------------------------------------------------
    // NFT receive
    // ------------------------------------------------------------------

    function test_WalletReceivesERC721ViaSafeTransfer() public {
        MockNFT721 other = new MockNFT721();
        other.mint(address(this), 99);
        other.safeTransferFrom(address(this), address(wallet), 99);
        assertEq(nft721.ownerOf(1), address(wallet)); // pre-existing still there
        assertEq(other.ownerOf(99), address(wallet));
    }

    function test_WalletReceivesERC1155ViaSafeTransfer() public {
        // Mint to a plain EOA (no acceptance check on mint), then the EOA
        // sends it to the wallet via safeTransferFrom — exercising the
        // wallet's onERC1155Received.
        address holder = address(0x5001);
        MockNFT1155 other = new MockNFT1155();
        other.mint(holder, 7, 50);
        vm.prank(holder);
        other.safeTransferFrom(holder, address(wallet), 7, 50, "");
        assertEq(other.balanceOf(address(wallet), 7), 50);
    }

    // ------------------------------------------------------------------
    // Cross-chain swap — happy path
    // ------------------------------------------------------------------

    function test_SwapUnderValidPermit() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, USDC_REAL, recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        bytes32 destRecipient = _bytes32Addr(recipient);
        uint256 walletBefore = IERC20(USDC_REAL).balanceOf(address(wallet));

        vm.prank(entryPointAddr);
        wallet.executePermittedSwap(nonce, spender, DOMAIN_BASE, destRecipient, 40 * 10 ** 6);

        // USDC left the wallet (burned by the mock bridge).
        assertEq(IERC20(USDC_REAL).balanceOf(address(wallet)), walletBefore - 40 * 10 ** 6);
        // The bridge holds it (simulating the burn for the destination mint).
        assertEq(IERC20(USDC_REAL).balanceOf(CCTP_V2), 40 * 10 ** 6);
        // Permit consumed.
        assertEq(registry.remaining(nonce), 60 * 10 ** 6);

        // The bridge was called with exactly the right parameters.
        MockCCTP cctp = MockCCTP(CCTP_V2);
        assertEq(cctp.callCount(), 1);
        assertEq(cctp.lastAmount(), 40 * 10 ** 6);
        assertEq(cctp.lastDomain(), DOMAIN_BASE);
        assertEq(cctp.lastRecipient(), destRecipient);
        assertEq(cctp.lastBurnToken(), USDC_REAL);

        // No custody: the wallet received nothing back on any chain.
        // (The wallet holds only the remaining USDC; nothing was credited to it.)
        assertEq(IERC20(USDC_REAL).balanceOf(address(wallet)), walletBefore - 40 * 10 ** 6);
    }

    function test_SwapRestOfCapThenPermitExhausted() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, USDC_REAL, recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        bytes32 destRecipient = _bytes32Addr(recipient);

        vm.prank(entryPointAddr);
        wallet.executePermittedSwap(nonce, spender, DOMAIN_BASE, destRecipient, 40 * 10 ** 6);
        vm.prank(entryPointAddr);
        wallet.executePermittedSwap(nonce, spender, DOMAIN_ETH, destRecipient, 60 * 10 ** 6);

        assertEq(registry.remaining(nonce), 0);
        assertFalse(registry.isValid(nonce));
        assertEq(MockCCTP(CCTP_V2).callCount(), 2);
    }

    // ------------------------------------------------------------------
    // Cross-chain swap — rejections
    // ------------------------------------------------------------------

    function test_SwapWithoutPermitReverts() public {
        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitNotFound.selector);
        wallet.executePermittedSwap(999, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 * 10 ** 6);
    }

    function test_SwapExpiredPermitReverts() public {
        uint64 expiry = uint64(block.timestamp + 1 hours);
        vm.prank(issuer);
        uint256 nonce = _issue(spender, USDC_REAL, recipient, 100 * 10 ** 6, expiry);

        vm.warp(expiry + 1);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitExpiredError.selector);
        wallet.executePermittedSwap(nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 * 10 ** 6);
    }

    function test_SwapWrongSpenderReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, USDC_REAL, recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InvalidSpender.selector);
        wallet.executePermittedSwap(nonce, otherSpender, DOMAIN_BASE, _bytes32Addr(recipient), 10 * 10 ** 6);
    }

    function test_SwapWithNFTPermitReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 1, 1, uint64(block.timestamp + 1 days)
        );

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InvalidPermitKind.selector);
        wallet.executePermittedSwap(nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 * 10 ** 6);
    }

    function test_SwapWithPolBoundPermitReverts() public {
        // Bind a fungible permit to POL first (a normal POL spend), then the
        // same permit cannot be used for a USDC swap.
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE), recipient, 5 ether, uint64(block.timestamp + 1 days));

        address nativePol = wallet.NATIVE_POL();
        vm.prank(entryPointAddr);
        wallet.executePermittedSpend(nonce, spender, recipient, nativePol, 1 ether);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.AssetMismatch.selector);
        wallet.executePermittedSwap(nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 * 10 ** 6);
    }

    function test_SwapOverCapReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, USDC_REAL, recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InsufficientRemainingCap.selector);
        wallet.executePermittedSwap(nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 101 * 10 ** 6);
    }

    function test_SwapWithZeroRecipientReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, USDC_REAL, recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.ZeroAddress.selector);
        wallet.executePermittedSwap(nonce, spender, DOMAIN_BASE, bytes32(0), 10 * 10 ** 6);
    }

    // ------------------------------------------------------------------
    // No arbitrary calls: the new functions are EntryPoint / registry gated
    // ------------------------------------------------------------------

    function test_NFTSendDirectCallReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issueNFT(
            spender, address(nft721), PermitKind.ERC721, 1, 1, uint64(block.timestamp + 1 days)
        );

        // Anyone other than the EntryPoint cannot trigger an NFT send.
        vm.expectRevert(DBPreceptPQWallet.OnlyEntryPoint.selector);
        wallet.executePermittedNFTSend(
            nonce, spender, recipient, address(nft721), 1, 1, PermitKind.ERC721
        );
    }

    function test_SwapDirectCallReverts() public {
        vm.prank(issuer);
        uint256 nonce = _issue(spender, USDC_REAL, recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.expectRevert(DBPreceptPQWallet.OnlyEntryPoint.selector);
        wallet.executePermittedSwap(nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 * 10 ** 6);
    }

    function test_NFTTransferCallbackDirectCallReverts() public {
        vm.expectRevert(DBPreceptPQWallet.OnlyPermitRegistry.selector);
        wallet.executePermittedNFTTransfer(
            address(nft721), recipient, 1, 1, PermitKind.ERC721
        );
    }

    function test_SwapTransferCallbackDirectCallReverts() public {
        vm.expectRevert(DBPreceptPQWallet.OnlyPermitRegistry.selector);
        wallet.executePermittedSwapTransfer(DOMAIN_BASE, _bytes32Addr(recipient), 10 * 10 ** 6);
    }
}
