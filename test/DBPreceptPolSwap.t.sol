// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {WOTSVerifier} from "../src/WOTSVerifier.sol";
import {DBPreceptPermitRegistry, PermitKind} from "../src/DBPreceptPermitRegistry.sol";
import {DBPreceptPQWallet} from "../src/DBPreceptPQWallet.sol";

// Minimal ERC721 used only to mint an NFT permit for the kind-rejection test.
contract MockNFT721Pol is ERC721 {
    constructor() ERC721("MockNFT721Pol", "MN721P") {}

    function mint(address to, uint256 tokenId) external {
        _mint(to, tokenId);
    }
}

// Mock USDC with a public mint. Its runtime code is etched at the REAL
// Polygon USDC address in setUp, so the wallet's hardcoded USDC constant
// points at live (mock) token code in tests.
contract MockUSDC3 is ERC20 {
    constructor() ERC20("USD Coin", "USDC") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

// Mock QuickSwap V2 Router. Its runtime code is etched at the REAL router
// address in setUp, so the wallet's hardcoded router constant points at live
// (mock) router code in tests. It swaps native POL for USDC at a fixed,
// settable rate and enforces amountOutMin + deadline like the real router.
contract MockQuickSwapV2Router {
    address public constant USDC = 0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359;
    address public constant WPOL = 0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270;

    // USDC (6 decimals) per 1 POL. Default 500_000 = 0.5 USDC per POL.
    uint256 public usdcPerPolE6 = 500_000;

    uint256 public lastPolIn;
    uint256 public lastMinOut;
    address public lastTo;
    uint256 public callCount;

    function setRate(uint256 _usdcPerPolE6) external {
        usdcPerPolE6 = _usdcPerPolE6;
    }

    function swapExactETHForTokens(
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external payable returns (uint256[] memory amounts) {
        require(deadline >= block.timestamp, "EXPIRED");
        require(msg.value > 0, "ZERO_INPUT");
        require(path.length == 2, "INVALID_PATH");
        require(path[0] == WPOL, "INVALID_PATH");
        require(path[1] == USDC, "INVALID_PATH");
        uint256 usdcOut = (msg.value * usdcPerPolE6) / 1e18;
        require(usdcOut >= amountOutMin, "INSUFFICIENT_OUTPUT_AMOUNT");
        IERC20(USDC).transfer(to, usdcOut);
        lastPolIn = msg.value;
        lastMinOut = amountOutMin;
        lastTo = to;
        callCount += 1;
        amounts = new uint256[](2);
        amounts[0] = msg.value;
        amounts[1] = usdcOut;
        return amounts;
    }
}

// Mock CCTP V2 TokenMessenger. Its runtime code is etched at the REAL
// TokenMessengerV2 address in setUp, so the wallet's hardcoded bridge
// constant points at live (mock) bridge code in tests. It pulls the burn
// token from the caller (simulating the burn) and records the call.
contract MockCCTP3 {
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
        return 1;
    }
}

contract DBPreceptPolSwapTest is Test {
    uint256 internal constant POLYGON_CHAIN_ID = 137;

    // Real mainnet addresses the wallet hardcodes (etched with mock code in tests).
    address internal constant USDC_REAL = 0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359;
    address internal constant CCTP_V2 = 0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d;
    address internal constant QUICKSWAP_V2_ROUTER =
        0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff;

    // CCTP domain ids: Ethereum 0, Base 6, Arbitrum 3.
    uint32 internal constant DOMAIN_BASE = 6;
    uint32 internal constant DOMAIN_ETH = 0;

    // Mock rate: 1 POL = 0.5 USDC, so 10 POL -> 5 USDC (5_000_000).
    uint256 internal constant USDC_PER_10_POL = 5_000_000;

    WOTSVerifier internal verifier;
    DBPreceptPermitRegistry internal registry;
    DBPreceptPQWallet internal wallet;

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
        MockUSDC3 usdcImpl = new MockUSDC3();
        vm.etch(USDC_REAL, address(usdcImpl).code);
        MockUSDC3(USDC_REAL).mint(address(wallet), 10_000 * 10 ** 6);

        // Etch mock CCTP V2 at the real TokenMessengerV2 address.
        MockCCTP3 cctpImpl = new MockCCTP3();
        vm.etch(CCTP_V2, address(cctpImpl).code);

        // Etch mock QuickSwap V2 Router at the real router address and fund
        // it with USDC so it can pay out swaps.
        MockQuickSwapV2Router routerImpl = new MockQuickSwapV2Router();
        vm.etch(QUICKSWAP_V2_ROUTER, address(routerImpl).code);
        MockUSDC3(USDC_REAL).mint(QUICKSWAP_V2_ROUTER, 1_000_000 * 10 ** 6);
        // NOTE: etch copies code, not storage — the etched router's rate
        // starts at 0, so set it explicitly (0.5 USDC per POL).
        MockQuickSwapV2Router(QUICKSWAP_V2_ROUTER).setRate(500_000);

        vm.deal(address(wallet), 100 ether);
    }

    function _bytes32Addr(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _polPermit(uint256 capPol) internal returns (uint256 nonce) {
        vm.prank(issuer);
        nonce = _issue(spender, address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE), recipient, capPol, uint64(block.timestamp + 1 days));
    }

    // ------------------------------------------------------------------
    // Standalone POL -> USDC leg — happy paths
    // ------------------------------------------------------------------

    function test_PolToUsdcSwapUnderValidPermit() public {
        uint256 nonce = _polPermit(10 ether);
        uint256 polBefore = address(wallet).balance;
        uint256 usdcBefore = IERC20(USDC_REAL).balanceOf(address(wallet));

        vm.prank(entryPointAddr);
        wallet.executePermittedPolToUsdcSwap(nonce, spender, 10 ether, 4_000_000);

        // 10 POL left the wallet; 5 USDC arrived.
        assertEq(address(wallet).balance, polBefore - 10 ether);
        assertEq(IERC20(USDC_REAL).balanceOf(address(wallet)), usdcBefore + USDC_PER_10_POL);
        assertEq(registry.remaining(nonce), 0);
        assertFalse(registry.isValid(nonce));

        // The router was called with exactly the right parameters.
        MockQuickSwapV2Router router = MockQuickSwapV2Router(QUICKSWAP_V2_ROUTER);
        assertEq(router.callCount(), 1);
        assertEq(router.lastPolIn(), 10 ether);
        assertEq(router.lastMinOut(), 4_000_000);
        assertEq(router.lastTo(), address(wallet));
    }

    function test_PolToUsdcSwapPartialCap() public {
        uint256 nonce = _polPermit(10 ether);

        vm.prank(entryPointAddr);
        wallet.executePermittedPolToUsdcSwap(nonce, spender, 4 ether, 1_500_000);
        assertEq(IERC20(USDC_REAL).balanceOf(address(wallet)), 10_000 * 10 ** 6 + 2_000_000);
        assertEq(registry.remaining(nonce), 6 ether);
        assertTrue(registry.isValid(nonce));

        vm.prank(entryPointAddr);
        wallet.executePermittedPolToUsdcSwap(nonce, spender, 6 ether, 2_500_000);
        assertEq(IERC20(USDC_REAL).balanceOf(address(wallet)), 10_000 * 10 ** 6 + 5_000_000);
        assertEq(registry.remaining(nonce), 0);
        assertFalse(registry.isValid(nonce));
        assertEq(MockQuickSwapV2Router(QUICKSWAP_V2_ROUTER).callCount(), 2);
    }

    // ------------------------------------------------------------------
    // Combined POL -> USDC -> destination — happy path
    // ------------------------------------------------------------------

    function test_PolSwapCombinedUnderValidPermit() public {
        uint256 nonce = _polPermit(10 ether);
        bytes32 destRecipient = _bytes32Addr(recipient);
        uint256 polBefore = address(wallet).balance;
        uint256 usdcBefore = IERC20(USDC_REAL).balanceOf(address(wallet));

        vm.prank(entryPointAddr);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, destRecipient, 10 ether, 4_000_000
        );

        // POL left the wallet; USDC is net unchanged (received then burned).
        assertEq(address(wallet).balance, polBefore - 10 ether);
        assertEq(IERC20(USDC_REAL).balanceOf(address(wallet)), usdcBefore);
        assertEq(registry.remaining(nonce), 0);
        assertFalse(registry.isValid(nonce));

        // The DEX leg ran once with the right parameters.
        MockQuickSwapV2Router router = MockQuickSwapV2Router(QUICKSWAP_V2_ROUTER);
        assertEq(router.callCount(), 1);
        assertEq(router.lastPolIn(), 10 ether);

        // The CCTP leg burned exactly the USDC the swap produced, to the
        // specified recipient on the specified domain.
        MockCCTP3 cctp = MockCCTP3(CCTP_V2);
        assertEq(cctp.callCount(), 1);
        assertEq(cctp.lastAmount(), USDC_PER_10_POL);
        assertEq(cctp.lastDomain(), DOMAIN_BASE);
        assertEq(cctp.lastRecipient(), destRecipient);
        assertEq(cctp.lastBurnToken(), USDC_REAL);
        assertEq(IERC20(USDC_REAL).balanceOf(CCTP_V2), USDC_PER_10_POL);

        // No custody: the wallet received nothing back on any chain.
        assertEq(IERC20(USDC_REAL).balanceOf(address(wallet)), usdcBefore);
    }

    function test_PolSwapCombinedRestOfCapThenPermitExhausted() public {
        uint256 nonce = _polPermit(10 ether);
        bytes32 destRecipient = _bytes32Addr(recipient);

        vm.prank(entryPointAddr);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, destRecipient, 4 ether, 1_500_000
        );
        vm.prank(entryPointAddr);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_ETH, destRecipient, 6 ether, 2_500_000
        );

        assertEq(registry.remaining(nonce), 0);
        assertFalse(registry.isValid(nonce));
        assertEq(MockQuickSwapV2Router(QUICKSWAP_V2_ROUTER).callCount(), 2);
        assertEq(MockCCTP3(CCTP_V2).callCount(), 2);
    }

    // ------------------------------------------------------------------
    // Manual two-leg flow: standalone swap, then a USDC CCTP swap
    // ------------------------------------------------------------------

    function test_ManualTwoLegFlow() public {
        // Leg 1: POL -> USDC, USDC stays in the wallet.
        uint256 polNonce = _polPermit(10 ether);
        vm.prank(entryPointAddr);
        wallet.executePermittedPolToUsdcSwap(polNonce, spender, 10 ether, 4_000_000);
        assertEq(
            IERC20(USDC_REAL).balanceOf(address(wallet)),
            10_000 * 10 ** 6 + USDC_PER_10_POL
        );

        // Leg 2: spend the received USDC through the existing CCTP swap.
        vm.prank(issuer);
        uint256 usdcNonce = _issue(
            spender, USDC_REAL, recipient, USDC_PER_10_POL, uint64(block.timestamp + 1 days)
        );
        bytes32 destRecipient = _bytes32Addr(recipient);
        vm.prank(entryPointAddr);
        wallet.executePermittedSwap(
            usdcNonce, spender, DOMAIN_ETH, destRecipient, USDC_PER_10_POL
        );

        assertEq(MockCCTP3(CCTP_V2).callCount(), 1);
        assertEq(MockCCTP3(CCTP_V2).lastAmount(), USDC_PER_10_POL);
        assertEq(MockCCTP3(CCTP_V2).lastDomain(), DOMAIN_ETH);
        assertEq(IERC20(USDC_REAL).balanceOf(address(wallet)), 10_000 * 10 ** 6);
    }

    // ------------------------------------------------------------------
    // Slippage — minOut not met reverts and consumes nothing
    // ------------------------------------------------------------------

    function test_PolToUsdcSlippageBreachReverts() public {
        uint256 nonce = _polPermit(10 ether);
        uint256 polBefore = address(wallet).balance;

        // 10 POL only yields 5 USDC at the mock rate; demanding 6 must fail.
        vm.prank(entryPointAddr);
        vm.expectRevert("INSUFFICIENT_OUTPUT_AMOUNT");
        wallet.executePermittedPolToUsdcSwap(nonce, spender, 10 ether, 6_000_000);

        // Nothing moved and the permit is untouched (whole tx reverted).
        assertEq(address(wallet).balance, polBefore);
        assertEq(registry.remaining(nonce), 10 ether);
        assertEq(MockQuickSwapV2Router(QUICKSWAP_V2_ROUTER).callCount(), 0);
    }

    function test_PolSwapCombinedSlippageBreachReverts() public {
        uint256 nonce = _polPermit(10 ether);
        uint256 polBefore = address(wallet).balance;
        uint256 usdcBefore = IERC20(USDC_REAL).balanceOf(address(wallet));

        vm.prank(entryPointAddr);
        vm.expectRevert("INSUFFICIENT_OUTPUT_AMOUNT");
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 6_000_000
        );

        assertEq(address(wallet).balance, polBefore);
        assertEq(IERC20(USDC_REAL).balanceOf(address(wallet)), usdcBefore);
        assertEq(registry.remaining(nonce), 10 ether);
        assertEq(MockQuickSwapV2Router(QUICKSWAP_V2_ROUTER).callCount(), 0);
        assertEq(MockCCTP3(CCTP_V2).callCount(), 0);
    }

    function test_PolSwapRateDropBreachesMinOut() public {
        // The rate falls after the user signs: the same minOut must now fail.
        uint256 nonce = _polPermit(10 ether);
        MockQuickSwapV2Router(QUICKSWAP_V2_ROUTER).setRate(400_000); // 0.4 USDC/POL

        vm.prank(entryPointAddr);
        vm.expectRevert("INSUFFICIENT_OUTPUT_AMOUNT");
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 4_500_000
        );

        // With a minOut that matches the new rate, the same swap succeeds.
        vm.prank(entryPointAddr);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 4_000_000
        );
        assertEq(MockCCTP3(CCTP_V2).lastAmount(), 4_000_000);
    }

    // ------------------------------------------------------------------
    // Rejections
    // ------------------------------------------------------------------

    function test_PolSwapWithoutPermitReverts() public {
        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitNotFound.selector);
        wallet.executePermittedPolSwap(
            999, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 4_000_000
        );
    }

    function test_PolToUsdcWithoutPermitReverts() public {
        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitNotFound.selector);
        wallet.executePermittedPolToUsdcSwap(999, spender, 10 ether, 4_000_000);
    }

    function test_PolSwapExpiredPermitReverts() public {
        uint64 expiry = uint64(block.timestamp + 1 hours);
        vm.prank(issuer);
        uint256 nonce = _issue(spender, address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE), recipient, 10 ether, expiry);

        vm.warp(expiry + 1);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.PermitExpiredError.selector);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 4_000_000
        );
    }

    function test_PolSwapWrongSpenderReverts() public {
        uint256 nonce = _polPermit(10 ether);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InvalidSpender.selector);
        wallet.executePermittedPolSwap(
            nonce, otherSpender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 4_000_000
        );
    }

    function test_PolSwapOverCapReverts() public {
        uint256 nonce = _polPermit(10 ether);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InsufficientRemainingCap.selector);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 11 ether, 4_000_000
        );
    }

    function test_PolSwapWithUsdcBoundPermitReverts() public {
        // Bind a fungible permit to USDC first (a normal USDC spend), then
        // the same permit cannot be used for a POL swap.
        vm.prank(issuer);
        uint256 nonce = _issue(spender, USDC_REAL, recipient, 100 * 10 ** 6, uint64(block.timestamp + 1 days));

        vm.prank(entryPointAddr);
        wallet.executePermittedSpend(nonce, spender, recipient, USDC_REAL, 10 * 10 ** 6);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.AssetMismatch.selector);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 4_000_000
        );
    }

    function test_PolSwapWithNFTPermitReverts() public {
        // An NFT permit cannot be spent as a POL swap.
        MockNFT721Pol nft = new MockNFT721Pol();
        nft.mint(address(wallet), 1);
        vm.prank(issuer);
        uint256 nftNonce = _issueNFT(
            spender, address(nft), PermitKind.ERC721, 1, 1, uint64(block.timestamp + 1 days)
        );

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.InvalidPermitKind.selector);
        wallet.executePermittedPolSwap(
            nftNonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 4_000_000
        );
    }

    function test_PolSwapZeroRecipientReverts() public {
        uint256 nonce = _polPermit(10 ether);

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.ZeroAddress.selector);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, bytes32(0), 10 ether, 4_000_000
        );
    }

    function test_PolSwapZeroMinOutReverts() public {
        uint256 nonce = _polPermit(10 ether);

        // A floor must always be named: minOut 0 reverts before any swap.
        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.ZeroCap.selector);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 0
        );

        vm.prank(entryPointAddr);
        vm.expectRevert(DBPreceptPermitRegistry.ZeroCap.selector);
        wallet.executePermittedPolToUsdcSwap(nonce, spender, 10 ether, 0);
    }

    // ------------------------------------------------------------------
    // No arbitrary calls: the new functions are EntryPoint / registry gated
    // ------------------------------------------------------------------

    function test_PolToUsdcDirectCallReverts() public {
        uint256 nonce = _polPermit(10 ether);

        vm.expectRevert(DBPreceptPQWallet.OnlyEntryPoint.selector);
        wallet.executePermittedPolToUsdcSwap(nonce, spender, 10 ether, 4_000_000);
    }

    function test_PolSwapDirectCallReverts() public {
        uint256 nonce = _polPermit(10 ether);

        vm.expectRevert(DBPreceptPQWallet.OnlyEntryPoint.selector);
        wallet.executePermittedPolSwap(
            nonce, spender, DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 4_000_000
        );
    }

    function test_PolTransferCallbacksDirectCallRevert() public {
        vm.expectRevert(DBPreceptPQWallet.OnlyPermitRegistry.selector);
        wallet.executePermittedPolToUsdcTransfer(10 ether, 4_000_000);

        vm.expectRevert(DBPreceptPQWallet.OnlyPermitRegistry.selector);
        wallet.executePermittedPolSwapTransfer(
            DOMAIN_BASE, _bytes32Addr(recipient), 10 ether, 4_000_000
        );
    }
}
