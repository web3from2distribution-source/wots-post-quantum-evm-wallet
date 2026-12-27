// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;
import "forge-std/Test.sol";
import "../src/StorkWalletFactory.sol";
import "../src/WOTSVerifier.sol";
import "../src/modules/RulingsModules.sol";
contract StorkWalletFactoryTest is Test{
function testSplitFactoryEnrollFirst()public{
WOTSVerifier v=new WOTSVerifier();IdentityRecoveryEpoch idm=new IdentityRecoveryEpoch(1 days);
StorkWalletFactory f=new StorkWalletFactory(address(0x4337),address(v),address(new WalletDeployer()),address(new RegistryDeployer()),address(idm),address(new SigningQueue()),address(new StorageMandateLedger()));
bytes32 pk=keccak256("pk");bytes32 sc=keccak256("sc");
vm.expectRevert();f.createWallet(pk,sc,pk,sc);idm.enroll(pk);
address pw=f.predictWallet();address pr=f.predictRegistry();
(address w,address r)=f.createWallet(pk,sc,pk,sc);assertEq(w,pw);assertEq(r,pr);assertFalse(f.hasAdmin());assertTrue(f.exitNeverBlocked());}}
