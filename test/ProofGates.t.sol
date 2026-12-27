// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;
import "forge-std/Test.sol";
import "../src/modules/RulingsModules.sol";
contract ProofGatesTest is Test{
function testFuzzQuote(uint256 size,uint256 years_)public{size=bound(size,1,1e12);years_=bound(years_,1,20);StorageMandateLedger s=new StorageMandateLedger();assertGt(s.quoteMicroUsd(size,years_),0);}
function testInvariantContentDownloadOnly()public{BavContentVault b=new BavContentVault();assertTrue(b.downloadOnly());assertFalse(b.previewAllowed());assertFalse(b.vaultUnlocksContent());}
function testContentPerAccountDedupeTrash()public{BavContentVault b=new BavContentVault();uint256 id=b.addOpaque(bytes32(uint256(1)),bytes32(uint256(2)),10,2);vm.expectRevert();b.addOpaque(bytes32(uint256(1)),bytes32(uint256(2)),10,2);b.trash(id);b.restore(id);b.trash(id);b.deleteFinal(id);}}
