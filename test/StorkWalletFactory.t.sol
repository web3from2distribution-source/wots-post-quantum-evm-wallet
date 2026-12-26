// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import {Test} from "forge-std/Test.sol";
import {StorkWalletFactory} from "../src/StorkWalletFactory.sol";
import {WOTSVerifier} from "../src/WOTSVerifier.sol";
import {DBPreceptPQWallet} from "../src/DBPreceptPQWallet.sol";
import {DBPreceptPermitRegistry} from "../src/DBPreceptPermitRegistry.sol";
contract StorkWalletFactoryTest is Test {
 function test_Ruling7B_FreeImmutableCreation() public {
  WOTSVerifier v=new WOTSVerifier();
  StorkWalletFactory f=new StorkWalletFactory(address(0x4337),address(v));
  address pw=f.predictNextWalletAddress(); address pr=f.predictNextRegistryAddress();
  bytes32 pk0=keccak256("pk0"); bytes32 pk1=keccak256("pk1");
  bytes32 sc=keccak256(abi.encode("STORK-SUCCESSOR-V1",block.chainid,pw,uint256(1),pk1));
  bytes32 ipk=keccak256("ipk0"); bytes32 ipk1=keccak256("ipk1");
  bytes32 isc=keccak256(abi.encode("STORK-ISSUER-SUCCESSOR-V1",block.chainid,pr,pw,uint256(1),ipk1));
  vm.deal(address(this),1 ether);
  (bool ok,)=address(f).call{value:1}(abi.encodeWithSelector(f.createWallet.selector,pk0,sc,keccak256("rec"),ipk,isc));
  assertFalse(ok,"creation must be free/non-payable (7B)");
  (address w,address r)=f.createWallet(pk0,sc,keccak256("rec"),ipk,isc);
  assertEq(w,pw); assertEq(r,pr);
  assertEq(DBPreceptPQWallet(payable(w)).currentWotsPkHash(),pk0);
  assertEq(DBPreceptPermitRegistry(r).issuerPkHash(),ipk);
 }
}
