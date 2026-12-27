// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;
import "forge-std/Script.sol";
import "../src/StorkWalletFactory.sol";
import "../src/WOTSVerifier.sol";
import "../src/modules/RulingsModules.sol";
/// 36A/51A prep only. Do not broadcast without audit/exact-match gates.
contract Deploy is Script{address constant EP=0x0000000071727De22E5E9d8BAf0edAc6f37da032;
function run(uint256 replacementDelay)external{
vm.startBroadcast();WOTSVerifier v=new WOTSVerifier();
IdentityRecoveryEpoch idm=new IdentityRecoveryEpoch(replacementDelay);
SigningQueue q=new SigningQueue();StorageMandateLedger st=new StorageMandateLedger();
WalletDeployer wd=new WalletDeployer();RegistryDeployer rd=new RegistryDeployer();
StorkWalletFactory f=new StorkWalletFactory(EP,address(v),address(wd),address(rd),address(idm),address(q),address(st));
vm.stopBroadcast();console.log("factory",address(f));}}
