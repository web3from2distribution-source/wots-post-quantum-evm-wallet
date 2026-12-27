// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;
import "./deployers/Deployers.sol";
interface IIdentityGate{function canCreateVault(address)external view returns(bool);}
contract StorkWalletFactory{address public immutable ENTRY_POINT_V07;address public immutable WOTS_VERIFIER;
WalletDeployer public immutable walletDeployer;RegistryDeployer public immutable registryDeployer;
address public immutable identityModule;address public immutable signingQueue;address public immutable storageLedger;
uint256 public pairCount;mapping(uint256=>address)public walletOfPair;mapping(uint256=>address)public registryOfPair;
event WalletCreated(uint256 indexed pairId,address wallet,address registry,address identityOwner);
constructor(address e,address v,address wd,address rd,address idm,address q,address st){
require(e!=address(0)&&v!=address(0)&&wd!=address(0)&&rd!=address(0));
require(idm!=address(0)&&q!=address(0)&&st!=address(0));ENTRY_POINT_V07=e;WOTS_VERIFIER=v;
walletDeployer=WalletDeployer(wd);registryDeployer=RegistryDeployer(rd);
identityModule=idm;signingQueue=q;storageLedger=st;}
function _createAddr(address d,uint256 n)internal pure returns(address){
bytes memory r=n<128?abi.encodePacked(bytes1(0xd6),bytes1(0x94),d,bytes1(uint8(n)))
:abi.encodePacked(bytes1(0xd7),bytes1(0x94),d,bytes1(0x81),bytes1(uint8(n)));
return address(uint160(uint256(keccak256(r))));}
function predictRegistry()public view returns(address){return _createAddr(address(registryDeployer),registryDeployer.deployCount()+1);}
function predictWallet()public view returns(address){return _createAddr(address(walletDeployer),walletDeployer.deployCount()+1);}
function createWallet(bytes32 pk,bytes32 succ,bytes32 ipk,bytes32 isucc)external returns(address wallet,address registry){
require(IIdentityGate(identityModule).canCreateVault(msg.sender),"enroll first");address pw=predictWallet();
registry=registryDeployer.deploy(WOTS_VERIFIER,pw,ipk,isucc);
wallet=walletDeployer.deploy(ENTRY_POINT_V07,WOTS_VERIFIER,registry,pk,succ,identityModule,signingQueue,storageLedger,msg.sender);
require(wallet==pw);uint256 id=pairCount++;walletOfPair[id]=wallet;registryOfPair[id]=registry;
emit WalletCreated(id,wallet,registry,msg.sender);}
function hasAdmin()external pure returns(bool){return false;}
function exitNeverBlocked()external pure returns(bool){return true;}}
