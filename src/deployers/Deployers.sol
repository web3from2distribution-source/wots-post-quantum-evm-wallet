// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;
import "../DBPreceptPQWallet.sol";
import "../DBPreceptPermitRegistry.sol";
contract WalletDeployer{uint256 public deployCount;
function deploy(address e,address v,address r,bytes32 pk,bytes32 succ,address idm,address q,address st,address owner)external returns(address){deployCount++;
return address(new DBPreceptPQWallet(e,v,r,pk,succ,idm,q,st,owner));}}
contract RegistryDeployer{uint256 public deployCount;
function deploy(address v,address w,bytes32 pk,bytes32 succ)external returns(address){deployCount++;
return address(new DBPreceptPermitRegistry(v,w,pk,succ));}}
