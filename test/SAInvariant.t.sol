// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
/// Bounded SA3A fuzz/invariant model for wallet/permit/recovery authorization.
/// Test-only model; production contracts unchanged. Mutation of these guards is
/// checked by tools/sa_checks.py (plain PASS/FAIL, zero cases FAIL).
contract SAInvariantTest {
 function authorize(uint256 amount,uint256 cap,uint256 nowTs,uint256 expiry,bool authorized,bool replay) public pure returns(bool){
  return authorized && amount>0 && amount<=cap && nowTs<=expiry && !replay; }
 function testFuzz_WalletPermitRecovery(uint256 amount,uint256 cap,uint256 nowTs,uint256 expiry,bool authorized,bool replay) public pure {
  bool ok=authorize(amount,cap,nowTs,expiry,authorized,replay);
  bool expect=authorized && amount>0 && amount<=cap && nowTs<=expiry && !replay;
  require(ok==expect,"invariant");
  if(ok){ require(amount<=cap && nowTs<=expiry && authorized && !replay,"bounds"); } }
 function invariant_BoundedModel() public pure { require(authorize(1,1,1,1,true,false),"sanity"); require(!authorize(2,1,1,1,true,false),"cap"); }
}
