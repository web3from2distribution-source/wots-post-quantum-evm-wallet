// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {Test} from "forge-std/Test.sol";
/// @notice SA3A bounded authorization model: handler is the invariant fuzz target.
contract BoundedModelHandler {
    uint256 public amount; uint256 public cap; uint256 public nowTs; uint256 public expiry;
    bool public authorized; bool public replay; bool public lastOk; uint256 public calls;
    function poke(uint256 amount_, uint256 cap_, uint256 nowTs_, uint256 expiry_, bool authorized_, bool replay_) external {
        amount = amount_; cap = cap_; nowTs = nowTs_; expiry = expiry_;
        authorized = authorized_; replay = replay_; calls++;
        lastOk = authorized_ && amount_ <= cap_ && nowTs_ <= expiry_ && !replay_;
    }
}
contract SAInvariantTest is Test {
    BoundedModelHandler internal handler;
    function setUp() public {
        handler = new BoundedModelHandler();
        targetContract(address(handler));
    }
    function authorize(uint256 amount, uint256 cap, uint256 nowTs, uint256 expiry, bool authorized, bool replay)
        public pure returns (bool)
    {
        return authorized && amount <= cap && nowTs <= expiry && !replay;
    }
    function testFuzz_BoundedModel(uint256 amount, uint256 cap, uint256 nowTs, uint256 expiry, bool authorized, bool replay) public pure {
        bool ok = authorize(amount, cap, nowTs, expiry, authorized, replay);
        bool expect = authorized && amount <= cap && nowTs <= expiry && !replay;
        require(ok == expect, "bounded model mismatch");
    }
    function invariant_BoundedModel() public view {
        if (handler.calls() == 0) return;
        bool expect = handler.authorized() && handler.amount() <= handler.cap()
            && handler.nowTs() <= handler.expiry() && !handler.replay();
        require(handler.lastOk() == expect, "bounded invariant mismatch");
        if (handler.lastOk()) {
            require(handler.authorized() && !handler.replay(), "unauthorized or replay authorized");
            require(handler.amount() <= handler.cap(), "cap exceeded");
            require(handler.nowTs() <= handler.expiry(), "expired authorized");
        }
    }
}
