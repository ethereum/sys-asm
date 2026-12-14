// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./Test.sol";
import {Vm} from "forge-std/Vm.sol";

// Slot 0 holds the inhibitor while the queue is disabled, and zero otherwise.
// Slot 1 is unused so the queue starts at the same slot as in the other
// request contracts. Every request pays the fixed registration_fee.
uint256 constant inhibitor_slot = 0;
uint256 constant unused_slot = 1;
uint256 constant inhibitor = type(uint256).max;
uint256 constant registration_fee = 0.0005 ether;

// Placeholder address for the standalone leanXMSS verifier (see src/common/pq_pop.eas).
address constant verifier_addr = 0x848300000000000000000000000000000000fFfF;

uint256 constant pubkey_size = 48;
uint256 constant xmss_pubkey_size = 40; // root (20) ++ P (20)
uint256 constant signed_size = pubkey_size + xmss_pubkey_size; // 88 bytes
uint256 constant leaf_index_size = 4;
uint256 constant sig_size = 2260;
uint256 constant proof_size = leaf_index_size + sig_size; // 2264 bytes
uint256 constant verifier_calldata_size = 2500;
uint256 constant system_call_gas_limit = 30_000_000;

// The gas a request gets when a test checks how much of it is left. A call
// that reverts leaves most of it, and a halt takes all of it.
uint256 constant request_gas = 30_000_000;

bytes32 constant pop_domain = keccak256("leanXMSS registration proof of possession v1");
bytes4 constant verify_selector = bytes4(keccak256("verify(bytes32,bytes32,uint32,bytes32,bytes32,bytes)"));

// Pinned keccak256 of ethereum/lean-xmss evm/bytecode/leanxmss.hex (761 bytes).
bytes32 constant leanxmss_runtime_codehash = 0xe14fbce3317db9d83b12d11d9bc4d129132b2b84e300f72b01f2052891fbaa57;

// MockLeanXmssVerifier stands in at verifier_addr for the queue/fee/interface
// tests. Its fallback runs under STATICCALL, checks canonical ABI encoding of
// verify(bytes32,bytes32,uint32,bytes32,bytes32,bytes), optionally verifies an
// exact expected calldata hash, and simulates return/error modes.
contract MockLeanXmssVerifier {
  enum Mode {
    Accept,
    Reject,
    RevertEmpty,
    RevertData,
    ReturnCustom,
    TrySstore
  }

  Mode public mode;
  bytes32 public expectedCalldataHash;
  bytes public customReturn;

  function setMode(Mode m) external {
    mode = m;
  }

  function setExpectedCalldataHash(bytes32 h) external {
    expectedCalldataHash = h;
  }

  function setCustomReturn(bytes calldata ret) external {
    mode = Mode.ReturnCustom;
    customReturn = ret;
  }

  fallback() external {
    Mode m = mode;
    if (m == Mode.RevertEmpty) {
      assembly {
        revert(0, 0)
      }
    }
    if (m == Mode.RevertData) {
      assembly {
        mstore(0, 0xdeadbeef)
        revert(28, 4)
      }
    }
    if (m == Mode.TrySstore) {
      // Traps under STATICCALL; would succeed only under a buggy CALL.
      assembly {
        sstore(0xff, 1)
        mstore(0, 1)
        return(0, 32)
      }
    }
    if (m == Mode.ReturnCustom) {
      bytes memory ret = customReturn;
      assembly {
        return(add(ret, 32), mload(ret))
      }
    }

    // Validate canonical 2500-byte ABI payload for
    // verify(bytes32 root, bytes32 P, uint32 e, bytes32 m0, bytes32 m1, bytes sig).
    bool ok = msg.data.length == verifier_calldata_size && bytes4(msg.data[0:4]) == verify_selector;
    if (ok) {
      bytes32 root;
      bytes32 P;
      uint256 eWord;
      bytes32 m1;
      uint256 sigOff;
      uint256 sigLen;
      uint256 tailPad;
      assembly {
        root := calldataload(0x04)
        P := calldataload(0x24)
        eWord := calldataload(0x44)
        m1 := calldataload(0x84)
        sigOff := calldataload(0xa4)
        sigLen := calldataload(0xc4)
        // Bytes [2488, 2500) are the trailing 12 zero-padding bytes of sig.
        tailPad := shr(160, calldataload(2488))
      }
      ok = uint96(uint256(root)) == 0
        && uint96(uint256(P)) == 0
        && (eWord >> 32) == 0
        && m1 == bytes32(0)
        && sigOff == 0xc0
        && sigLen == sig_size
        && tailPad == 0;
    }

    bytes32 expected = expectedCalldataHash;
    if (ok && expected != bytes32(0)) {
      ok = keccak256(msg.data) == expected;
    }

    if (m == Mode.Reject) {
      ok = false;
    }

    uint256 word = ok ? 1 : 0;
    assembly {
      mstore(0, word)
      return(0, 32)
    }
  }
}

// PQRegistrationTest holds the tests shared by the two EIP-8483 contracts, the
// one for validators and the one for builders. They differ in the size of
// pq_data (80 bytes for validators, 40 for builders).
//
// Both contracts verify proofs of possession by STATICCALLing the standalone
// leanXMSS verifier at verifier_addr. Most tests etch MockLeanXmssVerifier at
// verifier_addr to verify the queue, fee, inhibitor, and exact STATICCALL ABI
// contract; testRealVerifierSmoke etches the pinned leanXMSS runtime bytecode
// from ethereum/lean-xmss and tests a real signed proof end to end.
abstract contract PQRegistrationTest is Test {
  bytes templateSig;

  function setUp() public {
    vm.etch(addr, runtime());
    MockLeanXmssVerifier mockImpl = new MockLeanXmssVerifier();
    vm.etch(verifier_addr, address(mockImpl).code);

    templateSig = makeSignature(0);
  }

  function mockVerifier() internal pure returns (MockLeanXmssVerifier) {
    return MockLeanXmssVerifier(payable(verifier_addr));
  }

  // --------------------------------------------------------------------------
  // parameters ---------------------------------------------------------------
  // --------------------------------------------------------------------------

  function bytecodeDir() internal pure virtual returns (string memory);
  function runtimeEnv() internal pure virtual returns (string memory);
  function pqDataSize() internal pure virtual returns (uint256);
  function maxPerBlock() internal pure virtual returns (uint256);

  function inputSize() internal pure returns (uint256) {
    return pubkey_size + pqDataSize();
  }

  function recordSize() internal pure returns (uint256) {
    return 20 + inputSize();
  }

  // slotsPerItem is one slot for the source address, plus the input in 32-byte
  // words.
  function slotsPerItem() internal pure returns (uint256) {
    return 1 + (inputSize() + 31) / 32;
  }

  // --------------------------------------------------------------------------
  // requests -----------------------------------------------------------------
  // --------------------------------------------------------------------------

  // testInvalidRequest checks that common invalid requests are rejected.
  function testInvalidRequest() public {
    bytes memory req = makeRequest(0);

    checkRejected(address(this), hex"1234", registration_fee, "request too small");
    checkRejected(address(this), slice(req, 0, inputSize()), registration_fee, "input without the proof");
    checkRejected(address(this), slice(req, inputSize(), proof_size), registration_fee, "proof without the input");
    checkRejected(address(this), slice(req, 0, req.length - 1), registration_fee, "one byte short");
    checkRejected(address(this), bytes.concat(req, hex"00"), registration_fee, "one byte long");
    checkRejected(address(this), bytes.concat(hex"deadbeef", req), registration_fee, "ABI-style call (4-byte selector prefix)");
    checkRejected(address(this), req, 0, "zero fee");
    checkRejected(address(this), req, registration_fee - 1, "fee too small");

    assertStorage(inhibitor_slot, 0, "expected inhibitor slot unchanged");
    assertStorage(unused_slot, 0, "expected unused slot unchanged");
    assertStorage(queue_tail_slot, 0, "expected no requests enqueued");
  }

  // testRequest verifies a single request is accepted, logged and read
  // successfully, and that the proof is neither stored nor logged.
  function testRequest() public {
    bytes memory req = makeRequest(1);
    bytes memory record = makeRecord(address(this), req);
    assertEq(record.length, recordSize());

    vm.expectEmitAnonymous(false, false, false, false, true);
    assembly {
      log0(add(record, 32), mload(record))
    }

    addRequest(address(this), req, registration_fee);
    assertStorage(inhibitor_slot, 0, "a request changed the inhibitor slot");
    assertStorage(unused_slot, 0, "a request changed the unused slot");
    assertEq(addr.balance, registration_fee, "the contract keeps the fee");

    // Nothing is written past the request's slots. When inputSize is not a
    // multiple of 32, trailing bytes in the last slot must be zero (no proof
    // bytes leaked into storage).
    uint256 last = queue_storage_offset + slotsPerItem() - 1;
    uint256 trailing = (slotsPerItem() - 1) * 32 - inputSize();
    if (trailing > 0) {
      uint256 mask = (uint256(1) << (8 * trailing)) - 1;
      assertEq(load(last) & mask, 0, "proof bytes in the last slot");
    }
    assertStorage(last + 1, 0, "unexpected write past the request");

    bytes memory out = systemCall();
    assertEq(out, record, "unexpected record");
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    assertStorage(inhibitor_slot, 0, "expected inhibitor slot zero");
    assertStorage(unused_slot, 0, "expected unused slot zero");
    assertEq(getCurrentFee(), registration_fee, "unexpected fee");
  }

  // testRequestRecordsCaller verifies the recorded source_address is the
  // caller, the field the consensus layer checks against the owner.
  function testRequestRecordsCaller() public {
    address caller = 0xCAfEcAfeCAfECaFeCaFecaFecaFECafECafeCaFe;
    bytes memory req = makeRequest(2);
    addRequest(caller, req, registration_fee);

    bytes memory out = systemCall();
    assertEq(address(bytes20(slice(out, 0, 20))), caller, "source_address must be the caller");
    assertEq(slice(out, 20, inputSize()), slice(req, 0, inputSize()), "unexpected input");
  }

  // testOverpayment verifies the contract keeps all the value it is sent.
  function testOverpayment() public {
    uint256 value = registration_fee + 5;
    addRequest(address(this), makeRequest(0), value);
    assertEq(addr.balance, value);
  }

  // testRequestWrites checks that a request writes only the queue tail and its
  // own slots (leaving slot 0 and unused slot 1 untouched), and that the
  // contract logs only the record.
  function testRequestWrites() public {
    for (uint256 i = 0; i < 3; i++) {
      bytes memory req = makeRequest(i);
      vm.record();
      vm.recordLogs();
      (bool ret,) = send(address(this), req, registration_fee);
      assertEq(ret, true, "expected call to succeed");

      uint256 first = queue_storage_offset + i * slotsPerItem();
      (, bytes32[] memory writes) = vm.accesses(addr);
      for (uint256 w = 0; w < writes.length; w++) {
        uint256 slot = uint256(writes[w]);
        assertTrue(slot == queue_tail_slot || (slot >= first && slot < first + slotsPerItem()), "unexpected slot written");
      }

      // EIP-7708 also logs the transfer of the fee, so only the logs of the
      // contract are counted.
      Vm.Log[] memory logs = vm.getRecordedLogs();
      uint256 count = 0;
      for (uint256 l = 0; l < logs.length; l++) {
        if (logs[l].emitter != addr) {
          continue;
        }
        assertEq(logs[l].topics.length, 0, "unexpected log topics");
        assertEq(logs[l].data, makeRecord(address(this), req), "unexpected log data");
        count++;
      }
      assertEq(count, 1, "expected one log");
    }
  }

  // testRequestSize checks that only exact REQUEST_SIZE (write) and empty
  // calldata (fee getter) are accepted.
  function testRequestSize() public {
    bytes memory req = makeRequest(0);
    uint256[8] memory sizes = [
      uint256(1),
      20,
      pubkey_size,
      signed_size,
      inputSize(),
      req.length - 1,
      req.length + 1,
      req.length + 32
    ];
    for (uint256 i = 0; i < sizes.length; i++) {
      bytes memory data = new bytes(sizes[i]);
      uint256 copyLen = min(sizes[i], req.length);
      for (uint256 k = 0; k < copyLen; k++) {
        data[k] = req[k];
      }
      checkRejected(address(this), data, registration_fee, "unexpected size accepted");
      checkRejected(address(this), data, 0, "unexpected size accepted with zero value");
    }
  }

  // testFuzzRequestSize rejects any non-empty calldata whose length differs
  // from REQUEST_SIZE.
  function testFuzzRequestSize(uint256 x, uint256 size) public {
    bytes memory req = makeRequest(x);
    size = bound(size, 1, 4 * req.length);
    vm.assume(size != req.length);
    if (size > req.length) {
      req = bytes.concat(req, new bytes(size - req.length));
    }
    assembly ("memory-safe") {
      mstore(req, size)
    }
    assertTrue(reverts(req, registration_fee), "expected request to fail");
    assertTrue(reverts(req, 0), "expected calldata with no value to fail");
  }

  // --------------------------------------------------------------------------
  // verifier STATICCALL interface --------------------------------------------
  // --------------------------------------------------------------------------

  // testVerifierCalldata verifies that the contract forwards the exact
  // canonical 2500-byte ABI encoding of
  // verify(root, P, e, m0, 0, sig) to verifier_addr across distinct keys,
  // leaf indices (0, 0xa5c37e19, 0xffffffff), unique full signatures, and
  // chain ids.
  function testVerifierCalldata() public {
    uint32[3] memory leaves = [uint32(0), uint32(0xa5c37e19), type(uint32).max];
    uint256[3] memory chains = [uint256(31337), uint256(1), type(uint64).max];

    for (uint256 i = 0; i < leaves.length; i++) {
      vm.chainId(chains[i]);
      bytes memory req = makeUniqueRequest(100 + i, leaves[i]);
      bytes memory expectedCd = expectedVerifierCalldata(req);
      assertEq(expectedCd.length, verifier_calldata_size);

      mockVerifier().setExpectedCalldataHash(keccak256(expectedCd));
      vm.expectCall(verifier_addr, 0, expectedCd);
      addRequest(sender(i), req, registration_fee);

      // A single-byte mismatch in expected calldata must be detected.
      mockVerifier().setExpectedCalldataHash(keccak256(flip(expectedCd, 100)));
      checkRejected(sender(i), req, registration_fee, "mismatched verifier calldata should fail");
    }
    mockVerifier().setExpectedCalldataHash(bytes32(0));
  }

  // testVerifierRejected verifies that false, empty revert, and revert with
  // data from the verifier all revert the registration with no return data,
  // no storage writes, no logs, and no balance kept.
  function testVerifierRejected() public {
    bytes memory req = makeRequest(0);
    MockLeanXmssVerifier.Mode[3] memory modes = [
      MockLeanXmssVerifier.Mode.Reject,
      MockLeanXmssVerifier.Mode.RevertEmpty,
      MockLeanXmssVerifier.Mode.RevertData
    ];
    for (uint256 i = 0; i < modes.length; i++) {
      mockVerifier().setMode(modes[i]);
      checkRejected(address(this), req, registration_fee, "verifier rejection must revert request");
    }
  }

  // testVerifierEmptyAccount verifies that calling an undeployed verifier
  // (no code at verifier_addr, where STATICCALL succeeds with returndatasize 0)
  // reverts the registration.
  function testVerifierEmptyAccount() public {
    vm.etch(verifier_addr, "");
    checkRejected(address(this), makeRequest(0), registration_fee, "empty verifier must revert request");
  }

  // testVerifierMalformedReturn checks that any return other than the exact
  // 32-byte word 1 is rejected: wrong lengths (0, 1, 31, 33, 64 bytes) and
  // non-canonical truthy 32-byte words (2, max uint256, 1 << 255).
  function testVerifierMalformedReturn() public {
    bytes memory req = makeRequest(0);
    bytes[8] memory badReturns = [
      bytes(""),
      bytes(hex"01"),
      slice(abi.encode(uint256(1)), 1, 31),
      bytes.concat(abi.encode(uint256(1)), hex"00"),
      abi.encode(uint256(1), uint256(0)),
      abi.encode(uint256(2)),
      abi.encode(type(uint256).max),
      abi.encode(uint256(1) << 255)
    ];
    for (uint256 i = 0; i < badReturns.length; i++) {
      mockVerifier().setCustomReturn(badReturns[i]);
      checkRejected(address(this), req, registration_fee, "malformed verifier return must revert");
    }
  }

  // testVerifierStaticcall verifies that the registration contract calls
  // verifier_addr using STATICCALL (state modifications in the verifier trap
  // with StateChangeDuringStaticCall and cause the registration to revert).
  function testVerifierStaticcall() public {
    mockVerifier().setMode(MockLeanXmssVerifier.Mode.TrySstore);
    bytes memory req = makeRequest(0);
    uint256 balance = addr.balance;
    vm.record();
    vm.recordLogs();
    vm.deal(address(this), registration_fee);
    // StateChangeDuringStaticCall consumes all gas forwarded to the subcall
    // (63/64 of the frame), so we check revert/no-effects directly instead of
    // send()'s < request_gas/2 heuristic.
    (bool ret, bytes memory out) = addr.call{value: registration_fee, gas: 1_000_000}(req);
    assertEq(ret, false, "verifier sstore must fail under STATICCALL");
    assertEq(out.length, 0, "expected no return data");
    assertEq(vm.load(verifier_addr, bytes32(uint256(0xff))), bytes32(0), "verifier storage must stay unchanged");
    (, bytes32[] memory writes) = vm.accesses(addr);
    assertEq(writes.length, 0, "expected no storage writes");
    assertEq(vm.getRecordedLogs().length, 0, "expected no logs");
    assertEq(addr.balance, balance, "expected balance unchanged");
  }

  // testVerifierNotCalledOnEarlyReject checks that inhibited queue, wrong size,
  // and insufficient fee all revert before invoking the verifier.
  function testVerifierNotCalledOnEarlyReject() public {
    bytes memory req = makeRequest(0);
    mockVerifier().setMode(MockLeanXmssVerifier.Mode.Accept);

    // Counted expectCall applies across all three calls below: none may call verifier_addr.
    vm.expectCall(verifier_addr, bytes(""), 0);

    // Insufficient fee.
    checkRejected(address(this), req, registration_fee - 1, "insufficient fee");

    // Wrong calldata size.
    checkRejected(address(this), slice(req, 0, req.length - 1), registration_fee, "short calldata");

    // Inhibitor active.
    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor));
    checkRejected(address(this), req, registration_fee, "inhibited queue");
  }

  // testRealVerifierSmoke etches the pinned 761-byte leanXMSS runtime bytecode
  // from ethereum/lean-xmss at verifier_addr and runs a real signed proof at
  // leaf 0xa5c37e19 end to end, plus negative checks on mutated fields and
  // wrong chain id.
  function testRealVerifierSmoke() public {
    etchRealVerifier();
    vm.chainId(31337);

    bytes memory req = smokeRequest();
    addRequest(address(this), req, registration_fee);
    assertEq(systemCall(), makeRecord(address(this), req), "unexpected smoke record");

    // Single-bit flips across bls_pubkey, root, P, all 4 bytes of leaf_index,
    // randomizer R, a chain value, and a Merkle sibling must all be rejected.
    uint256[13] memory flipOffsets = [
      uint256(0),
      pubkey_size - 1,
      pubkey_size,
      pubkey_size + 19,
      pubkey_size + 20,
      pubkey_size + 39,
      inputSize(),
      inputSize() + 1,
      inputSize() + 2,
      inputSize() + 3,
      inputSize() + leaf_index_size,
      inputSize() + leaf_index_size + 20,
      inputSize() + leaf_index_size + 1620
    ];
    for (uint256 i = 0; i < flipOffsets.length; i++) {
      checkRejected(address(this), flip(req, flipOffsets[i]), registration_fee, "mutated smoke proof must fail");
    }

    // Wrong chain id changes m0 and must fail verification.
    vm.chainId(1);
    checkRejected(address(this), req, registration_fee, "wrong chain id must fail");
  }

  // --------------------------------------------------------------------------
  // deployment, constant fee and queue draining ------------------------------
  // --------------------------------------------------------------------------

  // testDeployment checks that the constructor deploys the runtime code and
  // writes no storage, so the inhibitor slot is zero and the contract takes
  // requests for the fixed fee as soon as it is deployed.
  function testDeployment() public {
    // The constructor deploys the runtime code of bytecode/, which isn't the
    // one under test when the environment has another.
    vm.skip(vm.envExists(runtimeEnv()), "the runtime code is from the environment");
    address deployed = deploy(readHex(string.concat("bytecode/", bytecodeDir(), "/ctor.hex")));
    assertEq(deployed.code, addr.code);
    for (uint256 slot = 0; slot < queue_storage_offset + slotsPerItem(); slot++) {
      assertEq(vm.load(deployed, bytes32(slot)), bytes32(0), "expected no storage written");
    }

    (bool ret, bytes memory data) = deployed.call{gas: request_gas}("");
    assertEq(ret, true);
    assertEq(uint256(bytes32(data)), registration_fee, "unexpected fee");
    (ret,) = deployed.call{value: registration_fee - 1, gas: request_gas}(makeRequest(0));
    assertEq(ret, false, "expected request to fail");
    (ret,) = deployed.call{value: registration_fee, gas: request_gas}(makeRequest(0));
    assertEq(ret, true, "expected request to succeed");
  }

  // testFeeConstant checks that every request pays the same fixed fee,
  // regardless of request count, block progression or system calls, and that
  // slot 0 and unused slot 1 stay zero.
  function testFeeConstant() public {
    uint256 count = 20;
    for (uint256 i = 0; i < count; i++) {
      assertEq(getCurrentFee(), registration_fee, "unexpected fee");
      checkRejected(sender(i), makeRequest(i), registration_fee - 1);
      addRequest(sender(i), makeRequest(i), registration_fee);
    }

    vm.roll(block.number + 1000);
    assertEq(getCurrentFee(), registration_fee, "unexpected fee");
    checkRejected(sender(count), makeRequest(count), registration_fee - 1);
    addRequest(sender(count), makeRequest(count), registration_fee);
    count++;

    assertStorage(inhibitor_slot, 0, "a request changed the inhibitor slot");
    assertStorage(unused_slot, 0, "a request changed the unused slot");
    assertStorage(queue_tail_slot, count, "unexpected tail");
    assertEq(addr.balance, count * registration_fee, "the contract keeps the fees");

    checkRecords(systemCall(), 0, count);
    assertEq(getCurrentFee(), registration_fee, "unexpected fee after system call");
    checkRejected(sender(count), makeRequest(count), registration_fee - 1);
    addRequest(sender(count), makeRequest(count), registration_fee);
    assertStorage(inhibitor_slot, 0, "expected inhibitor slot zero");
    assertStorage(unused_slot, 0, "expected unused slot zero");
  }

  // testFullBlockSystemCall queues more requests than one system call dequeues
  // and verifies that a cold full-block system call fits within the system
  // call gas limit, returns maxPerBlock records in order, and drains the rest
  // on the next system call.
  function testFullBlockSystemCall() public {
    uint256 count = maxPerBlock() + 20;
    for (uint256 i = 0; i < count; i++) {
      addRequest(sender(i), makeRequest(i), registration_fee);
    }
    assertStorage(queue_head_slot, 0, "unexpected head");
    assertStorage(queue_tail_slot, count, "unexpected tail");
    assertStorage(unused_slot, 0, "expected unused slot zero");

    // The first system call reads a full block from cold storage, within its
    // gas limit.
    vm.cool(addr);
    vm.prank(sysaddr);
    (bool ret, bytes memory out) = addr.call{gas: system_call_gas_limit}("");
    emit log_named_uint("system call gas, full block", vm.lastFrameGas().gasTotalUsed);
    assertEq(ret, true);
    checkRecords(out, 0, maxPerBlock());
    assertStorage(queue_head_slot, maxPerBlock(), "unexpected head");
    assertStorage(queue_tail_slot, count, "unexpected tail");
    assertStorage(inhibitor_slot, 0, "expected inhibitor slot zero");
    assertStorage(unused_slot, 0, "expected unused slot zero");

    // A request pays the same fixed fee while the queue is still draining.
    assertEq(getCurrentFee(), registration_fee, "unexpected fee");
    addRequest(sender(count), makeRequest(count), registration_fee);

    // The second system call reads the rest and resets the queue.
    checkRecords(systemCall(), maxPerBlock(), count + 1 - maxPerBlock());
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    assertEq(systemCall().length, 0, "expected an empty queue");

    // New requests go to the start of the queue again.
    addRequest(sender(count + 1), makeRequest(count + 1), registration_fee);
    checkRecords(systemCall(), count + 1, 1);
  }

  // testFeeGetterRejectsValue verifies the empty-calldata fee getter reverts
  // when value is attached, preventing accidentally lost funds. That is for
  // any value, so it sends more than one: a getter that only rejected 1 wei
  // would keep the rest.
  function testFeeGetterRejectsValue() public {
    uint256[4] memory values = [uint256(1), 2, registration_fee, 1 ether];
    for (uint256 i = 0; i < values.length; i++) {
      assertTrue(reverts("", values[i]), "fee getter must reject callvalue");
    }
  }

  // --------------------------------------------------------------------------
  // disabling the queue ------------------------------------------------------
  // --------------------------------------------------------------------------

  // testSystemCallWithInput verifies that a system call with input drains the
  // queue and stores the inhibitor to prevent further additions, and that a
  // system call with no input re-enables the queue.
  function testSystemCallWithInput() public {
    uint256 count = 5;
    for (uint256 i = 0; i < count; i++) {
      addRequest(sender(i), makeRequest(i), registration_fee);
    }

    // Disable the queue with a system call that carries input data.
    vm.prank(sysaddr);
    (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}(hex"01");
    assertEq(ret, true);
    assertEq(data.length, count * recordSize(), "system call should drain the queue");
    assertStorage(inhibitor_slot, inhibitor, "expected inhibitor in slot 0");
    assertStorage(unused_slot, 0, "expected unused slot untouched");

    // Check that requesting the current fee fails, with a revert.
    assertTrue(reverts("", 0), "expected fee getter to fail");

    // Check that adding a request fails, whatever it pays.
    checkRejected(address(this), makeRequest(1), 1 ether);

    // A system call with input keeps the queue disabled.
    vm.prank(sysaddr);
    (ret,) = addr.call{gas: system_call_gas_limit}(hex"01");
    assertEq(ret, true);
    assertStorage(inhibitor_slot, inhibitor, "expected inhibitor in slot 0");

    // Now re-enable the queue through a system call with no input.
    systemCall();
    assertStorage(inhibitor_slot, 0, "expected inhibitor slot cleared");
    assertEq(getCurrentFee(), registration_fee, "unexpected fee after re-enabling");

    // Check that adding a request succeeds again with the fixed fee.
    addRequest(address(this), makeRequest(2), registration_fee);
  }

  // testSystemCallInputs checks that a system call with any input disables
  // the queue, and still returns the records. The contract only looks at the
  // size of the input, so the inputs here are the ones a check of its content
  // or of one size would take otherwise: a zero byte, two bytes, a zero word,
  // and zeros and a request of the size of a request.
  function testSystemCallInputs() public {
    bytes memory req = makeRequest(0);
    bytes[5] memory inputs = [bytes(hex"00"), hex"0000", new bytes(32), new bytes(req.length), req];
    for (uint256 i = 0; i < inputs.length; i++) {
      addRequest(sender(i), makeRequest(i), registration_fee);

      vm.prank(sysaddr);
      (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}(inputs[i]);
      assertEq(ret, true, "system call failed");
      assertEq(data, makeRecord(sender(i), makeRequest(i)), "unexpected record");
      assertStorage(inhibitor_slot, inhibitor, "expected inhibitor in slot 0");
      assertStorage(unused_slot, 0, "expected unused slot untouched");
      checkRejected(address(this), makeRequest(1), 1 ether);

      // Enable the queue again for the next input.
      assertEq(systemCall().length, 0, "expected an empty queue");
      assertStorage(inhibitor_slot, 0, "expected inhibitor slot cleared");
      assertEq(getCurrentFee(), registration_fee, "unexpected fee");
    }
  }

  // testCallersNextToSystemAddress checks that the two addresses next to the
  // system address are users like any other: the last address, which is the
  // one after it, and the one before it.
  function testCallersNextToSystemAddress() public {
    address[2] memory callers = [address(type(uint160).max), address(uint160(sysaddr) - 1)];
    addRequest(address(this), makeRequest(0), registration_fee);
    for (uint256 i = 0; i < callers.length; i++) {
      vm.prank(callers[i]);
      (bool ret, bytes memory data) = addr.call{gas: request_gas}("");
      assertEq(ret, true, "expected the fee getter to succeed");
      assertEq(data, abi.encode(registration_fee), "expected the fee");
      assertStorage(unused_slot, 0, "expected unused slot untouched");
      assertStorage(queue_tail_slot, 1 + i, "expected the tail as it was");

      checkRejected(callers[i], hex"01", 0, "expected a call with one byte to fail");
      assertStorage(inhibitor_slot, 0, "expected inhibitor slot unchanged");

      addRequest(callers[i], makeRequest(1 + i), registration_fee);
    }
  }

  // testInhibitorValues checks that only the exact INHIBITOR value (2^256 - 1)
  // disables the queue: every single-bit flip of INHIBITOR leaves the queue
  // open, and an empty system call resets slot 0 back to zero.
  function testInhibitorValues() public {
    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor));
    assertTrue(reverts("", 0), "expected inhibitor to disable fee getter");
    checkRejected(address(this), makeRequest(0), 1 ether, "expected inhibitor to disable requests");

    for (uint256 bit = 0; bit < 256; bit++) {
      uint256 val = inhibitor ^ (uint256(1) << bit);
      vm.store(addr, bytes32(inhibitor_slot), bytes32(val));
      assertEq(getCurrentFee(), registration_fee, "only exact INHIBITOR disables the queue");
    }

    // With slot 0 at INHIBITOR - 1, a request still succeeds and an empty
    // system call clears slot 0 to zero.
    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor - 1));
    addRequest(address(this), makeRequest(0), registration_fee);
    assertStorage(inhibitor_slot, inhibitor - 1, "a request changed slot 0");
    assertEq(systemCall(), makeRecord(address(this), makeRequest(0)), "unexpected record");
    assertStorage(inhibitor_slot, 0, "system call must reset slot 0 to zero");
  }

  // --------------------------------------------------------------------------
  // fee and queue from any state ---------------------------------------------
  // --------------------------------------------------------------------------

  // testFuzzFee checks the fee getter from any slot 0 and unused slot 1 state.
  // It fails only when slot 0 holds the inhibitor.
  function testFuzzFee(uint256 slot0, uint256 slot1) public {
    if (slot0 % 4 == 0) {
      slot0 = inhibitor;
    }
    vm.store(addr, bytes32(inhibitor_slot), bytes32(slot0));
    vm.store(addr, bytes32(unused_slot), bytes32(slot1));
    if (slot0 == inhibitor) {
      assertTrue(reverts("", 0), "expected fee getter to fail");
    } else {
      assertEq(getCurrentFee(), registration_fee, "unexpected fee");
    }
  }

  // testFuzzAdd adds a request from any inhibitor state, unused slot 1, queue
  // tail, sender and value. The request is accepted if slot 0 isn't the
  // inhibitor and value covers registration_fee, and then it writes only the
  // queue item and tail. A rejected request changes nothing.
  function testFuzzAdd(uint256 slot0, uint256 slot1, uint256 tail, address from, uint256 value, uint256 x) public {
    vm.assume(from != sysaddr && from != addr && from != verifier_addr);
    if (slot0 % 4 == 0) {
      slot0 = inhibitor;
    }
    tail = bound(tail, 0, type(uint64).max);
    vm.store(addr, bytes32(inhibitor_slot), bytes32(slot0));
    vm.store(addr, bytes32(unused_slot), bytes32(slot1));
    vm.store(addr, bytes32(queue_tail_slot), bytes32(tail));

    bool open = slot0 != inhibitor;
    value = bound(value, 0, open ? 2 * registration_fee + 1 : 1 ether);
    bool accepted = open && value >= registration_fee;

    uint256[4] memory header;
    for (uint256 slot = 0; slot < queue_storage_offset; slot++) {
      header[slot] = load(slot);
    }
    bytes memory req = makeRequest(x);
    (bool ret,) = send(from, req, value);
    assertEq(ret, accepted, "unexpected result");

    if (!accepted) {
      for (uint256 slot = 0; slot < queue_storage_offset; slot++) {
        assertStorage(slot, header[slot], "a rejected request changed the storage");
      }
      assertEq(addr.balance, 0, "a rejected request paid");
      return;
    }
    assertStorage(inhibitor_slot, header[inhibitor_slot], "a request changed the inhibitor slot");
    assertStorage(unused_slot, header[unused_slot], "a request changed the unused slot");
    assertStorage(queue_head_slot, header[queue_head_slot], "unexpected head");
    assertStorage(queue_tail_slot, tail + 1, "unexpected tail");
    assertQueued(tail, from, req);
    assertEq(addr.balance, value, "the contract keeps the value");
  }

  // testQueueAroundMaximum runs the system call on queues of each length from
  // the maximum per block minus 1 to the maximum plus 8.
  function testQueueAroundMaximum() public {
    uint256 max = maxPerBlock();
    uint256 head = 3;
    for (uint256 i = 0; i < max + 8; i++) {
      vm.store(addr, bytes32(queue_storage_offset + (head + i) * slotsPerItem()), bytes32(0x1000 + head + i));
    }

    for (uint256 len = max - 1; len <= max + 8; len++) {
      vm.store(addr, bytes32(queue_head_slot), bytes32(head));
      vm.store(addr, bytes32(queue_tail_slot), bytes32(head + len));
      bytes memory out = systemCall();

      uint256 n = min(len, max);
      string memory err = string.concat("a queue of ", vm.toString(len), " items");
      assertEq(out.length, n * recordSize(), err);
      assertEq(address(bytes20(slice(out, 0, 20))), address(uint160(0x1000 + head)), err);
      assertEq(address(bytes20(slice(out, (n - 1) * recordSize(), 20))), address(uint160(0x1000 + head + n - 1)), err);
      if (n == len) {
        assertStorage(queue_head_slot, 0, err);
        assertStorage(queue_tail_slot, 0, err);
      } else {
        assertStorage(queue_head_slot, head + n, err);
        assertStorage(queue_tail_slot, head + len, err);
      }
    }
  }

  // testFuzzSystemCall runs the system call from any queue head, length and
  // contents, any slot 0 and unused slot 1 values, and with or without input.
  function testFuzzSystemCall(uint256 head, uint256 len, uint256 slot0, uint256 slot1, bytes32 seed, bool withInput) public {
    head = bound(head, 0, type(uint64).max);
    len = bound(len, 0, len % 8 == 0 ? maxPerBlock() + 40 : 40);
    if (slot0 % 4 == 0) {
      slot0 = inhibitor;
    } else if (slot0 % 4 == 1) {
      slot0 = 0;
    }
    vm.store(addr, bytes32(inhibitor_slot), bytes32(slot0));
    vm.store(addr, bytes32(unused_slot), bytes32(slot1));
    vm.store(addr, bytes32(queue_head_slot), bytes32(head));
    vm.store(addr, bytes32(queue_tail_slot), bytes32(head + len));

    uint256 n = min(len, maxPerBlock());
    bytes memory expected = new bytes(n * recordSize() + 32);
    for (uint256 i = 0; i < n; i++) {
      uint256 idx = queue_storage_offset + (head + i) * slotsPerItem();
      uint256 ost = i * recordSize();
      for (uint256 k = 0; k < slotsPerItem(); k++) {
        uint256 word = uint256(keccak256(abi.encode(seed, i, k)));
        vm.store(addr, bytes32(idx + k), bytes32(word));
        if (k == 0) {
          word = word << 96;
        }
        assembly {
          mstore(add(add(expected, 32), ost), word)
        }
        ost += k == 0 ? 20 : 32;
      }
    }
    uint256 size = n * recordSize();
    assembly {
      mstore(expected, size)
    }

    bytes memory input;
    if (withInput) {
      input = new bytes(1 + uint256(seed) % 64);
      input[input.length - 1] = seed[1];
    }
    vm.prank(sysaddr);
    (bool ret, bytes memory out) = addr.call{gas: system_call_gas_limit}(input);
    assertEq(ret, true, "system call failed");
    assertEq(keccak256(out), keccak256(expected), "unexpected records");

    if (n == len) {
      assertStorage(queue_head_slot, 0, "expected queue head reset");
      assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    } else {
      assertStorage(queue_head_slot, head + n, "unexpected head");
      assertStorage(queue_tail_slot, head + len, "unexpected tail");
    }
    assertStorage(inhibitor_slot, withInput ? inhibitor : 0, "unexpected inhibitor slot");
    assertStorage(unused_slot, slot1, "system call changed unused slot 1");
  }

  // --------------------------------------------------------------------------
  // helpers ------------------------------------------------------------------
  // --------------------------------------------------------------------------

  // addRequest submits a request to the system contract, expects it to succeed
  // and checks what it wrote.
  function addRequest(address from, bytes memory req, uint256 value) internal {
    uint256 tail = load(queue_tail_slot);

    (bool ret, bytes memory data) = send(from, req, value);
    assertEq(ret, true, "expected call to succeed");
    assertEq(data.length, 0, "expected no return data");

    assertStorage(queue_tail_slot, tail + 1, "unexpected tail slot");
    assertQueued(tail, from, req);
  }

  // assertQueued verifies that a request is in the queue at the given index:
  // the address, then the input in 32-byte words, the last one padded with
  // zeros.
  function assertQueued(uint256 index, address from, bytes memory req) internal view {
    uint256 idx = queue_storage_offset + index * slotsPerItem();
    assertStorage(idx, uint256(uint160(from)), "addr not written to queue");
    for (uint256 k = 1; k < slotsPerItem(); k++) {
      uint256 start = (k - 1) * 32;
      assertStorage(idx + k, toFixed(req, start, min(start + 32, inputSize())), "input not written to queue");
    }
  }

  // checkRecords verifies that a system call's output holds count records,
  // those of the requests from startIndex on.
  function checkRecords(bytes memory out, uint256 startIndex, uint256 count) internal view {
    assertEq(out.length, count * recordSize());
    for (uint256 i = 0; i < count; i++) {
      bytes memory record = makeRecord(sender(startIndex + i), makeRequest(startIndex + i));
      assertEq(keccak256(slice(out, i * recordSize(), recordSize())), keccak256(record), "unexpected record returned");
    }
  }

  // sender returns the address that adds request x.
  function sender(uint256 x) internal pure returns (address) {
    return address(uint160(0x10000 + x));
  }

  // makeRequest builds a deterministic request (pubkey ++ pq_data ++ leaf_index ++ sig)
  // for index x, reusing templateSig for speed across large queue tests.
  function makeRequest(uint256 x) internal view returns (bytes memory) {
    bytes memory bls = bytes.concat(
      keccak256(abi.encode("bls0", x)),
      bytes16(keccak256(abi.encode("bls1", x)))
    );
    bytes memory xmss = bytes.concat(
      keccak256(abi.encode("xmss0", x)),
      bytes8(keccak256(abi.encode("xmss1", x)))
    );
    bytes memory extra;
    if (pqDataSize() == 80) {
      extra = bytes.concat(
        keccak256(abi.encode("vrf0", x)),
        bytes8(keccak256(abi.encode("vrf1", x)))
      );
    }
    uint32 leaf = x == 0 ? 0 : (x == 1 ? uint32(0xa5c37e19) : (x == 2 ? type(uint32).max : uint32(uint256(keccak256(abi.encode("leaf", x))))));
    return bytes.concat(bls, xmss, extra, bytes4(leaf), templateSig);
  }

  // makeUniqueRequest builds a request with a distinct leaf and a signature
  // whose every 32-byte chunk is derived from seed.
  function makeUniqueRequest(uint256 seed, uint32 leaf) internal pure returns (bytes memory) {
    bytes memory bls = bytes.concat(
      keccak256(abi.encode("ubls0", seed)),
      bytes16(keccak256(abi.encode("ubls1", seed)))
    );
    bytes memory xmss = bytes.concat(
      keccak256(abi.encode("uxmss0", seed)),
      bytes8(keccak256(abi.encode("uxmss1", seed)))
    );
    bytes memory extra;
    if (pqDataSize() == 80) {
      extra = bytes.concat(
        keccak256(abi.encode("uvrf0", seed)),
        bytes8(keccak256(abi.encode("uvrf1", seed)))
      );
    }
    return bytes.concat(bls, xmss, extra, bytes4(leaf), makeSignature(seed));
  }

  // makeSignature fills a 2260-byte signature with deterministic non-zero
  // pseudo-random bytes derived from seed.
  function makeSignature(uint256 seed) internal pure returns (bytes memory sig) {
    sig = new bytes(sig_size);
    for (uint256 off = 0; off < sig_size; off += 32) {
      bytes32 w = keccak256(abi.encode("sig", seed, off));
      uint256 n = min(32, sig_size - off);
      for (uint256 k = 0; k < n; k++) {
        sig[off + k] = w[k];
      }
    }
  }

  // expectedVerifierCalldata computes the canonical 2500-byte ABI payload that
  // the registration contract must send to verifier_addr for req on the current
  // chain.
  function expectedVerifierCalldata(bytes memory req) internal view returns (bytes memory) {
    bytes32 root = bytes32(bytes20(slice(req, pubkey_size, 20)));
    bytes32 P = bytes32(bytes20(slice(req, pubkey_size + 20, 20)));
    uint32 e = uint32(bytes4(slice(req, inputSize(), leaf_index_size)));
    bytes32 m0 = keccak256(abi.encodePacked(pop_domain, vm.getChainId(), slice(req, 0, signed_size)));
    bytes memory sig = slice(req, inputSize() + leaf_index_size, sig_size);
    return abi.encodeWithSelector(verify_selector, root, P, e, m0, bytes32(0), sig);
  }

  // send calls the contract from the given address, with the given value. A
  // call that fails has to be a revert: it has no return data and leaves most
  // of the gas of the call.
  function send(address from, bytes memory data, uint256 value) internal returns (bool ret, bytes memory out) {
    vm.deal(from, value);
    uint256 before = gasleft();
    vm.prank(from);
    (ret, out) = addr.call{value: value, gas: request_gas}(data);
    uint256 used = before - gasleft();
    if (!ret) {
      assertEq(out.length, 0, "expected no return data");
      assertLt(used, request_gas / 2, "expected a revert with gas left");
    }
  }

  function reverts(bytes memory data, uint256 value) internal returns (bool) {
    (bool ret,) = send(address(this), data, value);
    return !ret;
  }

  // checkRejected sends a request that the contract must reject, verifying it
  // reverts with no data, writes no storage, logs nothing, and keeps no funds.
  function checkRejected(address from, bytes memory req, uint256 value, string memory err) internal {
    uint256 balance = addr.balance;
    vm.record();
    vm.recordLogs();
    (bool ret,) = send(from, req, value);
    assertEq(ret, false, err);

    (, bytes32[] memory writes) = vm.accesses(addr);
    assertEq(writes.length, 0, err);
    assertEq(vm.getRecordedLogs().length, 0, err);
    assertEq(addr.balance, balance, err);
  }

  function checkRejected(address from, bytes memory req, uint256 value) internal {
    checkRejected(from, req, value, "expected request to fail");
  }

  // runtime returns the runtime code under test.
  function runtime() internal view returns (bytes memory code) {
    if (vm.envExists(runtimeEnv())) {
      code = vm.envBytes(runtimeEnv());
    } else {
      code = readHex(string.concat("bytecode/", bytecodeDir(), "/main.hex"));
    }
    assertGt(code.length, 0, "no runtime code");
  }

  function makeRecord(address from, bytes memory req) internal pure returns (bytes memory) {
    return abi.encodePacked(from, slice(req, 0, inputSize()));
  }

  function flip(bytes memory data, uint256 idx) internal pure returns (bytes memory out) {
    out = bytes.concat(data);
    out[idx] = out[idx] ^ 0x01;
  }

  function deploy(bytes memory code) internal returns (address deployed) {
    assembly {
      deployed := create(0, add(code, 32), mload(code))
    }
    assertTrue(deployed != address(0), "deployment failed");
  }

  function readHex(string memory path) internal view returns (bytes memory) {
    return vm.parseBytes(vm.readFile(path));
  }

  function getCurrentFee() internal view returns (uint256) {
    (bool ok, bytes memory data) = addr.staticcall{gas: request_gas}("");
    assertTrue(ok, "expected the fee getter to succeed");
    assertEq(data.length, 32, "expected a word");
    return uint256(bytes32(data));
  }

  function systemCall() internal returns (bytes memory) {
    vm.prank(sysaddr);
    (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}("");
    assertEq(ret, true, "system call failed");
    return data;
  }

  // --------------------------------------------------------------------------
  // real leanXMSS verifier smoke fixture (ethereum/lean-xmss PR #31) ---------
  // --------------------------------------------------------------------------

  // etchRealVerifier installs the 761-byte standalone leanXMSS verifier runtime
  // from ethereum/lean-xmss (evm/bytecode/leanxmss.hex) at verifier_addr.
  function etchRealVerifier() internal {
    bytes memory code = hex"346102f5573660e4116102f5575f3560e01c6334e1d19d186102f5576004358060a01b6024358060a01b9091176044358060201c9091176084358060401b90911760a43560c018176102f55760c4358060401c6102f5578060e40136106102f5576108d4186102ed578160a01b1760705260e4355f52816014529160285272126c65616e584d53533a68333277345431363060601b603c5260643560505290607c5f208060601c7333333333333333333333333333333333333333338160021c81169116018060041c01730f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f1673010101010101010101010101010101010101010102600c1a60a0186102ed578160101c83178260f01b815f5280600260b01b176020528160505280600160b01b176070528160a0528060c05261011052620100001760f0525f5f5b828160021c1a8060011c8116918360f801358360401661018b578260801661017f57826040166101725760ca528060c553603e60a0205b607a5280607553603e6050205b602a5280602553603e5f205b8461011a01526001018361010c0135836010166101d857826020166101cc57826010166101bf5760ca528060c553603e60a0205b607a5280607553603e6050205b602a5280602553603e5f205b8461012e0152600101836101200135836004166102255782600816610219578260041661020c5760ca528060c553603e60a0205b607a5280607553603e6050205b602a5280602553603e5f205b84610142015260010183610134013583600116610272578260021661026657826001166102595760ca528060c553603e60a0205b607a5280607553603e6050205b602a5280602553603e5f205b84610156015260010191505090605001908060501861013b5750505061066a60f0209162020000175f5260015b8160011c8060b01b8260d01b17602052916001166014029283602a185291603e1882601402610724016014913760525f20916001018060211861029f5750506004351860601c155f5260205ff35b5f5f5260205ff35b5f5ffd";
    assertEq(keccak256(code), leanxmss_runtime_codehash, "unexpected leanxmss bytecode hash");
    vm.etch(verifier_addr, code);
  }

  // smokeRequest returns a real leanXMSS proof-of-possession request signed
  // with ethereum/lean-xmss's evm/xmss.py at leaf 0xa5c37e19 for chainId 31337.
  function smokeRequest() internal pure returns (bytes memory) {
    bytes memory bls = hex"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    bytes memory xmss = hex"1b5f349216cf183c285027570a3ffeb58c6d5d05ec4ba2c6857c8d574c2cc520df3fddd7df1cee71";
    bytes memory extra = pqDataSize() == 80
      ? bytes(hex"a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8")
      : bytes("");
    bytes4 leaf = bytes4(uint32(0xa5c37e19));
    bytes memory sig = bytes.concat(
      hex"e2a8718a45466738f7cfb2fc4c803cd01ebaa934cb1de325568a6c286d3eef69618296504cd500dc6f40d9dcbcff28a46b4091f59f55ac12c9e559064870d9d7b0443be902c1a63d72d03088aaa65930f5e1c53cc29d53614b1cf9e0dda2dc247adedb2ef2e04d97d8c0afb5e18051656c8edf226d6ffe767c90faeda6901f9d8fc69224de8cbcc1ed98d45960e3a80893f90eb9bd4d4a0733a3e0fdbfea128e26add74a2598611e34aeb32e718ef1ac5c441311f34f3a15ce845f25456720c2845e1b64adfe43efb6796a76a257b76947756e5482b9f8e06b9673102795cce1808c1afec734ac7f1e5e930adb78cf796dc90e29801f68baa8a7dfdc586336a3d4d295f9dafa3a4a3649c7bf8b5a56520bde470df5ff55f66172a0a61d4afb074a966d3e3c6157f5610bbaf70680090338dd6d081cbc2ecc746b83fa3e534aa62e88e2578b51da25b310203aa2e767852f4567698f7254ec835a4fa489cef9f7b4b68c58d52d45cc04734dde5fac4acac5058de2ef33562fb691ac64caaaba6f2605bda23abab5cb8de48909dcea474b06ff8e08c35bf1a34df725b9efa08a21db644ebf1c75347cf19174116e6e4a8869b6dcca23a8da1bf06f07d7b94ecee113f2cdc5141b0446b454d98ad1da40bd838d3382dd53fed20e876d37c7161d38c313e31b51e97352f3b3ec247014cca7ab21a0144dbf2bd3c4ef3c38abea7c007f37038f917b95d79e8c0942a8516defd9b8dd51f1758b658d18b64716b06faa8983729a00f423444a27178f45dc03790dd36cd05922e6515207ade8f94850c1e2ac445f6a2a355ef1f3be86bac25e5716c8d16b48cd38f03df7443a672404c3a9580252dddc50e53d3312b003989e5757c17eb83b2a44829fedb10c0eba0316097ea63f4f2e2c9748625b5ebc3a384beba7b17a1554749fc3ec32bb5979895c4a4416726ae2bd687d4013ab5172bc1dc7e632e96413a66c99cf52cf27d152abd1cbe8e5e791bdddea5f94b2f8b4d6d922cf8e5f94651c347b3e64dacd1899723cdcd21f40bf0f0c8f69621040c254185491db9f38f0b6331e887ea17b4f16c8c73b1a2bbd7e093ad1bd864a74e53baf3d218a196dd8c70452a9378987f650f00524e761da244e7647552c59767238abe4b561c50ef154dea4dae40b9a9e66617c74c9f419eaec89582b20966ff8850cd1a08eda72597b6691d9547f4489fbb7c2f4551eb3418c9137422afe3d7f889e2776a1e798f0676bb35e8cc7ffbccaef78a756fc9709ae0392a3759eb3968c6546b6ce641eb9272b6c6d848f644fd3e1125da3990206e01ef9d8ec54b3ffef815d771828563cee7886550807af366562a92d9ec56d111ac3bb1a752a1dc7e1101bef8dfe300aef87c937f0fa82f084f5419492937dcc868ee0d4ef1b9b31f8a8aa42182681ddec6f93a79e3f206ce883cdc1ba8cd1fd1b743dd43937972523d1d0ac09f6eb34590f31866d7cfe147dca41b457d57861e75095fe20563d50c784dbcab0d794778f6732b3a1a245054be97ca3649ba026cf693765fc5a2cecac0b124df590926a1aa3a29fb6573aaf1ba56f30b7ee29909bbaf0e604f0e16879937d02963d074456a7f4ba518bdb331cc222849aceaa167f3e9c126f1889c858a60d3124209133c1afb99eb007bb88b7c87fffa19ccb59800e311af6704dd86e7562e4f08111ecf3c13cdc1ac0bca19b4162102ab2d9239f2af00f36505e4051978e353a1869f51ce56ed63d8af19e9aadd5d309d879226fc9ea1b6ef57793755859503136d79babdc2f14f6a42e2a5e9d41282a52c366bd73bded85392033b374ed463e012d292f3bb78bdc0e3eaaa7d1b837e41fbb1100f78eb339e71d06b1f06fed2d72378774ed1b05d6e2ee8fa0581f87e3031435bb7a5a5449bab8ae350db37e2f10e8a4cae78948a0bc4d8ebd5b43d390d8c84f45c82fdec656f43efce0de1c07906e8dc559d7d4cc7fc961c24463f5f353967611b1105dfd71e805d025a39025d6dfe516d923204e52f801532262666b7ed88ee29f925bc6a98c32f6d50d3113164f89da394b33816f74e317c9b2eb5e5546f996f9764e70e2ee2ce58868e8dc19e873989e9b8b14b12f6e3d0a6183aae78b598d943e11e6e8d4c44135a8a46c03446d853ff29e51e79245c6ecd040f9fe7944bb574af809f0c556b9b7a1ae06541cee593642053d1b500e132426d1bc82ba92440685df0221a62b9205e7da873980fc98f1f8b946a52bed91bac69e3d47a7c70fcad222aa066c4022a7d7a3d338607f54d6299a261f040f7f6c99a602b233d44c3e755ad91b7502ec90cf801203038f859ff0613118b84d191aba70eb593920c6d3dbf9fe4e69b5d6ae90e52195b287ea9d798a1ebbd0766f0d047abfd95dfe2655cef21d61d3653b0f7d35b9f597f223aa787149ab1e68823badec475e38cd41615647a8b7272fa06228190061cab87253601e797b581c1dfed81a069ecfe128baf1a945f318a9152220a5f66e723c2e75f4c00e382bc3dad5ad37fff50de80b7f14de9b7e50cc8dabb15b0a4633144288778135e0781fb2036d2a4ec94ff80f7f1aa36a9bdb2e03bb69f399a12e7076aab58529238250e82a7e6606bc23e0836213ded348365656ad3ff4687b61ee13ee09d70420a0e059b25ec9718bb5b10f8eb0b75044f53c5f39d9e05140f274c3c7bad8dd6d5685b72d56bc3ee2abe338e39fbdf6805b19f240dbf54d7c26151cceca84c24c4f135db4a184c761ab9618646ad40129110d95fcab5ea0a1ef52f274fd64e7ba3804263b8243d44033ca5d58c76f5738eb73dc3f3296be300981c509109a06852dd32b186f96d96afbb12b1236d6fc2bba117a5bacb116f4b2437db6d9f280e99286a72f2f71084c6c3c5068522500494def9fd30abfced439708013d593832a02c7919620170d05eca5a6e41eeda697d12bff51a26ca6f4355578b390eb3d377536dceda286151210d8edea90af3f62ecc0fffc3ea08aee98f906681014ad9dc1eafd145fcc4259ba77ba3acc48ef9af3ea3a18b08d4612b8f54a5fb080a1eeb65cb414e10d66a0be599d73be84fb1c43978c8a7731490d8cd5190cf254d30899365857573316545072a7a2967292ad38d3181e731cb851e0b54bc4444a67313c20ad8a7af1a91fc2e4ed18310f24e572a53f2630b5859c"
    );
    return bytes.concat(bls, xmss, extra, leaf, sig);
  }
}

contract PQValidatorRegistrationTest is PQRegistrationTest {
  function bytecodeDir() internal pure override returns (string memory) {
    return "pq_validator_registrations";
  }

  function runtimeEnv() internal pure override returns (string memory) {
    return "PQ_VALIDATOR_REGISTRATIONS_RUNTIME";
  }

  function pqDataSize() internal pure override returns (uint256) {
    return 80;
  }

  function maxPerBlock() internal pure override returns (uint256) {
    return 1024;
  }

  // testUnsignedData checks that the proof doesn't sign the trailing 40 bytes
  // of pq_data: a request registers under the real verifier with those bytes at
  // zero, at 0xff and at other values, and the record carries the exact bytes.
  function testUnsignedData() public {
    etchRealVerifier();
    vm.chainId(31337);

    bytes[3] memory values = [
      new bytes(40),
      bytes.concat(bytes32(type(uint256).max), bytes8(type(uint64).max)),
      bytes.concat(keccak256("other values"), bytes8(keccak256("other values tail")))
    ];
    for (uint256 i = 0; i < values.length; i++) {
      assertEq(values[i].length, inputSize() - signed_size);
      bytes memory req = smokeRequest();
      for (uint256 k = 0; k < values[i].length; k++) {
        req[signed_size + k] = values[i][k];
      }
      addRequest(address(this), req, registration_fee);
      assertEq(systemCall(), makeRecord(address(this), req), "unexpected record");
    }
  }

  // testProofForBothContracts checks that one real leanXMSS proof registers a
  // key in both the validator and builder contracts.
  function testProofForBothContracts() public {
    etchRealVerifier();
    vm.chainId(31337);

    address builders = 0x000000000000000000000000000000000000CcCc;
    vm.etch(builders, readHex("bytecode/pq_builder_registrations/main.hex"));

    bytes memory req = smokeRequest();
    addRequest(address(this), req, registration_fee);

    // The builder request has no extra 40 bytes between xmss_pubkey and proof.
    bytes memory builderReq = bytes.concat(slice(req, 0, signed_size), slice(req, inputSize(), proof_size));
    vm.deal(address(this), registration_fee);
    (bool ret,) = builders.call{value: registration_fee, gas: request_gas}(builderReq);
    assertEq(ret, true, "expected the builder request to succeed");
  }
}

contract PQBuilderRegistrationTest is PQRegistrationTest {
  function bytecodeDir() internal pure override returns (string memory) {
    return "pq_builder_registrations";
  }

  function runtimeEnv() internal pure override returns (string memory) {
    return "PQ_BUILDER_REGISTRATIONS_RUNTIME";
  }

  function pqDataSize() internal pure override returns (uint256) {
    return 40;
  }

  function maxPerBlock() internal pure override returns (uint256) {
    return 1024;
  }
}
