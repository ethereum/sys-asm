// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./Test.sol";
import {Vm} from "forge-std/Vm.sol";

// Slot 0 holds the inhibitor while the queue is disabled, and zero otherwise.
// Slot 1 is unused so the queue starts at the same slot as in the other
// request contracts. Both contracts charge no fee (msg.value == 0) and have no
// fee getter.
uint256 constant inhibitor_slot = 0;
uint256 constant unused_slot = 1;
uint256 constant inhibitor = type(uint256).max;

// EIP-7997 CREATE2 deployment salts and addresses for the EIP-8483 contracts
// (see scripts/pq_verifier_addr.sh).
address constant eip7997_factory = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
bytes32 constant validator_salt = bytes32(uint256(79058036));
address constant validator_addr = 0x49712d0f0EB49256e45299F9b50F1Df6080A8483;
bytes32 constant builder_salt = bytes32(uint256(58387999));
address constant builder_addr = 0x6314E499445033fc9Cd5facdde35275e550B8483;
bytes32 constant verifier_salt = bytes32(uint256(8465200));
address constant verifier_addr = 0xF6CC809047689a1aDf3cee4F53D6F1aA980c8483;

uint256 constant pubkey_size = 48;
uint256 constant xmss_pubkey_size = 40; // P (20) ++ root (20)
uint256 constant signed_size = pubkey_size + xmss_pubkey_size; // 88 bytes
uint256 constant message_size = 40; // m0 (32) ++ 0x00 * 8
uint256 constant proof_size = 2264; // e (4, BE) ++ R (20) ++ 80*20 ++ 32*20
uint256 constant verifier_calldata_size = 2596; // 4 + 3*32 + 96 (pk) + 96 (message) + 2304 (sig)
uint256 constant consolidation_size = 128; // pubkey (48) ++ 0x00*32 ++ target_pubkey (48)
uint256 constant system_call_gas_limit = 30_000_000;

// The gas a request gets when a test checks how much of it is left. A call
// that reverts leaves most of it, and a halt takes all of it.
uint256 constant request_gas = 30_000_000;

bytes32 constant legacy_pop_domain = keccak256("leanXMSS registration proof of possession v1");
bytes32 constant validator_pop_domain = keccak256("leanXMSS validator registration proof of possession v1");
bytes32 constant builder_pop_domain = keccak256("leanXMSS builder registration proof of possession v1");
bytes4 constant verify_selector = bytes4(keccak256("verify(bytes,bytes,bytes)"));

// Pinned keccak256 of ethereum/lean-xmss evm/bytecode/leanxmss.hex (780 bytes).
bytes32 constant leanxmss_runtime_codehash = 0xd3ac6a26159bcd73f8cca31bc226f7d03d16c3ade23630c7f7f2073e1a85a560;

// MockLeanXmssVerifier stands in at verifier_addr for the queue/value/interface
// tests. Its fallback runs under STATICCALL, checks canonical ABI encoding of
// verify(bytes,bytes,bytes), optionally verifies an exact
// expected calldata hash, and simulates return/error modes.
contract MockLeanXmssVerifier {
  enum Mode {
    Accept,
    Reject,
    RevertEmpty,
    RevertData,
    RevertWordOne,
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
    if (m == Mode.RevertWordOne) {
      // Reverts with the exact 32-byte word 1 so a buggy caller that omits the
      // staticcall success check would see returndatasize == 32 and mload(0) == 1.
      assembly {
        mstore(0, 1)
        revert(0, 32)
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

    // Validate canonical 2596-byte ABI payload for
    // verify(bytes pk, bytes message, bytes sig).
    bool ok = msg.data.length == verifier_calldata_size && bytes4(msg.data[0:4]) == verify_selector;
    if (ok) {
      uint256 pkOff;
      uint256 msgOff;
      uint256 sigOff;
      uint256 pkLen;
      uint256 pkPad;
      uint256 msgLen;
      uint256 msgTail;
      uint256 sigLen;
      uint256 sigPad;
      assembly {
        pkOff := calldataload(0x04)
        msgOff := calldataload(0x24)
        sigOff := calldataload(0x44)
        pkLen := calldataload(0x64)
        // Bytes [0xac, 0xc4) are the 24 zero-padding bytes of pk.
        pkPad := shr(64, calldataload(0xac))
        msgLen := calldataload(0xc4)
        // Bytes [0x104, 0x124) are m1 (8 zero bytes) ++ 24 zero-padding bytes of message.
        msgTail := calldataload(0x104)
        sigLen := calldataload(0x124)
        // Bytes [0xa1c, 0xa24) are the trailing 8 zero-padding bytes of sig.
        sigPad := shr(192, calldataload(0xa1c))
      }
      ok = pkOff == 0x60
        && msgOff == 0xc0
        && sigOff == 0x120
        && pkLen == xmss_pubkey_size
        && pkPad == 0
        && msgLen == message_size
        && msgTail == 0
        && sigLen == proof_size
        && sigPad == 0;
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
// one for validators and the one for builders. Validators carry 80 bytes of
// pq_data plus a 2-byte sweep_threshold (and accept 128-byte consolidations);
// builders carry 40 bytes of pq_data and no sweep_threshold or consolidations.
//
// Both contracts verify proofs of possession by STATICCALLing the standalone
// leanXMSS verifier at verifier_addr. Most tests etch MockLeanXmssVerifier at
// verifier_addr to verify the queue, value, inhibitor, and exact STATICCALL ABI
// contract; testRealVerifierSmoke deploys bytecode/lean-xmss/leanxmss_initcode.hex
// through the EIP-7997 factory with verifier_salt and tests a real signed proof
// end to end.
abstract contract PQRegistrationTest is Test {
  bytes templateSig;

  function setUp() public {
    vm.etch(addr, runtime());
    MockLeanXmssVerifier mockImpl = new MockLeanXmssVerifier();
    vm.etch(verifier_addr, address(mockImpl).code);

    templateSig = makeSignature(0, 0x04030201);
  }

  function mockVerifier() internal pure returns (MockLeanXmssVerifier) {
    return MockLeanXmssVerifier(payable(verifier_addr));
  }

  // --------------------------------------------------------------------------
  // parameters ---------------------------------------------------------------
  // --------------------------------------------------------------------------

  function bytecodeDir() internal pure virtual returns (string memory);
  function runtimeEnv() internal pure virtual returns (string memory);
  function deploySalt() internal pure virtual returns (bytes32);
  function deployAddr() internal pure virtual returns (address);
  function popDomain() internal pure virtual returns (bytes32);
  function pqDataSize() internal pure virtual returns (uint256);
  function sweepThresholdSize() internal pure virtual returns (uint256);
  function maxPerBlock() internal pure virtual returns (uint256);
  function smokeXmssPubkey() internal pure virtual returns (bytes memory);
  function smokeSignature() internal pure virtual returns (bytes memory);

  function dataSize() internal pure returns (uint256) {
    return pubkey_size + pqDataSize();
  }

  function inputSize() internal pure returns (uint256) {
    return dataSize() + sweepThresholdSize();
  }

  function recordSize() internal pure returns (uint256) {
    return 20 + inputSize();
  }

  // slotsPerItem is one slot for the source address (plus sweep_threshold in
  // the top 2 bytes for validators), plus (pubkey ++ pq_data) in 32-byte words.
  function slotsPerItem() internal pure returns (uint256) {
    return 1 + (dataSize() + 31) / 32;
  }

  // --------------------------------------------------------------------------
  // requests -----------------------------------------------------------------
  // --------------------------------------------------------------------------

  // testInvalidRequest checks that common invalid requests are rejected.
  function testInvalidRequest() public {
    bytes memory req = makeRequest(0);

    checkRejected(address(this), "", 0, "empty calldata");
    checkRejected(address(this), hex"1234", 0, "request too small");
    checkRejected(address(this), slice(req, 0, inputSize()), 0, "input without the proof");
    checkRejected(address(this), slice(req, inputSize(), proof_size), 0, "proof without the input");
    checkRejected(address(this), slice(req, 0, req.length - 1), 0, "one byte short");
    checkRejected(address(this), bytes.concat(req, hex"00"), 0, "one byte long");
    checkRejected(address(this), bytes.concat(hex"deadbeef", req), 0, "ABI-style call (4-byte selector prefix)");
    checkRejected(address(this), req, 1, "1 wei value");
    checkRejected(address(this), req, 0.0005 ether, "0.0005 ether value");
    checkRejected(address(this), req, 1 ether, "1 ether value");

    assertStorage(inhibitor_slot, 0, "expected inhibitor slot unchanged");
    assertStorage(unused_slot, 0, "expected unused slot unchanged");
    assertStorage(queue_tail_slot, 0, "expected no requests enqueued");
    assertEq(addr.balance, 0, "expected zero contract balance");
  }

  // testRequest verifies a single request is accepted, logged (with big-endian
  // sweep_threshold) and dequeued (with little-endian sweep_threshold)
  // successfully, and that the proof is neither stored nor logged.
  function testRequest() public {
    bytes memory req = makeRequest(1);
    bytes memory logRecord = makeLogRecord(address(this), req);
    bytes memory dequeueRecord = makeDequeueRecord(address(this), req);
    assertEq(logRecord.length, recordSize());
    assertEq(dequeueRecord.length, recordSize());

    vm.expectEmitAnonymous(false, false, false, false, true);
    assembly {
      log0(add(logRecord, 32), mload(logRecord))
    }

    addRequest(address(this), req);
    assertStorage(inhibitor_slot, 0, "a request changed the inhibitor slot");
    assertStorage(unused_slot, 0, "a request changed the unused slot");
    assertEq(addr.balance, 0, "expected zero contract balance");

    // Nothing is written past the request's slots. When dataSize is not a
    // multiple of 32, trailing bytes in the last slot must be zero (no proof
    // bytes leaked into storage).
    uint256 last = queue_storage_offset + slotsPerItem() - 1;
    uint256 trailing = (slotsPerItem() - 1) * 32 - dataSize();
    if (trailing > 0) {
      uint256 mask = (uint256(1) << (8 * trailing)) - 1;
      assertEq(load(last) & mask, 0, "proof bytes in the last slot");
    }
    assertStorage(last + 1, 0, "unexpected write past the request");

    bytes memory out = systemCall();
    assertEq(out, dequeueRecord, "unexpected record");
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    assertStorage(inhibitor_slot, 0, "expected inhibitor slot zero");
    assertStorage(unused_slot, 0, "expected unused slot zero");
    checkRejected(address(this), "", 0, "empty calldata must revert");
  }

  // testRequestRecordsCaller verifies the recorded source_address is the
  // caller, the field the consensus layer checks against the owner.
  function testRequestRecordsCaller() public {
    address caller = 0xCAfEcAfeCAfECaFeCaFecaFecaFECafECafeCaFe;
    bytes memory req = makeRequest(2);
    addRequest(caller, req);

    bytes memory out = systemCall();
    assertEq(address(bytes20(slice(out, 0, 20))), caller, "source_address must be the caller");
    assertEq(out, makeDequeueRecord(caller, req), "unexpected dequeued record");
  }

  // testNonZeroValueRejected verifies that sending any non-zero ETH value
  // reverts with empty data, no storage reads/writes (callvalue is checked
  // before reading slot 0), no logs, and no balance kept across registration,
  // empty calldata, and invalid calldata lengths.
  function testNonZeroValueRejected() public {
    bytes memory req = makeRequest(0);
    uint256[3] memory badValues = [uint256(1), 0.0005 ether, 1 ether];
    for (uint256 i = 0; i < badValues.length; i++) {
      uint256 val = badValues[i];
      bytes[4] memory inputs = [req, bytes(""), bytes(hex"1234"), slice(req, 0, req.length - 1)];
      for (uint256 j = 0; j < inputs.length; j++) {
        vm.record();
        checkRejected(address(this), inputs[j], val, "non-zero value must revert");
        (bytes32[] memory reads,) = vm.accesses(addr);
        assertEq(reads.length, 0, "non-zero value revert must not read storage");
      }
    }
    assertEq(addr.balance, 0, "contract must not retain any ETH");
  }

  // testEmptyCalldataRejected verifies that empty calldata from any non-system
  // caller reverts with empty data, with zero or non-zero value, whether the
  // inhibitor is clear or set (there is no fee getter).
  function testEmptyCalldataRejected() public {
    uint256[4] memory values = [uint256(0), 1, 0.0005 ether, 1 ether];
    for (uint256 i = 0; i < values.length; i++) {
      checkRejected(address(this), "", values[i], "empty calldata must revert while queue is open");
    }
    (bool ok, bytes memory ret) = addr.staticcall{gas: request_gas}("");
    assertFalse(ok, "empty staticcall must revert while queue is open");
    assertEq(ret.length, 0, "empty staticcall must return empty data");

    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor));
    for (uint256 i = 0; i < values.length; i++) {
      checkRejected(address(this), "", values[i], "empty calldata must revert while queue is inhibited");
    }
    (ok, ret) = addr.staticcall{gas: request_gas}("");
    assertFalse(ok, "empty staticcall must revert while queue is inhibited");
    assertEq(ret.length, 0, "empty staticcall must return empty data while inhibited");
    assertEq(addr.balance, 0, "contract must not retain any ETH");
  }

  // testRequestWrites checks that a request writes only the queue tail and its
  // own slots (leaving slot 0 and unused slot 1 untouched), and that the
  // contract logs only the record.
  function testRequestWrites() public {
    for (uint256 i = 0; i < 3; i++) {
      bytes memory req = makeRequest(i);
      vm.record();
      vm.recordLogs();
      (bool ret,) = send(address(this), req, 0);
      assertEq(ret, true, "expected call to succeed");

      uint256 first = queue_storage_offset + i * slotsPerItem();
      (, bytes32[] memory writes) = vm.accesses(addr);
      for (uint256 w = 0; w < writes.length; w++) {
        uint256 slot = uint256(writes[w]);
        assertTrue(slot == queue_tail_slot || (slot >= first && slot < first + slotsPerItem()), "unexpected slot written");
      }

      Vm.Log[] memory logs = vm.getRecordedLogs();
      uint256 count = 0;
      for (uint256 l = 0; l < logs.length; l++) {
        if (logs[l].emitter != addr) {
          continue;
        }
        assertEq(logs[l].topics.length, 0, "unexpected log topics");
        assertEq(logs[l].data, makeLogRecord(address(this), req), "unexpected log data");
        count++;
      }
      assertEq(count, 1, "expected one log");
    }
  }

  // testRequestSize checks that invalid calldata sizes (including 0) are
  // rejected. (Note: makeRequest(0) has non-zero pq_data[0:32], so 128 bytes
  // also reverts on the validator consolidation path.)
  function testRequestSize() public {
    bytes memory req = makeRequest(0);
    uint256[10] memory sizes = [
      uint256(0),
      1,
      20,
      pubkey_size,
      signed_size,
      dataSize(),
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
      checkRejected(address(this), data, 0, "unexpected size accepted with zero value");
      checkRejected(address(this), data, 1, "unexpected size accepted with 1 wei");
      checkRejected(address(this), data, 0.0005 ether, "unexpected size accepted with 0.0005 ether");
    }
  }

  // testFuzzRequestSize rejects any registration-prefixed calldata (including
  // empty calldata) whose length differs from REQUEST_SIZE.
  function testFuzzRequestSize(uint256 x, uint256 size) public {
    bytes memory req = makeRequest(x);
    size = bound(size, 0, 4 * req.length);
    vm.assume(size != req.length);
    if (size > req.length) {
      req = bytes.concat(req, new bytes(size - req.length));
    }
    assembly ("memory-safe") {
      mstore(req, size)
    }
    assertTrue(reverts(req, 0), "expected request with zero value to fail");
    assertTrue(reverts(req, 1), "expected request with 1 wei to fail");
    assertTrue(reverts(req, 0.0005 ether), "expected request with 0.0005 ether to fail");
  }

  // --------------------------------------------------------------------------
  // verifier STATICCALL interface --------------------------------------------
  // --------------------------------------------------------------------------

  // testVerifierCalldata verifies that the contract forwards the exact
  // canonical 2596-byte ABI encoding of
  // verify(pk, message, sig) to verifier_addr across distinct keys,
  // big-endian leaf indices (0, 0x04030201, 0xffffffff), unique full
  // signatures, and chain ids.
  function testVerifierCalldata() public {
    assertEq(validator_pop_domain, 0xb9052fef9c1d7bf181bb4b7cc035611927d16315c98efa9cb0ab1b20d9ce5333, "unexpected validator PoP domain");
    assertEq(builder_pop_domain, 0x5654fdebb59ef4357514dda715e61c6b234b1eb45090e015c2c2b3d0d7bac873, "unexpected builder PoP domain");

    uint32[3] memory leaves = [uint32(0), uint32(0x04030201), type(uint32).max];
    uint256[3] memory chains = [uint256(31337), uint256(1), type(uint64).max];

    for (uint256 i = 0; i < leaves.length; i++) {
      vm.chainId(chains[i]);
      bytes memory req = makeUniqueRequest(100 + i, leaves[i]);
      bytes memory expectedCd = expectedVerifierCalldata(req);
      assertEq(expectedCd.length, verifier_calldata_size);

      mockVerifier().setExpectedCalldataHash(keccak256(expectedCd));
      vm.expectCall(verifier_addr, 0, expectedCd);
      addRequest(sender(i), req);

      // A single-byte mismatch in expected calldata must be detected.
      mockVerifier().setExpectedCalldataHash(keccak256(flip(expectedCd, 100)));
      checkRejected(sender(i), req, 0, "mismatched verifier calldata should fail");
    }
    mockVerifier().setExpectedCalldataHash(bytes32(0));
  }

  // testVerifierRejected verifies that false, empty revert, revert with data,
  // and revert with the exact 32-byte word 1 from the verifier all revert the
  // registration with no return data, no storage writes, no logs, and no
  // balance kept.
  function testVerifierRejected() public {
    bytes memory req = makeRequest(0);
    MockLeanXmssVerifier.Mode[4] memory modes = [
      MockLeanXmssVerifier.Mode.Reject,
      MockLeanXmssVerifier.Mode.RevertEmpty,
      MockLeanXmssVerifier.Mode.RevertData,
      MockLeanXmssVerifier.Mode.RevertWordOne
    ];
    for (uint256 i = 0; i < modes.length; i++) {
      mockVerifier().setMode(modes[i]);
      checkRejected(address(this), req, 0, "verifier rejection must revert request");
    }
  }

  // testVerifierEmptyAccount verifies that calling an undeployed verifier
  // (no code at verifier_addr, where STATICCALL succeeds with returndatasize 0)
  // reverts the registration.
  function testVerifierEmptyAccount() public {
    vm.etch(verifier_addr, "");
    checkRejected(address(this), makeRequest(0), 0, "empty verifier must revert request");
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
      checkRejected(address(this), req, 0, "malformed verifier return must revert");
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
    // StateChangeDuringStaticCall consumes all gas forwarded to the subcall
    // (63/64 of the frame), so we check revert/no-effects directly instead of
    // send()'s < request_gas/2 heuristic.
    (bool ret, bytes memory out) = addr.call{gas: 1_000_000}(req);
    assertEq(ret, false, "verifier sstore must fail under STATICCALL");
    assertEq(out.length, 0, "expected no return data");
    assertEq(vm.load(verifier_addr, bytes32(uint256(0xff))), bytes32(0), "verifier storage must stay unchanged");
    (, bytes32[] memory writes) = vm.accesses(addr);
    assertEq(writes.length, 0, "expected no storage writes");
    assertEq(vm.getRecordedLogs().length, 0, "expected no logs");
    assertEq(addr.balance, balance, "expected balance unchanged");
  }

  // testVerifierNotCalledOnEarlyReject checks that non-zero value, empty
  // calldata, wrong size, and inhibited queue all revert before invoking the
  // verifier.
  function testVerifierNotCalledOnEarlyReject() public {
    bytes memory req = makeRequest(0);
    mockVerifier().setMode(MockLeanXmssVerifier.Mode.Accept);

    // Counted expectCall applies across all calls below: none may call verifier_addr.
    vm.expectCall(verifier_addr, bytes(""), 0);

    // Non-zero value.
    checkRejected(address(this), req, 1, "non-zero value (1 wei)");
    checkRejected(address(this), req, 0.0005 ether, "non-zero value (0.0005 ether)");
    checkRejected(address(this), req, 1 ether, "non-zero value (1 ether)");

    // Empty calldata.
    checkRejected(address(this), "", 0, "empty calldata");
    checkRejected(address(this), "", 1, "empty calldata with value");

    // Wrong calldata size.
    checkRejected(address(this), slice(req, 0, req.length - 1), 0, "short calldata");

    // Inhibitor active.
    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor));
    checkRejected(address(this), req, 0, "inhibited queue");
    checkRejected(address(this), req, 1, "inhibited queue with value");
  }

  // testRealVerifierSmoke deploys bytecode/lean-xmss/leanxmss_initcode.hex
  // through the EIP-7997 CREATE2 factory (bytecode/factory/main.hex) with
  // verifier_salt, verifies it lands at verifier_addr with runtime equal
  // to bytecode/lean-xmss/leanxmss.hex, and runs a real signed proof at leaf
  // 0x04030201 (big-endian 0x04030201 inside the 2264-byte signature) end
  // to end, plus negative checks on mutated fields, little-endian leaf index,
  // swapped P/root public key halves, and wrong chain id.
  function testRealVerifierSmoke() public {
    deployRealVerifier();
    vm.chainId(31337);

    bytes memory req = smokeRequest();
    addRequest(address(this), req);
    assertEq(systemCall(), makeDequeueRecord(address(this), req), "unexpected smoke record");

    // Single-bit flips across bls_pubkey, P, root, all 4 bytes of the
    // big-endian leaf index (sig[0:4]), randomizer R (sig[4]), a chain
    // value (sig[24]), and a Merkle sibling (sig[1624]) must all be rejected.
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
      inputSize() + 4,
      inputSize() + 24,
      inputSize() + 1624
    ];
    for (uint256 i = 0; i < flipOffsets.length; i++) {
      checkRejected(address(this), flip(req, flipOffsets[i]), 0, "mutated smoke proof must fail");
    }

    // Swapping the 4-byte leaf index from big-endian (04030201) to
    // little-endian (01020304) must fail verification.
    bytes memory leLeafReq = bytes.concat(req);
    leLeafReq[inputSize() + 0] = 0x01;
    leLeafReq[inputSize() + 1] = 0x02;
    leLeafReq[inputSize() + 2] = 0x03;
    leLeafReq[inputSize() + 3] = 0x04;
    checkRejected(address(this), leLeafReq, 0, "little-endian leaf index must fail");

    // Swapping the 40-byte public key from P || root to root || P must fail verification.
    bytes memory swappedPkReq = bytes.concat(req);
    for (uint256 k = 0; k < 20; k++) {
      swappedPkReq[pubkey_size + k] = req[pubkey_size + 20 + k];
      swappedPkReq[pubkey_size + 20 + k] = req[pubkey_size + k];
    }
    checkRejected(address(this), swappedPkReq, 0, "swapped P/root public key must fail");

    // Wrong chain id changes m0 and must fail verification.
    vm.chainId(1);
    checkRejected(address(this), req, 0, "wrong chain id must fail");
  }

  // testLegacyDomainProofRejected retains the devnet-1 shared-domain smoke
  // proof as a positive direct-verifier control, then confirms this contract
  // invokes the verifier with its role-specific domain and rejects the legacy
  // proof.
  function testLegacyDomainProofRejected() public {
    deployRealVerifier();
    vm.chainId(31337);

    bytes memory legacyReq = legacySmokeRequest();
    bytes memory directCd = expectedVerifierCalldataWithDomain(legacyReq, legacy_pop_domain, inputSize());
    (bool ok, bytes memory ret) = verifier_addr.staticcall(directCd);
    assertTrue(ok, "direct verifier call failed");
    assertEq(ret, abi.encode(uint256(1)), "legacy smoke vector must verify directly under legacy domain");

    // Rule out early rejection: the contract must call verifier_addr with its
    // own role domain and revert when the verifier returns false.
    vm.expectCall(verifier_addr, 0, expectedVerifierCalldata(legacyReq));
    checkRejected(address(this), legacyReq, 0, "legacy shared-domain proof must be rejected");
  }

  // --------------------------------------------------------------------------
  // deployment, zero fee and queue draining ----------------------------------
  // --------------------------------------------------------------------------

  // testDeployment checks that the constructor is non-payable, deploys the
  // runtime code and writes no storage, so the inhibitor slot is zero and the
  // contract takes zero-value requests as soon as it is deployed while
  // rejecting empty calldata and any non-zero value.
  function testDeployment() public {
    vm.skip(vm.envExists(runtimeEnv()), "the runtime code is from the environment");
    bytes memory initcode = readHex(string.concat("bytecode/", bytecodeDir(), "/ctor.hex"));

    // Non-payable constructor must reject any non-zero value.
    uint256[3] memory badValues = [uint256(1), 0.0005 ether, 1 ether];
    for (uint256 i = 0; i < badValues.length; i++) {
      uint256 val = badValues[i];
      vm.deal(address(this), val);
      uint256 balBefore = address(this).balance;
      address failed;
      uint256 retSize;
      assembly {
        failed := create(val, add(initcode, 32), mload(initcode))
        retSize := returndatasize()
      }
      assertEq(failed, address(0), "constructor must revert with non-zero callvalue");
      assertEq(retSize, 0, "failed constructor must return empty revert data");
      assertEq(address(this).balance, balBefore, "failed constructor must not consume value");
    }

    vm.record();
    address deployed = deploy(initcode);
    (, bytes32[] memory writes) = vm.accesses(deployed);
    assertEq(writes.length, 0, "constructor must write no storage");
    assertEq(deployed.code, addr.code);
    for (uint256 slot = 0; slot < queue_storage_offset + slotsPerItem(); slot++) {
      assertEq(vm.load(deployed, bytes32(slot)), bytes32(0), "expected no storage written");
    }

    (bool ret, bytes memory data) = deployed.call{gas: request_gas}("");
    assertEq(ret, false, "expected empty calldata to revert");
    assertEq(data.length, 0, "expected empty return data on empty calldata revert");
    for (uint256 i = 0; i < badValues.length; i++) {
      vm.deal(address(this), badValues[i]);
      (ret, data) = deployed.call{value: badValues[i], gas: request_gas}(makeRequest(0));
      assertEq(ret, false, "expected non-zero value request to fail");
      assertEq(data.length, 0, "expected empty return data on non-zero value revert");
    }
    (ret, data) = deployed.call{gas: request_gas}(makeRequest(0));
    assertEq(ret, true, "expected zero-value request to succeed");
    assertEq(data.length, 0, "expected empty return data on success");
    assertEq(deployed.balance, 0, "expected zero balance on deployed contract");
  }

  // testCreate2Deployment checks that deploying ctor.hex through the EIP-7997
  // CREATE2 factory rejects non-zero value (tested before deployment to rule
  // out address collisions), then lands at deployAddr() with the expected
  // runtime code and zero storage writes.
  function testCreate2Deployment() public {
    vm.skip(vm.envExists(runtimeEnv()), "the runtime code is from the environment");
    vm.etch(eip7997_factory, readHex("bytecode/factory/main.hex"));
    bytes memory initcode = readHex(string.concat("bytecode/", bytecodeDir(), "/ctor.hex"));
    bytes memory payload = bytes.concat(deploySalt(), initcode);

    uint256[3] memory badValues = [uint256(1), 0.0005 ether, 1 ether];
    for (uint256 i = 0; i < badValues.length; i++) {
      uint256 val = badValues[i];
      vm.deal(address(this), val);
      uint256 balBefore = address(this).balance;
      (bool okVal, bytes memory retVal) = eip7997_factory.call{value: val}(payload);
      assertFalse(okVal, "EIP-7997 deployment with non-zero value must revert");
      assertEq(retVal.length, 0, "expected no return data on failed CREATE2");
      assertEq(deployAddr().code.length, 0, "failed CREATE2 must not deploy code");
      assertEq(deployAddr().balance, 0, "failed CREATE2 must not fund target");
      assertEq(eip7997_factory.balance, 0, "failed CREATE2 must not fund factory");
      assertEq(address(this).balance, balBefore, "failed CREATE2 must refund value");
    }

    vm.record();
    (bool ok, bytes memory ret) = eip7997_factory.call(payload);
    assertTrue(ok, "EIP-7997 deployment failed");
    assertEq(ret.length, 20, "expected 20-byte deployed address");
    address deployed = address(bytes20(ret));
    assertEq(deployed, deployAddr(), "unexpected EIP-7997 contract address");
    assertEq(deployed.code, addr.code, "deployed runtime mismatch");
    (, bytes32[] memory writes) = vm.accesses(deployed);
    assertEq(writes.length, 0, "CREATE2 constructor must write no storage");
  }

  // testZeroFeeAcrossBlocks checks that every request requires zero value,
  // regardless of request count, block progression or system calls, and that
  // slot 0 and unused slot 1 stay zero.
  function testZeroFeeAcrossBlocks() public {
    uint256 count = 20;
    for (uint256 i = 0; i < count; i++) {
      checkRejected(sender(i), "", 0, "empty calldata must revert");
      checkRejected(sender(i), makeRequest(i), 1);
      checkRejected(sender(i), makeRequest(i), 0.0005 ether);
      addRequest(sender(i), makeRequest(i));
    }

    vm.roll(block.number + 1000);
    checkRejected(sender(count), "", 0, "empty calldata must revert");
    checkRejected(sender(count), makeRequest(count), 1);
    checkRejected(sender(count), makeRequest(count), 0.0005 ether);
    addRequest(sender(count), makeRequest(count));
    count++;

    assertStorage(inhibitor_slot, 0, "a request changed the inhibitor slot");
    assertStorage(unused_slot, 0, "a request changed the unused slot");
    assertStorage(queue_tail_slot, count, "unexpected tail");
    assertEq(addr.balance, 0, "expected zero contract balance");

    checkRecords(systemCall(), 0, count);
    checkRejected(sender(count), "", 0, "empty calldata must revert after system call");
    checkRejected(sender(count), makeRequest(count), 1);
    checkRejected(sender(count), makeRequest(count), 0.0005 ether);
    addRequest(sender(count), makeRequest(count));
    assertStorage(inhibitor_slot, 0, "expected inhibitor slot zero");
    assertStorage(unused_slot, 0, "expected unused slot zero");
    assertEq(addr.balance, 0, "expected zero contract balance");
  }

  // testFullBlockSystemCall queues more requests than one system call dequeues
  // and verifies that a cold full-block system call fits within the system
  // call gas limit, returns maxPerBlock records in order, and drains the rest
  // on the next system call.
  function testFullBlockSystemCall() public {
    uint256 count = maxPerBlock() + 20;
    for (uint256 i = 0; i < count; i++) {
      addRequest(sender(i), makeRequest(i));
    }
    assertStorage(queue_head_slot, 0, "unexpected head");
    assertStorage(queue_tail_slot, count, "unexpected tail");
    assertStorage(unused_slot, 0, "expected unused slot zero");
    assertEq(addr.balance, 0, "expected zero contract balance");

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

    checkRejected(address(this), "", 0, "empty calldata must revert");
    addRequest(sender(count), makeRequest(count));

    checkRecords(systemCall(), maxPerBlock(), count + 1 - maxPerBlock());
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    assertEq(systemCall().length, 0, "expected an empty queue");

    addRequest(sender(count + 1), makeRequest(count + 1));
    checkRecords(systemCall(), count + 1, 1);
  }

  // --------------------------------------------------------------------------
  // disabling the queue ------------------------------------------------------
  // --------------------------------------------------------------------------

  // testSystemCallWithInput verifies that a system call with non-empty input
  // short-circuits before reading the queue, writes only the inhibitor slot,
  // returns empty data, preserves queued items, and that a subsequent empty
  // system call clears the inhibitor and dequeues the preserved items in FIFO
  // order.
  function testSystemCallWithInput() public {
    uint256 count = 5;
    for (uint256 i = 0; i < count; i++) {
      addRequest(sender(i), makeRequest(i));
    }

    vm.record();
    vm.prank(sysaddr);
    (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}(hex"01");
    (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(addr);
    assertEq(ret, true);
    assertEq(data.length, 0, "short-circuit system call must return empty data");
    assertOnlyInhibitorAccessed(reads, writes);
    assertStorage(inhibitor_slot, inhibitor, "expected inhibitor in slot 0");
    assertStorage(unused_slot, 0, "expected unused slot untouched");
    assertStorage(queue_head_slot, 0, "expected queue head preserved");
    assertStorage(queue_tail_slot, count, "expected queue tail preserved");
    assertEq(addr.balance, 0, "expected zero contract balance");

    checkRejected(address(this), "", 0, "empty calldata must revert while inhibited");
    checkRejected(address(this), makeRequest(count), 0, "inhibited zero-value request must fail");

    // Repeated non-empty system call stays short-circuited and preserves queue pointers.
    vm.record();
    vm.prank(sysaddr);
    (ret, data) = addr.call{gas: system_call_gas_limit}(hex"01");
    (reads, writes) = vm.accesses(addr);
    assertEq(ret, true);
    assertEq(data.length, 0, "repeated disable must return empty data");
    assertOnlyInhibitorAccessed(reads, writes);
    assertStorage(inhibitor_slot, inhibitor, "expected inhibitor in slot 0");
    assertStorage(queue_head_slot, 0, "expected queue head preserved on repeated disable");
    assertStorage(queue_tail_slot, count, "expected queue tail preserved on repeated disable");

    // Empty system call re-enables the queue and dequeues the preserved items.
    bytes memory out = systemCall();
    checkRecords(out, 0, count);
    assertStorage(inhibitor_slot, 0, "expected inhibitor slot cleared");
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    checkRejected(address(this), "", 0, "empty calldata must still revert after re-enabling");

    addRequest(sender(count), makeRequest(count));
    checkRecords(systemCall(), count, 1);
  }

  // testSystemCallInputs checks that a system call with any non-empty input
  // (including 128-byte consolidation-sized and full-request-sized calldata)
  // short-circuits to disable the queue without dequeuing, and a subsequent
  // empty system call clears the inhibitor and dequeues the preserved item.
  function testSystemCallInputs() public {
    bytes memory req = makeRequest(0);
    bytes[6] memory inputs = [
      bytes(hex"00"),
      hex"0000",
      new bytes(32),
      new bytes(consolidation_size),
      new bytes(req.length),
      req
    ];
    for (uint256 i = 0; i < inputs.length; i++) {
      addRequest(sender(i), makeRequest(i));

      vm.record();
      vm.prank(sysaddr);
      (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}(inputs[i]);
      (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(addr);
      assertEq(ret, true, "system call failed");
      assertEq(data.length, 0, "short-circuit system call must return empty data");
      assertOnlyInhibitorAccessed(reads, writes);
      assertStorage(inhibitor_slot, inhibitor, "expected inhibitor in slot 0");
      assertStorage(unused_slot, 0, "expected unused slot untouched");
      assertStorage(queue_head_slot, 0, "expected queue head preserved");
      assertStorage(queue_tail_slot, 1, "expected queue tail preserved");
      checkRejected(address(this), makeRequest(1), 0, "inhibited zero-value request must fail");

      assertEq(systemCall(), makeDequeueRecord(sender(i), makeRequest(i)), "preserved item must dequeue on re-enable");
      assertStorage(inhibitor_slot, 0, "expected inhibitor slot cleared");
      assertStorage(queue_head_slot, 0, "expected queue head reset");
      assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    }
  }

  // testSystemCallDisableFullQueueAndPartialResume verifies O(1) short-circuit
  // disable gas (identical on cold empty and cold full queues for the same
  // 0 -> INHIBITOR transition), preservation of nonzero equal pointers, and
  // strict FIFO ordering when appending new items after a partial resume.
  function testSystemCallDisableFullQueueAndPartialResume() public {
    // Baseline cold disable gas on an empty queue (slot 0: 0 -> INHIBITOR).
    vm.cool(addr);
    vm.record();
    vm.prank(sysaddr);
    (bool ok0, bytes memory out0) = addr.call{gas: system_call_gas_limit}(hex"01");
    uint256 emptyDisableGas = vm.lastFrameGas().gasTotalUsed;
    (bytes32[] memory reads0, bytes32[] memory writes0) = vm.accesses(addr);
    assertTrue(ok0, "empty disable failed");
    assertEq(out0.length, 0, "empty disable must return empty data");
    assertOnlyInhibitorAccessed(reads0, writes0);

    // Nonzero equal queue pointers (head == tail == 7) must not be reset.
    vm.store(addr, bytes32(inhibitor_slot), bytes32(0));
    vm.store(addr, bytes32(queue_head_slot), bytes32(uint256(7)));
    vm.store(addr, bytes32(queue_tail_slot), bytes32(uint256(7)));
    vm.record();
    vm.prank(sysaddr);
    (bool okEq, bytes memory outEq) = addr.call{gas: system_call_gas_limit}(hex"01");
    (bytes32[] memory readsEq, bytes32[] memory writesEq) = vm.accesses(addr);
    assertTrue(okEq, "disable with nonzero equal pointers failed");
    assertEq(outEq.length, 0, "disable with nonzero equal pointers must return empty data");
    assertOnlyInhibitorAccessed(readsEq, writesEq);
    assertStorage(inhibitor_slot, inhibitor, "expected inhibitor set");
    assertStorage(queue_head_slot, 7, "head must stay unchanged");
    assertStorage(queue_tail_slot, 7, "tail must stay unchanged");

    // Reset state and fill queue beyond MAX_PER_BLOCK.
    vm.store(addr, bytes32(inhibitor_slot), bytes32(0));
    vm.store(addr, bytes32(queue_head_slot), bytes32(0));
    vm.store(addr, bytes32(queue_tail_slot), bytes32(0));
    uint256 count = maxPerBlock() + 5;
    for (uint256 i = 0; i < count; i++) {
      addRequest(sender(i), makeRequest(i));
    }

    // Cold disable on full queue must match cold empty disable gas and touch only slot 0.
    vm.cool(addr);
    vm.record();
    vm.prank(sysaddr);
    (bool ok1, bytes memory out1) = addr.call{gas: system_call_gas_limit}(hex"01");
    uint256 fullDisableGas = vm.lastFrameGas().gasTotalUsed;
    (bytes32[] memory reads1, bytes32[] memory writes1) = vm.accesses(addr);
    assertTrue(ok1, "full-queue disable failed");
    assertEq(out1.length, 0, "full-queue disable must return empty data");
    assertOnlyInhibitorAccessed(reads1, writes1);
    assertEq(fullDisableGas, emptyDisableGas, "disable gas must not depend on queue length");
    assertStorage(inhibitor_slot, inhibitor, "expected inhibitor set");
    assertStorage(queue_head_slot, 0, "head must stay 0");
    assertStorage(queue_tail_slot, count, "tail must stay count");
    assertEq(addr.balance, 0, "expected zero contract balance");

    // Empty system call re-enables and drains the first MAX_PER_BLOCK preserved items.
    checkRecords(systemCall(), 0, maxPerBlock());
    assertStorage(inhibitor_slot, 0, "expected inhibitor cleared");
    assertStorage(queue_head_slot, maxPerBlock(), "unexpected head after partial resume");
    assertStorage(queue_tail_slot, count, "unexpected tail after partial resume");

    // Appending a new item after partial resume must place it behind the remaining 5 preserved items.
    addRequest(sender(count), makeRequest(count));
    checkRecords(systemCall(), maxPerBlock(), count + 1 - maxPerBlock());
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
  }

  // testSystemCallWithValue checks that SYSTEM_ADDR dispatches before the
  // non-system callvalue guard: a system call with non-zero value still
  // succeeds on both the empty-calldata dequeue path and the non-empty
  // inhibitor short-circuit path.
  function testSystemCallWithValue() public {
    bytes memory req = makeRequest(0);
    addRequest(sender(0), req);

    // Non-empty calldata with value short-circuits and sets INHIBITOR.
    vm.deal(sysaddr, 1);
    vm.record();
    vm.prank(sysaddr);
    (bool okDisable, bytes memory outDisable) = addr.call{value: 1, gas: system_call_gas_limit}(hex"01");
    (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(addr);
    assertTrue(okDisable, "system call disable with value failed");
    assertEq(outDisable.length, 0, "short-circuit system call with value must return empty data");
    assertOnlyInhibitorAccessed(reads, writes);
    assertStorage(inhibitor_slot, inhibitor, "expected inhibitor set");
    assertStorage(queue_head_slot, 0, "expected head preserved");
    assertStorage(queue_tail_slot, 1, "expected tail preserved");

    // Empty calldata with value clears INHIBITOR and dequeues preserved item.
    vm.deal(sysaddr, 1 ether);
    vm.prank(sysaddr);
    (bool okDequeue, bytes memory outDequeue) = addr.call{value: 1 ether, gas: system_call_gas_limit}("");
    assertTrue(okDequeue, "system call dequeue with value failed");
    assertEq(outDequeue, makeDequeueRecord(sender(0), req), "unexpected dequeue record");
    assertStorage(inhibitor_slot, 0, "expected inhibitor cleared");
    assertStorage(queue_head_slot, 0, "expected head reset");
    assertStorage(queue_tail_slot, 0, "expected tail reset");
  }

  // testCallersNextToSystemAddress checks that the two addresses next to the
  // system address are users like any other (empty calldata reverts rather
  // than dequeuing, non-empty 1-byte calldata reverts rather than inhibiting,
  // and valid zero-value requests are enqueued).
  function testCallersNextToSystemAddress() public {
    address[2] memory callers = [address(type(uint160).max), address(uint160(sysaddr) - 1)];
    addRequest(address(this), makeRequest(0));
    for (uint256 i = 0; i < callers.length; i++) {
      checkRejected(callers[i], "", 0, "empty calldata from non-system caller must revert");
      checkRejected(callers[i], "", 1, "empty calldata with value from non-system caller must revert");
      assertStorage(unused_slot, 0, "expected unused slot untouched");
      assertStorage(queue_head_slot, 0, "expected head untouched");
      assertStorage(queue_tail_slot, 1 + i, "expected the tail as it was");

      checkRejected(callers[i], hex"01", 0, "expected a call with one byte to fail");
      assertStorage(inhibitor_slot, 0, "expected inhibitor slot unchanged");

      addRequest(callers[i], makeRequest(1 + i));
    }
  }

  // testInhibitorValues checks that only the exact INHIBITOR value (2^256 - 1)
  // disables the queue.
  function testInhibitorValues() public {
    bytes memory req = makeRequest(0);
    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor));
    checkRejected(address(this), "", 0, "expected empty calldata to revert when inhibited");
    checkRejected(address(this), req, 0, "expected inhibitor to disable requests");

    for (uint256 bit = 0; bit < 256; bit++) {
      uint256 val = inhibitor ^ (uint256(1) << bit);
      vm.store(addr, bytes32(inhibitor_slot), bytes32(val));
      vm.store(addr, bytes32(queue_tail_slot), bytes32(0));
      checkRejected(address(this), "", 0, "empty calldata must still revert when queue is open");
      addRequest(address(this), req);
    }

    vm.store(addr, bytes32(queue_head_slot), bytes32(0));
    vm.store(addr, bytes32(queue_tail_slot), bytes32(0));
    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor - 1));
    addRequest(address(this), req);
    assertStorage(inhibitor_slot, inhibitor - 1, "a request changed slot 0");
    assertEq(systemCall(), makeDequeueRecord(address(this), req), "unexpected record");
    assertStorage(inhibitor_slot, 0, "system call must reset slot 0 to zero");
  }

  // --------------------------------------------------------------------------
  // empty calldata and queue from any state ----------------------------------
  // --------------------------------------------------------------------------

  // testFuzzEmptyCalldata checks that empty calldata from a non-system caller
  // always reverts with empty data from any slot 0, unused slot 1, and value.
  function testFuzzEmptyCalldata(uint256 slot0, uint256 slot1, address from, uint256 value) public {
    vm.assume(from != sysaddr && from != addr && from != verifier_addr);
    if (slot0 % 4 == 0) {
      slot0 = 0;
    } else if (slot0 % 4 == 1) {
      slot0 = inhibitor;
    }
    if (value % 2 == 0) {
      value = 0;
    } else {
      value = bound(value, 1, 2 ether);
    }
    vm.store(addr, bytes32(inhibitor_slot), bytes32(slot0));
    vm.store(addr, bytes32(unused_slot), bytes32(slot1));

    checkRejected(from, "", value, "empty calldata from non-system caller must revert");
    assertStorage(inhibitor_slot, slot0, "empty calldata changed slot 0");
    assertStorage(unused_slot, slot1, "empty calldata changed unused slot 1");
    assertStorage(queue_head_slot, 0, "empty calldata changed queue head");
    assertStorage(queue_tail_slot, 0, "empty calldata changed queue tail");
    assertEq(addr.balance, 0, "empty calldata retained ETH");
  }

  // testFuzzAdd adds a request from any inhibitor state, unused slot 1, queue
  // tail, sender and value.
  function testFuzzAdd(uint256 slot0, uint256 slot1, uint256 tail, address from, uint256 value, uint256 x) public {
    vm.assume(from != sysaddr && from != addr && from != verifier_addr);
    if (slot0 % 4 == 0) {
      slot0 = 0;
    } else if (slot0 % 4 == 1) {
      slot0 = inhibitor;
    }
    tail = bound(tail, 0, type(uint64).max);
    vm.store(addr, bytes32(inhibitor_slot), bytes32(slot0));
    vm.store(addr, bytes32(unused_slot), bytes32(slot1));
    vm.store(addr, bytes32(queue_tail_slot), bytes32(tail));

    bool open = slot0 != inhibitor;
    if (value % 2 == 0) {
      value = 0;
    } else {
      value = bound(value, 1, 2 ether);
    }
    bool accepted = open && value == 0;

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
      assertEq(addr.balance, 0, "a rejected request retained ETH");
      return;
    }
    assertStorage(inhibitor_slot, header[inhibitor_slot], "a request changed the inhibitor slot");
    assertStorage(unused_slot, header[unused_slot], "a request changed the unused slot");
    assertStorage(queue_head_slot, header[queue_head_slot], "unexpected head");
    assertStorage(queue_tail_slot, tail + 1, "unexpected tail");
    assertQueued(tail, from, req);
    assertEq(addr.balance, 0, "expected zero contract balance");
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

    if (withInput) {
      bytes memory input = new bytes(1 + uint256(seed) % 64);
      input[input.length - 1] = seed[1];
      vm.record();
      vm.prank(sysaddr);
      (bool retIn, bytes memory outIn) = addr.call{gas: system_call_gas_limit}(input);
      (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(addr);
      assertEq(retIn, true, "system call failed");
      assertEq(outIn.length, 0, "short-circuit system call must return empty data");
      assertOnlyInhibitorAccessed(reads, writes);
      assertStorage(queue_head_slot, head, "short-circuit must preserve head");
      assertStorage(queue_tail_slot, head + len, "short-circuit must preserve tail");
      assertStorage(inhibitor_slot, inhibitor, "unexpected inhibitor slot");
      assertStorage(unused_slot, slot1, "system call changed unused slot 1");
      return;
    }

    uint256 n = min(len, maxPerBlock());
    // Keep +32 bytes of headroom for the builder contract's 8-byte slot-3 spill.
    bytes memory expected = new bytes(n * recordSize() + 32);
    bool hasSweep = sweepThresholdSize() > 0;
    for (uint256 i = 0; i < n; i++) {
      uint256 idx = queue_storage_offset + (head + i) * slotsPerItem();
      uint256 base = i * recordSize();
      uint256 ost = base;
      for (uint256 k = 0; k < slotsPerItem(); k++) {
        uint256 word = uint256(keccak256(abi.encode(seed, i, k)));
        vm.store(addr, bytes32(idx + k), bytes32(word));
        if (k == 0) {
          uint256 addrWord = word << 96;
          assembly {
            mstore(add(add(expected, 32), ost), addrWord)
          }
          if (hasSweep) {
            // Slot 0 top 2 bytes are big-endian sweep_threshold; dequeue emits
            // little-endian (byte 1 at +148, byte 0 at +149).
            uint256 sweepOst = base + 148;
            assembly {
              mstore8(add(add(expected, 32), sweepOst), byte(1, word))
              mstore8(add(add(expected, 32), add(sweepOst, 1)), byte(0, word))
            }
          }
          ost += 20;
        } else {
          assembly {
            mstore(add(add(expected, 32), ost), word)
          }
          ost += 32;
        }
      }
    }
    uint256 size = n * recordSize();
    assembly {
      mstore(expected, size)
    }

    vm.prank(sysaddr);
    (bool ret, bytes memory out) = addr.call{gas: system_call_gas_limit}("");
    assertEq(ret, true, "system call failed");
    assertEq(keccak256(out), keccak256(expected), "unexpected records");

    if (n == len) {
      assertStorage(queue_head_slot, 0, "expected queue head reset");
      assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    } else {
      assertStorage(queue_head_slot, head + n, "unexpected head");
      assertStorage(queue_tail_slot, head + len, "unexpected tail");
    }
    assertStorage(inhibitor_slot, 0, "unexpected inhibitor slot");
    assertStorage(unused_slot, slot1, "system call changed unused slot 1");
  }

  // --------------------------------------------------------------------------
  // helpers ------------------------------------------------------------------
  // --------------------------------------------------------------------------

  // addRequest submits a zero-value request to the system contract, expects it
  // to succeed and checks what it wrote.
  function addRequest(address from, bytes memory req) internal {
    uint256 tail = load(queue_tail_slot);

    (bool ret, bytes memory data) = send(from, req, 0);
    assertEq(ret, true, "expected call to succeed");
    assertEq(data.length, 0, "expected no return data");

    assertStorage(queue_tail_slot, tail + 1, "unexpected tail slot");
    assertQueued(tail, from, req);
  }

  // assertQueued verifies that a request (registration or consolidation) is in
  // the queue at the given index.
  function assertQueued(uint256 index, address from, bytes memory req) internal view {
    uint256 idx = queue_storage_offset + index * slotsPerItem();
    uint256 expectedSlot0 = uint256(uint160(from));
    if (sweepThresholdSize() == 2 && req.length >= inputSize()) {
      uint16 sweep = uint16(bytes2(slice(req, dataSize(), 2)));
      expectedSlot0 |= uint256(sweep) << 240;
    }
    assertStorage(idx, expectedSlot0, "slot 0 (sweep ++ addr) not written to queue");
    for (uint256 k = 1; k < slotsPerItem(); k++) {
      uint256 start = (k - 1) * 32;
      assertStorage(idx + k, toFixed(req, start, min(start + 32, dataSize())), "input not written to queue");
    }
  }

  // assertOnlyInhibitorAccessed verifies that a short-circuiting inhibitor
  // system call accessed only slot 0. Foundry records every SSTORE as an
  // implicit read of that slot, so zero SLOADs + one SSTORE to slot 0 yields
  // reads == [0] and writes == [0].
  function assertOnlyInhibitorAccessed(bytes32[] memory reads, bytes32[] memory writes) internal pure {
    assertEq(reads.length, 1, "expected only inhibitor slot in recorded reads");
    assertEq(uint256(reads[0]), inhibitor_slot, "unexpected slot read during short-circuit");
    assertEq(writes.length, 1, "expected only inhibitor slot in recorded writes");
    assertEq(uint256(writes[0]), inhibitor_slot, "unexpected slot written during short-circuit");
  }

  // checkRecords verifies that a system call's output holds count records,
  // those of the requests from startIndex on.
  function checkRecords(bytes memory out, uint256 startIndex, uint256 count) internal view {
    assertEq(out.length, count * recordSize());
    for (uint256 i = 0; i < count; i++) {
      bytes memory record = makeDequeueRecord(sender(startIndex + i), makeRequest(startIndex + i));
      assertEq(keccak256(slice(out, i * recordSize(), recordSize())), keccak256(record), "unexpected record returned");
    }
  }

  function sender(uint256 x) internal pure returns (address) {
    return address(uint160(0x10000 + x));
  }

  // makeRequest builds a deterministic registration request for index x,
  // reusing templateSig for speed across large queue tests.
  function makeRequest(uint256 x) internal view returns (bytes memory) {
    bytes memory bls = bytes.concat(
      keccak256(abi.encode("bls0", x)),
      bytes16(keccak256(abi.encode("bls1", x)))
    );
    bytes memory xmss = bytes.concat(
      keccak256(abi.encode("xmss0", x)),
      bytes8(keccak256(abi.encode("xmss1", x)))
    );
    // Guarantee pq_data[0:32] != 0 so every fuzzed x is a valid registration prefix.
    xmss[0] |= 0x01;
    bytes memory extra;
    bytes memory sweep;
    if (pqDataSize() == 80) {
      extra = bytes.concat(
        keccak256(abi.encode("vrf0", x)),
        bytes8(keccak256(abi.encode("vrf1", x)))
      );
      // Non-palindromic big-endian sweep_threshold for low indices (e.g., 0x0123, 0x0124).
      uint16 s = uint16(0x0123 + (x % 0xfedc));
      sweep = abi.encodePacked(bytes2(s));
    }
    return bytes.concat(bls, xmss, extra, sweep, templateSig);
  }

  // makeUniqueRequest builds a request with a distinct big-endian leaf index
  // and a 2264-byte signature whose every 32-byte chunk is derived from seed.
  function makeUniqueRequest(uint256 seed, uint32 leaf) internal pure returns (bytes memory) {
    bytes memory bls = bytes.concat(
      keccak256(abi.encode("ubls0", seed)),
      bytes16(keccak256(abi.encode("ubls1", seed)))
    );
    bytes memory xmss = bytes.concat(
      keccak256(abi.encode("uxmss0", seed)),
      bytes8(keccak256(abi.encode("uxmss1", seed)))
    );
    xmss[0] |= 0x01;
    bytes memory extra;
    bytes memory sweep;
    if (pqDataSize() == 80) {
      extra = bytes.concat(
        keccak256(abi.encode("uvrf0", seed)),
        bytes8(keccak256(abi.encode("uvrf1", seed)))
      );
      sweep = abi.encodePacked(bytes2(uint16(0x3412 ^ seed)));
    }
    return bytes.concat(bls, xmss, extra, sweep, makeSignature(seed, leaf));
  }

  // makeSignature fills a 2264-byte signature starting with bytes4(leaf)
  // (big-endian) followed by deterministic pseudo-random bytes derived from
  // seed.
  function makeSignature(uint256 seed, uint32 leaf) internal pure returns (bytes memory sig) {
    sig = new bytes(proof_size);
    bytes4 beLeaf = bytes4(leaf);
    sig[0] = beLeaf[0];
    sig[1] = beLeaf[1];
    sig[2] = beLeaf[2];
    sig[3] = beLeaf[3];
    for (uint256 off = 4; off < proof_size; off += 32) {
      bytes32 w = keccak256(abi.encode("sig", seed, off));
      uint256 n = min(32, proof_size - off);
      for (uint256 k = 0; k < n; k++) {
        sig[off + k] = w[k];
      }
    }
  }

  // expectedVerifierCalldata computes the canonical 2596-byte ABI payload that
  // this contract must send to verifier_addr for req on the current chain.
  function expectedVerifierCalldata(bytes memory req) internal view returns (bytes memory) {
    return expectedVerifierCalldataWithDomain(req, popDomain(), inputSize());
  }

  function expectedVerifierCalldataWithDomain(
    bytes memory req,
    bytes32 domain,
    uint256 sigOffset
  ) internal view returns (bytes memory) {
    bytes memory pk = slice(req, pubkey_size, xmss_pubkey_size);
    bytes32 m0 = keccak256(abi.encodePacked(domain, vm.getChainId(), slice(req, 0, signed_size)));
    bytes memory message = abi.encodePacked(m0, bytes8(0));
    bytes memory sig = slice(req, sigOffset, proof_size);
    return abi.encodeWithSelector(verify_selector, pk, message, sig);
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

  // makeLogRecord returns the 150-byte (validator) or 108-byte (builder) LOG0
  // payload, with sweep_threshold encoded big-endian as in calldata (or 0x0000
  // on consolidations).
  function makeLogRecord(address from, bytes memory req) internal pure returns (bytes memory) {
    if (sweepThresholdSize() == 2 && req.length == consolidation_size) {
      return abi.encodePacked(from, req, bytes2(0));
    }
    return abi.encodePacked(from, slice(req, 0, inputSize()));
  }

  // makeDequeueRecord returns the EIP-7685 dequeue record returned by the
  // system call, with validator sweep_threshold byte-swapped to little-endian
  // (matching SSZ uint16).
  function makeDequeueRecord(address from, bytes memory req) internal pure returns (bytes memory) {
    if (sweepThresholdSize() == 2) {
      if (req.length == consolidation_size) {
        return abi.encodePacked(from, req, bytes2(0));
      }
      return abi.encodePacked(from, slice(req, 0, dataSize()), req[dataSize() + 1], req[dataSize()]);
    }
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

  function systemCall() internal returns (bytes memory) {
    vm.prank(sysaddr);
    (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}("");
    assertEq(ret, true, "system call failed");
    return data;
  }

  // --------------------------------------------------------------------------
  // real leanXMSS verifier smoke fixture (ethereum/lean-xmss) ----------------
  // --------------------------------------------------------------------------

  // deployRealVerifier deploys bytecode/lean-xmss/leanxmss_initcode.hex via the
  // EIP-7997 CREATE2 factory (bytecode/factory/main.hex) with verifier_salt
  // and verifies the deployed address and runtime match verifier_addr and
  // bytecode/lean-xmss/leanxmss.hex.
  function deployRealVerifier() internal {
    vm.etch(verifier_addr, "");
    vm.etch(eip7997_factory, readHex("bytecode/factory/main.hex"));

    bytes memory initcode = readHex("bytecode/lean-xmss/leanxmss_initcode.hex");
    bytes memory expectedRuntime = readHex("bytecode/lean-xmss/leanxmss.hex");
    assertEq(keccak256(expectedRuntime), leanxmss_runtime_codehash, "unexpected leanxmss bytecode hash");

    (bool ok, bytes memory ret) = eip7997_factory.call(bytes.concat(verifier_salt, initcode));
    assertTrue(ok, "EIP-7997 deployment failed");
    assertEq(ret.length, 20, "expected 20-byte deployed address");
    assertEq(address(bytes20(ret)), verifier_addr, "unexpected EIP-7997 verifier address");
    assertEq(verifier_addr.code, expectedRuntime, "deployed runtime mismatch");
  }

  function smokeBlsPubkey() internal pure returns (bytes memory) {
    return hex"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
  }

  function smokeExtraPqData() internal pure returns (bytes memory) {
    return hex"a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8";
  }

  // Role-specific smoke keys/signatures generated with ethereum/lean-xmss's
  // evm/xmss.py at leaf 0x04030201 for chainId 31337 using distinct seeds
  // (keccak256("eip-8483 validator smoke key v2") and
  // keccak256("eip-8483 builder smoke key v2")) so no key reuses a leaf.
  function validatorSmokeXmssPubkey() internal pure returns (bytes memory) {
    return hex"fa62e008a47a3325da19407c9232def996564218823bc7f4c35ba72f2b84789926fe5198ac6c5b9e";
  }

  function validatorSmokeSignature() internal pure returns (bytes memory) {
    return bytes.concat(
      hex"04030201326f249f079fc8679a639e0f7444c2aef2de9205a031624451fe57a99e81c4877bde4ce9a76f260594c3dc35e873f3746b5850fa34c5a729db6f5493e651c1de8056cd3835d70794f7782d9e45c8dcc7f48d9230dfb33cb552b2991122798450b102e2141667101f16b7201d05f4a58d69957a745bb5ef473b62fe0c66ee29bbd2903e57f4d30600728db478b312e74e5060fcaf043c308fdb74c8a456b1b9d5fa00fbfacd6aac504be2740ac174caecf82543a7a7868aa09ee1670e4781d9909364b3656f00636e087a13255b903b41773bef2f78f536b22298452525fd23db1552709634cfe7984c410a6382a130f12e744836e614601572c79333a83a5d47b40b21431071ee5760b30bdc8c22d681a430581460789c26242317e31eab1f3dcffe0bdf8c7c09c576a19803b49ba8ce53f07a8244f7d25ec8bfd813788e1dfa1ec1ec8bbdbbb9ab0d43325da6a41f379647a7e79a05f4a5d80ba7d6d6d23667d5edfcbe743c53984ca24c30ac5bb80df8f252b386b5f5add20fb1ba14f58aa386de689d056a5ecba1e92f00d0ade2617003459edf4fc63f7af80a7ab9e88705050a1b62b444c936c6615a33c61275f597f786c2fb9049c51139c731552ed6a46f8da947f20dfcd352fbfae5b18f363d420ac818e996d90c9e959905f4088f8e082416b67ba413ec5fa5f85771580ee630365bbd0c68e0a4bd872a37cbbb784f396434053e31523cbcd72a05c9e487e519b0a51f87af8cbff819ca5f0a7d5ee20655d6acc18fd4a771a91fd6c289fa82387f0198e5550b77ae3d0db4e69b8195b59fc528c3832faf273855d2874e12f9d75243e4e4ced9bd685e61a3146ab1991942ef5fde749197bc77dce02ddb5d0933b709ac2cd23a46e3e49734c0a33395146261dc26af2780ad423d8e83cf9fd38c4e0b3268484d2affd0edf8b7e342d5e6a1477a58c4c0b33ac3e394848d766694fbc30a0739d9ba263c7d750b9b58ac8f548708587caf6829c190275bfb81acc34eb9cca23a2cbfaface9fbef4d71cbd3bc8108197fb921fac13252fe8ff3c67d5c00b7011e0fdd1d69d2abdc5886d0ffc23d5bb8e446a64d3801bfedc60cbe5e9efa37eee20850968d2f8f310c424a1045a5d94ba4af551a8f644a9b48eabe19c782a806e054881d65e45c9c6517eaddcece79f8ca1a07e8ae959a6c9eae47c67aa3a7342433504fad54cdd5269c431404046b002e24992c24ff18ff9ba891cc89cccaf5d1d9be016cd89953fee2d682b20857f7a88dff2146aa83b4f87ab4b71e119fd93e3c9d4ff033214680eeb705d870537eb4948c55a9aeed5904ab3be71365e9b0f356632a3969570d4bfb2f2dbf5d50057ba396a9b59814f337ffd10711e75eeadd577a10b14dc116c7ae15850fa7cafbe36616e05c6aa3226b40156788d91242068bd10ab09e19c0ed1a0392cec3ce47485c04722760d646c1521599655407b80d8bc78419afca4f9480bc228f05bcf57f455ec2b1a8a7fdf82ba8f99cba7962d4127d158b2ccb5e5381b69aaf6eeeb90258de73a7fdaa3fda65c0cc2fe7ab8273a898361bb58c8794a211d0b65bc3591b10b7ff733eb0f2e27f5b7a3c11dfd59691a3a42eaa23ee23f817912d007d2a9a75c86b7312e91e4e33383667c3d61f52ba992f87a56436c5cb917ed602f27b5879b0ed00dd8641e3fda1d6752507cf9c81f9ef14acd4c0f2034a4d3efcd37fa9fc2902e433c6acf0710d1a8156253e9303ead6db1e2f1fef41466e7c82bf2eff65ee4a442ae8a4e9c7259c257dabee9ba5ae179b4444bd562ce1a42dd3809b8173097544fe7ad43d621cceab0906e47ca98a331748591b5b3ed6319871d2645af236b63283127dcd0eaa3fceb054a78b16b2f2adf6dea7772295c747c85479e1f2a68e5554d747b85dd87c079a9e017bdc5cccd7ef922ff439400dc3a6b6ba6c258d80ab877ea2e2e52c5d2b29c41ba4fbb9438ffa0caeb7a2130da8342066e352f0a4b4cba14f2ef364fd7a0cf5443cd679f767ca984d5cbf46e375e89689c7004b89e0150183d24858b0839f68690d688aa045e82723fc520ec6bfa0aad98464218ea50b8afcfe3c5a2433c3910810da11ac795831c8cd498e043f33d8e858ed260272a181c749bebc1d663b55cad2e693d863480f2506d61566d3e480f2ed5a8450da8b677352bd7da5356f428159e013508333134f89797df459e0d7c5e9567c321a112d15696ca037f6bfa3ec6c2958162b92aebbdbc0b91db0fccc5c54a1f88532988b5b05bb09fa0aa4b039fed8066ba466e22ba1967a60f3381a7b0702156049c421345b1e7150ceb70939fdf35f40694aa0f8fa879cc98ad10322b89913017f8b7c540660aea476d8251710e16a591fddafe9b110ecd68352399129770f9c49b79e8e2f7231a0c17b0d01fbdf45586413815a4ad71eda66683367240fa1a19864801d9f832a0f796920e0ad578a17af83472f33eda969391025baf33337ecd70027819646b8ac131225a8a02e6fa2cb7673a5cf76253ee4fa12aa8881dd7bb0e7bb99dfe50f5f47c0449d63942f7576cd247fce66d43e11cdb0c51f72df4bed690dfe38f53667686b025966eedf15ea8dc2c7a2b8173e160fc6c5a6863f9946c4257e7fdd87658ba10076bd41cbc27b892bc360db96d3c9921b0a567ae64d53d1a87523092d46de393f659931ccdfe9afcac8ffbebeb1ae6fcf86d8d0c9937f937adf135b2c2176b33bff71dca40bbbc40a3efc6a94622ae86edca27d57d7556fffd150bb0c274b6b5b8765d89ab9cc3be2ac4012e995db3ea890cc0acefc943aeedbafb6a3a84201d3ea73772f697edad9732c71c2713ee63cfd17f1329b6a282ca5b2793b8be7fc84e3fc903f27d5a97f84cd771edf5f2a366c0896f00bd5cb5e83bf4d24293185edd59fe3f9aa75a635299f6809d1eb53c90fadd3f9314a5ab47cb7b3a909d57b53d9c190de71dd4b84c8a0ef94175a920cd2d6387ec3fa59bd461a07440bdfbb8c71e4f9c05791eb0617d542dd8595e6ca93588d45645d2f60da15b2c16e5709b26cbbc1f0978af592ae77d4a2ff6447cd64d3bf5e53d5f459b2b538601c5b5cba9894580485eb7ba7d447c98d1b9a1d1992e499021977c55d55e3666bab47171918b3ad13b2964c856328cac35985157a39d3d839b999a52d8fd56f6851db273c"
    );
  }

  function builderSmokeXmssPubkey() internal pure returns (bytes memory) {
    return hex"85a0a40975d90d2825adcf42492686b2f2fdb19529123a04ac71a9e50a907a785cb5f72151750f65";
  }

  function builderSmokeSignature() internal pure returns (bytes memory) {
    return bytes.concat(
      hex"04030201c89689339da4e3649ccfe3f11b05ee1a40b999d7f6abf1b3cc29e63b5932bb1eb424116edf57eb522389b8f419c3c297d57886aa47cd4bcd5a1b6a6dde65ddd49b022ebcc7df6b626a5d6894979b976bbb1e2cda746d6a46022bd5784b58b2373ce868fa27910487fe02d90e3c4f42a635277a1a2437b495ab0a3053c2eab7117b3960d7f6b3410ee857a73de0ca52021da2760f9d0e079efee31080979344d5f55ca7fc8489b3dc3bba1f2ab2e4215aaa5cb87c49bf39c16f7d2d456d6743c09e35dd549744efebd4757f701a9e5d700d6757b56331731ae2bad763aef0f82bfff0fdfebd928678a6b657a594b3dc36101f4e24ee3fa2d52a94fe22ecf45bec6c33907b3f2f4ebd14cfa712417dc7b884016d99c1c7b25cadb705c9881258597ed9cb8ffb327608c77be48712e2a1ef5f7a35eb4122287be3ea476e648861f7578008ba9274eadb8fa46ece1cbb8694d55e5fb97bc17eb901ec2646a94e6864cf36509b3a37724c2f29e52cc06853eaa50c755fa9630fc4f5a9bb4ee4c6a54c3ffe1658375403b81aa3d40efb5e4385f0031e0cddccbdcc49eb322436fae155be8ec21a2b92032b2dc0deb7bffc9dff7af73b7b4252b8b275f9e63039691824bdd82f91f4e5f29868ad0bd4d978e4ba5fbde8806fb4b71e892a76ad2eec08ac36497dfaca02561271ea34e5b97f5c4cc4173a0c9a8917ad43b5bfa803be89fc6a32d56c980a784a1920fb6506a3b8108b30e2d72edfc985cd80bc7f61cde959978083b309c6a3d08add03d8b1a65ee722eb7affe764dd5cf4a3e0352ab7de5072bdb2c5efde02de56e10208fcb3354e4d50809ce06d4ee5d692d448d432b66b1b1bec1c7873bad080c4335271dd2ef65ce4e98630ce1c9035e1f0ebff29eb57f4b9cab337a938a5b2f0656abac24b4c89b0f1783792bf6dd00a82fb16019e510411e0ec949380de10e1b5111e55ebdfd141767979186e7c5340c09ec56ffb272cd7be4c23b7f94c649f0fae4284606fa86f57a86ebfd9aa260ca57b215ca35c354e8d4f32dd1b359eb8ec6a0a4ca474090fcc15ea429135c88b27b3fd4f6911d777ef1b48d38c05b0834c14bc068343c2a7c6ed02693b588e1c5566f7d88ecad840de3c2bdd78788fa381161b6995b381730e77f74c22afa5789f40a4638fc5698646929dce57f08af2e3d5d4ad1c09bc1d35a488b3c24d3915141768bbe0aff17655fdf9500a89a67b17cd6bda7a81aa87d17f44f81574fd6a283d624555cef15c75f20e4dedfcbca779dd9b6af509c1a1a7361bff6fc6ae2d45eb4587ed01743a2837dc2fb3ade397b823fe35d39cdb76d52bd3ecd340f1c5e440a9e6bb5bf968f23f331115da92bae41583245d6e731aca5442ada825e61eca63fa6256d1df5f9ca6089211e5b5ae165d558b25870aff68e2908e49534aa644b419e9ab8891bed4c3431bfe79edd2b7c3a9ee196b0b1e41c329a07a704fa36475201f4de9a2e6e2ed53c07d0ae5e9ccc378789f026b5be6c97ff1466bc7fc9efefedcd281dfe0e4773c3016731c14284ef8d20ae5c3a6be02c407b5de2cf1bbd53e8b3d5cec90117f88715658230fa0c8f0b9b1dee689508e7813baadb0804f03f4cdb732c258313bba820d61cdfead0e23d8b2b070a43ac93cc682645939cc53aae81d471f7586d9c4a82bbc0f4957593e5cbcce54211dc5f84b64dbb93530cc20be88ba25182508855a453d401e55a61442428f1ad8e753e54a7e47d8b9f437098f43d526d7dc58b6da2cefb1465f6a095892a6bf75cd6930c8851552f15b631fac5b24acb2c14345d9949fd283d03bd74116cfd076454b8f30eb06e6eaff68371d5063399c9ef706bdaf75e30809dfb1ac6844a149010a7f2ff304775866a0be61535e7b4b9962cdbd05f3aaab32c709e953f3f9e5c570c8bbb941035d707d963ddb2c0ae9a0f3d2df59f4ff583a63f7553862c9cd02753468de77cdcc04e4816a26ca3f613021412d2190b5820c5c4b7c619ff2b66cf83703f903cf27f180c9b7fe2f8ec8a635781ebbdadbcc441df8ea7533cf3f7033cde4acd6975bad665570ff533714da6eca978fa89fa046ae135c6764db4b3922c19225971204db16ff4f4fd0ac1b5baa63241b6ba0fcdaf7c05abb3d98823c201260f4f1f71b8169937c7152e0f522c31cb4734dcefeccb495dd51346659cfc16f7420b969236c9d9125c31bb17e7e0ca7a82ab904095e913093290b4261b9ac5d3f6846916b0dd0c5819023931d0b86fb19cb2612133ee07b16be503b493a83a75a1d382980d5ffde6ca352420e24b5206f2ef814644d29d1863a1d6731825e274eaca1bf845e86332502b1ca5277cd37d74e300e26c2c5c839540497a281b527f8cbfed54763e768ca021146f9f5f2c89004e7791f5d56a396f3d7f7dbe3591ad224363d4507a080ff10fe2f0e7f7d5c3d139be4eab3788b4e75eadd35f6ac6ce639a41c2e56b269c05d626c7447e8cd6d0b995fdd018243a08167d2b0e806082b39ca942df35d9937f1e0b6de89a0f109de053613ef02f07978e48a53fdccc6f8ad96d455ca928fc9b4a4dceac0dd7a76aae771c91d367e63de4c05b1ca9beb27168684dd3c61306f3793fb92ccd458501f8f92f6df2a254bc7eb005ce13eb25b6bfc34567d92cac75e99590c20cb298e32bec2db165dcc054ff7a66de834551130f0f47bfa7d36037d6cf75b635546e661ba7407c9ab879b01db55f4e215eb6eca22fccca0f8eaaf002d47e33af387f30534a4e61cc6567256be82a498c7fb70d4f77db55805b94e2086c7747dc9d512b0b7b8f9720c14333c93dade3607724cd31abea1674fb12efeaebc22710732a8aeeb0ed0ce316177c76b0e57b3218e761402fabdbe5cb4177b6b4315cd2518fa1cdf5fc698d86fa7052220ba52ada658bc6d2ff8c88d21a40454d5c6a6ab14cf141e2198f82c8a1485144764aca049f86d7ef568f892c0cbcacfa8dd4a9ee831e4ebb4204c5cde3be6973f9b01db6151fe54cc629a035c583489ac801972b60802d4be029949724aa1ecddb35a5dd04e9acd36e077074e4abf0f077f8e4c03cca93ed6e6ba385611e410f8335fd988e2ee9c8023e6c54e04d7e8d15f46ef601ea15ff9f75615417fb6ae4fed84b734d5ab19102a501769085f2b3ab6f0255d0b236782e2923695ea2eae7802ee68"
    );
  }

  // Legacy devnet-1 shared-domain smoke vector (signed over legacy_pop_domain)
  // retained as a positive direct-verifier control and negative contract test.
  function legacySmokeRequest() internal pure returns (bytes memory) {
    bytes memory bls = smokeBlsPubkey();
    bytes memory xmss = hex"13bb18d4663ae8bc58922b2bcf11cff836e39612d7e6afff441b6fdebfc11cc6d2ba243268311bd9";
    bytes memory extra = pqDataSize() == 80 ? smokeExtraPqData() : bytes("");
    bytes memory sweep = sweepThresholdSize() == 2 ? bytes(hex"1234") : bytes("");
    bytes memory sig = bytes.concat(
      hex"04030201598923516a48332b9d0030b072c30d48cf2983add064294cffaccfa6f57ce4d7749415ae601be348257e12f98f282db8282eec8441eaea8a337eb5431100dc851e8e6131244fbfa3b21c63f2573d94c71b83d3ee46d018ba2b8d0955254a5b1e9a7c69360a314cd9cad63da37a508d780d1fbd876e244981479d929a9903599b48fdabf8258abf7eaf352c64b959ffe387731616236574104a1985b0d9b3758e3241a1912928b1a4d2237d29fdfd5d20846afb9952bb23db487c658cac1d4ef1b70c28fb6f4e22deddbb27c2c21c6f6b6da42c843f994dafe07b3c29ad82d85e2d58c521261cdde1371dec6b7c1d252bdd4c1e752f53852062c53007c08d052abebf33eb9bda7f544c1b35b65cfbb2913e705984e89615aea842a499ac18187f63eabae83cc9d4873885e1cfe8cecdb37adf7ac7009b2174187e2aba6dd49012228aceb51cc5f4da6488211021778b0905ee8ddf0802e67db903c3d39f6b6357134ab36f109599f02b2fcf86b64ded9ecf8468a13e979763ad126a8b629f00f63a1f9d6db6c5583ede31f47541dfd01a2dc936fd6d59ba38389ce1301e3f81d4b71ee210a307e25894f3318ca7ec61a77719d21b662a848b3d2c6f60e95885d5938219d0b4bcf677910e1efc661a3b1d0502b2bebb58bb2e3aa2a1a091c80b00b42ec5e9ea347d427236423d8f01269e941886fdd68dea8dd26476d61afe22d68c80ee820696047cb33db24f93de40c516721d024b2178cd614d088c58cf33ecf871095ec3afb08cc15942bf1f91590e7122b707c178bc601fedae007ac372a4cbd6052bc6873d2d117c529c4d189ecb8df1bbc7d65e371fddb716f7fefe7518713866b555dcdad73babb62ad3d47108478fa3ea3f89453b0c8bed78051b8f4c3a039ca22ab62d7476142d6ecc58c9113eac1239c6558e432932ae9003092ee4f4557ed500e1d5c50516de82c18457a0c5c2a1cf9f8f53002de4d67cf20991cb0d11136f6ed8b8fd565e6b6bf9743b490183fe51a6e88ca91be5d9589cabe42a4ebffb2821ed38e5a66290c93c0086ea079c07718b772b0bd5b787f49cf18b7cc6ea8f5070b9ae21d657cc2fdee713637e3fefdc0aa4d4546a74a4a0a38ee52238d93d09455f34a3766ec85c48de4b6ae29487ce9782b90a14e3f23dcdfb5ac2a5c61fb01968e83b979d4d9967e1aeb48a749f5674abfce1010d9565e6a9a687fc1d979dfaa2febc5923a67e4fee377f5e6c8e841a10a091cc3e426da42d05b90bb823cc838aa54d83dad0b9acf636d718f59323f5497911e334bb93947c7a31ac0e0828f41e0e1e2a2ad15e2ec36a538dfaf788abeea38814fba8caca2b86c6a7b43863e6750d2de1be5492cd8bfa6967231ee280814e22653c9a7f8f3090ef8875c0dfbaf6b17953a5ba30f548c92cbd1a9ed46afa192852138601aefddaadf8afaeeb462f4ff9fdf106c39502e76c0580969dc5600b5d6e7e8376e579444f8da0f01a42811d3c4eda5bbeae58de14012b69af4ac66d7bb74d7c3dc186c7f9e037c840971c2fbb4d002913df8cff6c72c3a3f3e4e9bfaccb9269bb9542c472907138c9cd0678e9cf519752ce329d060ac4b1ce9c58ee12d0b1171e9768417f08d83df8d9b63c6f1c88f5d5e00d289801980f9f6e5005afa37a472c006fb5b5589d1b7702b9251d9689f1618f3270215eacc0bf2e63db143d2254e1854a24b64cbc8dc2d9f0c0117134aeee6bb6904f58855b0626775cded78caa1805c2a70101765045dabadaf1db065edbf3495ee0b41262d51273a9052de8c887bb9fded1f2f65b5e443304e96855fd1069829b804d737002d2ac0aa1226a6bc84441d292f1656c13af76539acf714434708614425f9086b8afc29bfddead3b29d69ab7b0c92e52be6e4d3196852535cf44dd522014f01dd95e2dcae51436ebeb2ca8e10364b356ac1140264ecb0e9ec4459e77dab7a40fad29ab99d71827d54ea26e85931b2848277fbbd2dfd710788ca38366502625454b16c7bcb83eb397898fe3580ce003d3e095b2238a1bc1f45fbbfafa5e6583820aea50ccb8b7f56d3303a2cddacf1ff1dd00fc00af5190bf95353dd163069e46eb03db767f21ebe6bce4f6f31810e54ea84d4451923c7a4fe6ede3e47b0e67a7a740aa776ca3beebe34f23cc90ca08c89d9df1f22ff2dc6238835d934e58a7ad29ea60406f456a7712bfd94bb7a13538d2e04ac7a9849cdfba3d12d8015b8ee60aba3261b54343cff9d34de2309a5118c3878f5f0edbf7e775d94606cb69e87fb67768c42438fbd9e1f079c103728772e3ea4190a5eac27cd052ebcc1719c5da9cc9ffc4ed5bc3c8ce32643d9ba231192d76f8a999560896445c0c17c42cb2dfec835b5bdfa77d59af92b1706cdfea770c9150bdcab213bbe61c933603d99b673fe747b5d7ae8a176bf44a1c0e941f85e7bdfced2fde15e18024562b920fa193c9c4065b7578ff0ea421b22e58f9aa7e855ca7f60e7cdc78a0ddf593895fabb0923cc4f8f390c4d21d45dd785cefadedafc5c8d3d939077e7491c11b41b3c009ee7ac4fe4756e95adc0cae255720c01f4ac9f247f6fda5767880ca88a15c29483ba6441f74946b3e5ef55fd527a146224ed84e397237d1afb6b60c4bcd3a58ffc14adb750b48af817cd548cc2f0f79747f99ce0d7dc18db245ec0a8d1adec5a6df3f4c5bfbb6cc956c96a0f858834aaa282332dfd11dade65338094eb40cc9c276d6728d9838629928e94ce32d1fb564915d4ae84dec3aa65a7edbd7cbfc6251c1e752302b9ad02123b59059f72ca742cdf4e0221ec66e38d87b67de50bc37f1fd01dbe5705a1ba2bb733fe8555b7009e93ee2515d45fc92b29a75b89c688f570dd2fba6d0d3cfc9a3b078342166913b27e16d95711737b69f4a0aa7ec1f4721dce93c13fa335fff08790bddfe1639269ad2b46415623fe0af8f89db5851ac9a359b08785cff8973d3e42490fa7419483ef637cdc90a86d25a1503e479ae9ec38bf7dcc1b5a96ef43b5e3db49137f90faa6b06b8c8cc0ebd8e3c29cff882cb35fdc8436a56ae3272259568dcedbf361e50b8ec0386302be4c764c79fc8498a23e842d6bb515a7fd034eb79eb4f884581ab7a1d1b38a4355749e898b46a7f9599086ef2f0439e8e6c663d829981cce129e3d064577f0d7fe2966b8154280bf34392"
    );
    return bytes.concat(bls, xmss, extra, sweep, sig);
  }

  // smokeRequest returns a real leanXMSS proof-of-possession request signed
  // with ethereum/lean-xmss's evm/xmss.py at leaf 0x04030201 (big-endian
  // 0x04030201 inside the 2264-byte signature) for chainId 31337 under this
  // contract's role-specific PoP domain.
  function smokeRequest() internal pure returns (bytes memory) {
    bytes memory bls = smokeBlsPubkey();
    bytes memory xmss = smokeXmssPubkey();
    bytes memory extra = pqDataSize() == 80 ? smokeExtraPqData() : bytes("");
    bytes memory sweep = sweepThresholdSize() == 2 ? bytes(hex"1234") : bytes("");
    return bytes.concat(bls, xmss, extra, sweep, smokeSignature());
  }
}

contract PQValidatorRegistrationTest is PQRegistrationTest {
  function bytecodeDir() internal pure override returns (string memory) {
    return "pq_validator_registrations";
  }

  function runtimeEnv() internal pure override returns (string memory) {
    return "PQ_VALIDATOR_REGISTRATIONS_RUNTIME";
  }

  function deploySalt() internal pure override returns (bytes32) {
    return validator_salt;
  }

  function deployAddr() internal pure override returns (address) {
    return validator_addr;
  }

  function popDomain() internal pure override returns (bytes32) {
    return validator_pop_domain;
  }

  function pqDataSize() internal pure override returns (uint256) {
    return 80;
  }

  function sweepThresholdSize() internal pure override returns (uint256) {
    return 2;
  }

  function maxPerBlock() internal pure override returns (uint256) {
    return 1024;
  }

  function smokeXmssPubkey() internal pure override returns (bytes memory) {
    return validatorSmokeXmssPubkey();
  }

  function smokeSignature() internal pure override returns (bytes memory) {
    return validatorSmokeSignature();
  }

  function makeConsolidation(uint256 x) internal pure returns (bytes memory) {
    bytes memory bls = bytes.concat(
      keccak256(abi.encode("cbls0", x)),
      bytes16(keccak256(abi.encode("cbls1", x)))
    );
    bytes memory target = bytes.concat(
      keccak256(abi.encode("ctgt0", x)),
      bytes16(keccak256(abi.encode("ctgt1", x)))
    );
    return bytes.concat(bls, new bytes(32), target);
  }

  // testSweepThresholdEndianness checks raw literal bytes across calldata,
  // storage slot 0, LOG0 (all big-endian), and EIP-7685 dequeue output
  // (little-endian SSZ uint16) without relying on shared encoding helpers.
  function testSweepThresholdEndianness() public {
    bytes2[4] memory inputsBE = [bytes2(0x0020), bytes2(0x1234), bytes2(0x0000), bytes2(0xffff)];
    bytes2[4] memory expectedLE = [bytes2(0x2000), bytes2(0x3412), bytes2(0x0000), bytes2(0xffff)];

    for (uint256 i = 0; i < inputsBE.length; i++) {
      bytes memory req = makeRequest(i);
      req[dataSize()] = inputsBE[i][0];
      req[dataSize() + 1] = inputsBE[i][1];

      vm.recordLogs();
      addRequest(sender(i), req);

      // Storage slot 0 holds big-endian sweep_threshold in bits 240..255.
      uint256 slot0 = load(queue_storage_offset);
      assertEq(bytes2(uint16(slot0 >> 240)), inputsBE[i], "slot 0 sweep_threshold must be big-endian");

      // LOG0 bytes 148:150 hold big-endian sweep_threshold as in calldata.
      Vm.Log[] memory logs = vm.getRecordedLogs();
      uint256 matched = 0;
      for (uint256 l = 0; l < logs.length; l++) {
        if (logs[l].emitter != addr) {
          continue;
        }
        assertEq(logs[l].data.length, 150, "unexpected log length");
        assertEq(bytes2(slice(logs[l].data, 148, 2)), inputsBE[i], "LOG0 sweep_threshold must be big-endian");
        matched++;
      }
      assertEq(matched, 1, "expected one contract log");

      // Dequeue bytes 148:150 hold little-endian sweep_threshold (SSZ uint16).
      bytes memory out = systemCall();
      assertEq(out.length, 150, "unexpected dequeue length");
      assertEq(bytes2(slice(out, 148, 2)), expectedLE[i], "dequeue sweep_threshold must be little-endian");
    }
  }

  // testUnsignedData checks that the proof doesn't sign pq_data[40:80] or
  // sweep_threshold: a request registers under the real verifier across zero,
  // 0xff, and asymmetric values for both fields, packs big-endian
  // sweep_threshold in slot 0 bits 240..255, emits the 150-byte LOG0 (BE), and
  // dequeues the exact 150-byte record with little-endian sweep_threshold.
  function testUnsignedData() public {
    deployRealVerifier();
    vm.chainId(31337);

    bytes[4] memory values = [
      new bytes(40),
      bytes.concat(bytes32(type(uint256).max), bytes8(type(uint64).max)),
      bytes.concat(keccak256("other values"), bytes8(keccak256("other values tail"))),
      bytes.concat(keccak256("sweep 32 eth"), bytes8(keccak256("sweep 32 eth tail")))
    ];
    bytes2[4] memory sweeps = [bytes2(0x0000), bytes2(0xffff), bytes2(0x1234), bytes2(0x0020)];

    for (uint256 i = 0; i < values.length; i++) {
      assertEq(values[i].length, dataSize() - signed_size);
      bytes memory req = smokeRequest();
      for (uint256 k = 0; k < values[i].length; k++) {
        req[signed_size + k] = values[i][k];
      }
      req[dataSize()] = sweeps[i][0];
      req[dataSize() + 1] = sweeps[i][1];

      bytes memory logRecord = makeLogRecord(address(this), req);
      bytes memory dequeueRecord = makeDequeueRecord(address(this), req);
      assertEq(logRecord.length, 150);
      assertEq(dequeueRecord.length, 150);

      vm.expectEmitAnonymous(false, false, false, false, true);
      assembly {
        log0(add(logRecord, 32), mload(logRecord))
      }

      addRequest(address(this), req);
      // Verify slot 0 packing explicitly: sweep_threshold (2B BE) ++ 0x00*10 ++ caller (20B).
      uint256 slot0 = load(queue_storage_offset);
      assertEq(uint16(slot0 >> 240), uint16(sweeps[i]), "unexpected sweep_threshold in slot 0");
      assertEq((slot0 >> 160) & ((uint256(1) << 80) - 1), 0, "expected 10 zero bytes in slot 0");
      assertEq(address(uint160(slot0)), address(this), "unexpected caller in slot 0");

      bytes memory out = systemCall();
      assertEq(out, dequeueRecord, "unexpected record");
      assertEq(out[148], sweeps[i][1], "dequeue sweep_threshold LSB mismatch");
      assertEq(out[149], sweeps[i][0], "dequeue sweep_threshold MSB mismatch");
    }
  }

  // testRegistrationRejectsZeroPrefix verifies that a 2394-byte registration
  // with pq_data[0:32] == 0x00 * 32 reverts before invoking the verifier.
  function testRegistrationRejectsZeroPrefix() public {
    bytes memory req = makeRequest(0);
    for (uint256 k = 0; k < 32; k++) {
      req[pubkey_size + k] = 0;
    }

    // Even when the mock verifier would accept, zero prefix must revert without calling it.
    mockVerifier().setMode(MockLeanXmssVerifier.Mode.Accept);
    vm.expectCall(verifier_addr, bytes(""), 0);
    checkRejected(address(this), req, 0, "registration with zero prefix must revert");
  }

  // testRegistrationAcceptsNonZeroPrefix verifies that a single non-zero bit
  // anywhere in pq_data[0:32] (first or last byte) passes the prefix check.
  function testRegistrationAcceptsNonZeroPrefix() public {
    bytes memory req = makeRequest(0);
    for (uint256 k = 0; k < 32; k++) {
      req[pubkey_size + k] = 0;
    }

    addRequest(address(this), flip(req, pubkey_size));
    addRequest(address(this), flip(req, pubkey_size + 31));
  }

  // testConsolidation checks 128-byte consolidations: zero-value and inhibitor
  // checks, zero-prefix enforcement, no verifier call (even with empty or
  // rejecting verifier), self-consolidations allowed, sweep_threshold = 0x0000
  // in slot 0, 150-byte LOG0, storage write isolation, and 150-byte dequeue
  // record.
  function testConsolidation() public {
    bytes memory cons = makeConsolidation(0);
    assertEq(cons.length, consolidation_size);

    // Neither rejected nor accepted consolidations may ever invoke VERIFIER.
    mockVerifier().setMode(MockLeanXmssVerifier.Mode.Reject);
    vm.expectCall(verifier_addr, bytes(""), 0);

    // Any non-zero value must revert.
    checkRejected(address(this), cons, 1, "consolidation with 1 wei must revert");
    checkRejected(address(this), cons, 0.0005 ether, "consolidation with 0.0005 ether must revert");
    checkRejected(address(this), cons, 1 ether, "consolidation with 1 ether must revert");

    // Non-zero byte anywhere in pq_data[0:32] must revert.
    uint256[3] memory badOffsets = [pubkey_size, pubkey_size + 15, pubkey_size + 31];
    for (uint256 i = 0; i < badOffsets.length; i++) {
      checkRejected(address(this), flip(cons, badOffsets[i]), 0, "non-zero consolidation prefix must revert");
    }

    // Inhibitor blocks consolidations.
    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor));
    checkRejected(address(this), cons, 0, "inhibited consolidation must revert");
    vm.store(addr, bytes32(inhibitor_slot), bytes32(0));

    bytes memory record = makeLogRecord(address(this), cons);
    assertEq(record.length, 150);
    assertEq(bytes2(slice(record, 148, 2)), bytes2(0), "consolidation record sweep_threshold must be zero");

    vm.expectEmitAnonymous(false, false, false, false, true);
    assembly {
      log0(add(record, 32), mload(record))
    }

    vm.record();
    addRequest(address(this), cons);
    (, bytes32[] memory writes) = vm.accesses(addr);
    for (uint256 w = 0; w < writes.length; w++) {
      uint256 slot = uint256(writes[w]);
      assertTrue(slot == queue_tail_slot || (slot >= queue_storage_offset && slot < queue_storage_offset + slotsPerItem()), "unexpected slot written");
    }
    assertStorage(inhibitor_slot, 0, "consolidation changed inhibitor slot");
    assertStorage(unused_slot, 0, "consolidation changed unused slot");
    assertEq(load(queue_storage_offset), uint256(uint160(address(this))), "expected zero sweep_threshold in slot 0");
    assertEq(addr.balance, 0, "expected zero contract balance");

    // Still succeeds when VERIFIER has no deployed code at all.
    vm.etch(verifier_addr, "");
    bytes memory cons2 = makeConsolidation(1);
    addRequest(sender(1), cons2);

    // Self-consolidation (target_pubkey == validator_pubkey) is accepted by the EL contract.
    bytes memory pub = slice(cons, 0, pubkey_size);
    bytes memory selfCons = bytes.concat(pub, new bytes(32), pub);
    assertEq(selfCons.length, consolidation_size);
    addRequest(sender(2), selfCons);

    bytes memory out = systemCall();
    bytes memory expected = bytes.concat(
      makeDequeueRecord(address(this), cons),
      makeDequeueRecord(sender(1), cons2),
      makeDequeueRecord(sender(2), selfCons)
    );
    assertEq(out, expected, "unexpected consolidation dequeue records");
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
  }

  // testConsolidationReusesDrainedRegistrationSlot checks that when a
  // consolidation reuses slot 0 previously occupied by a drained registration
  // with a non-zero sweep_threshold, slot 0 is overwritten with
  // sweep_threshold = 0x0000 and no stale bits remain.
  function testConsolidationReusesDrainedRegistrationSlot() public {
    bytes memory reg = makeRequest(0);
    // Ensure the registration has a non-zero sweep_threshold (0xffff).
    reg[dataSize()] = 0xff;
    reg[dataSize() + 1] = 0xff;
    addRequest(sender(0), reg);
    assertEq(uint16(load(queue_storage_offset) >> 240), 0xffff, "expected non-zero sweep_threshold");

    // Drain the queue so head and tail reset to 0 while queue_storage_offset
    // still holds the old registration's slot 0 value with 0xffff in bits 240..255.
    assertEq(systemCall(), makeDequeueRecord(sender(0), reg), "unexpected registration record");
    assertEq(uint16(load(queue_storage_offset) >> 240), 0xffff, "expected drained slot 0 to retain old word");

    // A consolidation written to index 0 must overwrite bits 240..255 with 0x0000.
    bytes memory cons = makeConsolidation(9);
    bytes memory expectedLog = makeLogRecord(sender(1), cons);
    bytes memory expectedDequeue = makeDequeueRecord(sender(1), cons);
    assertEq(bytes2(slice(expectedLog, 148, 2)), bytes2(0));

    vm.expectEmitAnonymous(false, false, false, false, true);
    assembly {
      log0(add(expectedLog, 32), mload(expectedLog))
    }

    addRequest(sender(1), cons);
    assertEq(load(queue_storage_offset), uint256(uint160(sender(1))), "stale sweep_threshold remained in slot 0");
    assertEq(systemCall(), expectedDequeue, "unexpected reused-slot consolidation record");
  }

  // testMixedRegistrationsAndConsolidations queues more than MAX_PER_BLOCK
  // interleaved registrations and consolidations and verifies FIFO dequeue
  // across blocks.
  function testMixedRegistrationsAndConsolidations() public {
    uint256 total = maxPerBlock() + 25;
    for (uint256 i = 0; i < total; i++) {
      bytes memory req = (i % 3 == 0) ? makeConsolidation(i) : makeRequest(i);
      addRequest(sender(i), req);
    }

    vm.cool(addr);
    vm.prank(sysaddr);
    (bool ret, bytes memory out1) = addr.call{gas: system_call_gas_limit}("");
    emit log_named_uint("system call gas, full mixed block", vm.lastFrameGas().gasTotalUsed);
    assertEq(ret, true, "first mixed system call failed");
    assertEq(out1.length, maxPerBlock() * recordSize(), "unexpected first batch length");
    for (uint256 i = 0; i < maxPerBlock(); i++) {
      bytes memory req = (i % 3 == 0) ? makeConsolidation(i) : makeRequest(i);
      assertEq(
        keccak256(slice(out1, i * recordSize(), recordSize())),
        keccak256(makeDequeueRecord(sender(i), req)),
        "unexpected mixed record in first batch"
      );
    }
    assertStorage(queue_head_slot, maxPerBlock(), "unexpected head after first batch");
    assertStorage(queue_tail_slot, total, "unexpected tail after first batch");

    bytes memory out2 = systemCall();
    uint256 rem = total - maxPerBlock();
    assertEq(out2.length, rem * recordSize(), "unexpected second batch length");
    for (uint256 i = 0; i < rem; i++) {
      uint256 idx = maxPerBlock() + i;
      bytes memory req = (idx % 3 == 0) ? makeConsolidation(idx) : makeRequest(idx);
      assertEq(
        keccak256(slice(out2, i * recordSize(), recordSize())),
        keccak256(makeDequeueRecord(sender(idx), req)),
        "unexpected mixed record in second batch"
      );
    }
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
  }

  // testValidatorInvalidSizes checks boundary calldata lengths around empty
  // calldata, 128-byte consolidations, 2352-byte builder requests, and
  // 2394-byte registrations.
  function testValidatorInvalidSizes() public {
    bytes memory cons = makeConsolidation(0);
    bytes memory reg = makeRequest(0);
    uint256[8] memory badSizes = [uint256(0), 127, 129, 130, 2352, 2392, 2393, 2395];

    for (uint256 i = 0; i < badSizes.length; i++) {
      uint256 sz = badSizes[i];
      bytes memory src = sz <= 130 ? cons : reg;
      bytes memory data = new bytes(sz);
      uint256 copyLen = min(sz, src.length);
      for (uint256 k = 0; k < copyLen; k++) {
        data[k] = src[k];
      }
      checkRejected(address(this), data, 0, "invalid validator calldata size accepted with zero value");
      checkRejected(address(this), data, 1, "invalid validator calldata size accepted with 1 wei");
      checkRejected(address(this), data, 0.0005 ether, "invalid validator calldata size accepted with 0.0005 ether");
    }
  }

  // testCrossRoleProofRejected checks domain separation under the real
  // leanXMSS verifier in both directions: a valid validator proof is rejected
  // by the builder contract, and a valid builder proof is rejected by the
  // validator contract, confirming each destination invokes the verifier with
  // its own role domain rather than rejecting early.
  function testCrossRoleProofRejected() public {
    deployRealVerifier();
    vm.chainId(31337);

    address builders = 0x000000000000000000000000000000000000CcCc;
    vm.etch(builders, readHex("bytecode/pq_builder_registrations/main.hex"));

    // 1. Valid validator proof registers on the validator contract, then fails
    //    when reframed as a 2352-byte builder request.
    bytes memory valReq = smokeRequest();
    addRequest(address(this), valReq);

    bytes memory valAsBuilderReq = bytes.concat(slice(valReq, 0, signed_size), slice(valReq, inputSize(), proof_size));
    assertEq(valAsBuilderReq.length, signed_size + proof_size);
    bytes memory expectedBuilderCd = expectedVerifierCalldataWithDomain(valAsBuilderReq, builder_pop_domain, signed_size);
    vm.expectCall(verifier_addr, 0, expectedBuilderCd);
    (bool ret, bytes memory retData) = builders.call{gas: request_gas}(valAsBuilderReq);
    assertEq(ret, false, "validator proof must be rejected by builder contract");
    assertEq(retData.length, 0, "expected no return data");

    // 2. Valid builder proof registers on the builder contract, then fails
    //    when reframed as a 2394-byte validator request.
    bytes memory bldReq = bytes.concat(smokeBlsPubkey(), builderSmokeXmssPubkey(), builderSmokeSignature());
    assertEq(bldReq.length, signed_size + proof_size);
    (ret, retData) = builders.call{gas: request_gas}(bldReq);
    assertEq(ret, true, "expected valid builder proof to succeed");
    assertEq(retData.length, 0, "expected no return data");

    bytes memory bldAsValReq = bytes.concat(
      smokeBlsPubkey(),
      builderSmokeXmssPubkey(),
      smokeExtraPqData(),
      bytes(hex"0020"),
      builderSmokeSignature()
    );
    assertEq(bldAsValReq.length, inputSize() + proof_size);
    bytes memory expectedValCd = expectedVerifierCalldataWithDomain(bldAsValReq, validator_pop_domain, inputSize());
    vm.expectCall(verifier_addr, 0, expectedValCd);
    checkRejected(address(this), bldAsValReq, 0, "builder proof must be rejected by validator contract");
  }
}

contract PQBuilderRegistrationTest is PQRegistrationTest {
  function bytecodeDir() internal pure override returns (string memory) {
    return "pq_builder_registrations";
  }

  function runtimeEnv() internal pure override returns (string memory) {
    return "PQ_BUILDER_REGISTRATIONS_RUNTIME";
  }

  function deploySalt() internal pure override returns (bytes32) {
    return builder_salt;
  }

  function deployAddr() internal pure override returns (address) {
    return builder_addr;
  }

  function popDomain() internal pure override returns (bytes32) {
    return builder_pop_domain;
  }

  function pqDataSize() internal pure override returns (uint256) {
    return 40;
  }

  function sweepThresholdSize() internal pure override returns (uint256) {
    return 0;
  }

  function maxPerBlock() internal pure override returns (uint256) {
    return 1024;
  }

  function smokeXmssPubkey() internal pure override returns (bytes memory) {
    return builderSmokeXmssPubkey();
  }

  function smokeSignature() internal pure override returns (bytes memory) {
    return builderSmokeSignature();
  }

  // testBuilderAcceptsZeroPrefix verifies that, unlike validators, the builder
  // contract has no consolidation prefix check and accepts a 2352-byte request
  // whose pq_data[0:32] is all zero when the verifier accepts the proof.
  function testBuilderAcceptsZeroPrefix() public {
    bytes memory req = makeRequest(0);
    for (uint256 k = 0; k < 32; k++) {
      req[pubkey_size + k] = 0;
    }

    bytes memory expectedCd = expectedVerifierCalldata(req);
    mockVerifier().setExpectedCalldataHash(keccak256(expectedCd));
    vm.expectCall(verifier_addr, 0, expectedCd);

    addRequest(address(this), req);
    assertEq(systemCall(), makeDequeueRecord(address(this), req), "unexpected builder zero-prefix record");
    mockVerifier().setExpectedCalldataHash(bytes32(0));
  }

  // testBuilderRejectsConsolidationAndValidatorSizes verifies that the builder
  // contract has no consolidation path (rejects 128-byte zero-prefix payloads)
  // and rejects 2394-byte validator-sized registrations without calling the
  // verifier.
  function testBuilderRejectsConsolidationAndValidatorSizes() public {
    bytes memory zeroCons = new bytes(consolidation_size);
    bytes memory shapedCons = bytes.concat(
      smokeBlsPubkey(),
      new bytes(32),
      smokeBlsPubkey()
    );
    assertEq(shapedCons.length, consolidation_size);

    bytes memory validatorSized = bytes.concat(
      smokeBlsPubkey(),
      builderSmokeXmssPubkey(),
      smokeExtraPqData(),
      bytes(hex"0020"),
      builderSmokeSignature()
    );
    assertEq(validatorSized.length, 2394);

    mockVerifier().setMode(MockLeanXmssVerifier.Mode.Accept);
    vm.expectCall(verifier_addr, bytes(""), 0);

    checkRejected(address(this), zeroCons, 0, "builder must reject 128 zero bytes");
    checkRejected(address(this), zeroCons, 1, "builder must reject 128 zero bytes with value");
    checkRejected(address(this), shapedCons, 0, "builder must reject 128-byte consolidation payload");
    checkRejected(address(this), shapedCons, 1, "builder must reject 128-byte consolidation payload with value");
    checkRejected(address(this), validatorSized, 0, "builder must reject 2394-byte validator request");
    checkRejected(address(this), validatorSized, 1, "builder must reject 2394-byte validator request with value");
  }
}
