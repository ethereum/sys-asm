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

// EIP-7997 CREATE2 deployment salts and addresses for the EIP-8483 contracts
// (see scripts/pq_verifier_addr.sh).
address constant eip7997_factory = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
bytes32 constant validator_salt = bytes32(uint256(20016546));
address constant validator_addr = 0x8874C93c00294137fc7f76089058d1cdf40A8483;
bytes32 constant builder_salt = bytes32(uint256(11116990));
address constant builder_addr = 0xB02e5E352e1aBbD14eBB6968110CAc90270b8483;
bytes32 constant verifier_salt = bytes32(uint256(5845599));
address constant verifier_addr = 0x0435CdB9d078c10dD7bf49838f916C1A260c8483;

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

bytes32 constant pop_domain = keccak256("leanXMSS registration proof of possession v1");
bytes4 constant verify_selector = bytes4(keccak256("verify(bytes,bytes,bytes)"));

// Pinned keccak256 of ethereum/lean-xmss evm/bytecode/leanxmss.hex (908 bytes).
bytes32 constant leanxmss_runtime_codehash = 0x34334d08c800f1af261fec61ad580792487f1113de46147bb9c4587a167972ac;

// MockLeanXmssVerifier stands in at verifier_addr for the queue/fee/interface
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
// verifier_addr to verify the queue, fee, inhibitor, and exact STATICCALL ABI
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
  function pqDataSize() internal pure virtual returns (uint256);
  function sweepThresholdSize() internal pure virtual returns (uint256);
  function maxPerBlock() internal pure virtual returns (uint256);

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

  // testRequestSize checks that invalid calldata sizes are rejected. (Note:
  // makeRequest(0) has non-zero pq_data[0:32], so 128 bytes also reverts on
  // the validator consolidation path.)
  function testRequestSize() public {
    bytes memory req = makeRequest(0);
    uint256[9] memory sizes = [
      uint256(1),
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
      checkRejected(address(this), data, registration_fee, "unexpected size accepted");
      checkRejected(address(this), data, 0, "unexpected size accepted with zero value");
    }
  }

  // testFuzzRequestSize rejects any non-empty registration-prefixed calldata
  // whose length differs from REQUEST_SIZE.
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
  // canonical 2596-byte ABI encoding of
  // verify(pk, message, sig) to verifier_addr across distinct keys,
  // big-endian leaf indices (0, 0x04030201, 0xffffffff), unique full
  // signatures, and chain ids.
  function testVerifierCalldata() public {
    uint32[3] memory leaves = [uint32(0), uint32(0x04030201), type(uint32).max];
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
    addRequest(address(this), req, registration_fee);
    assertEq(systemCall(), makeRecord(address(this), req), "unexpected smoke record");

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
      checkRejected(address(this), flip(req, flipOffsets[i]), registration_fee, "mutated smoke proof must fail");
    }

    // Swapping the 4-byte leaf index from big-endian (04030201) to
    // little-endian (01020304) must fail verification.
    bytes memory leLeafReq = bytes.concat(req);
    leLeafReq[inputSize() + 0] = 0x01;
    leLeafReq[inputSize() + 1] = 0x02;
    leLeafReq[inputSize() + 2] = 0x03;
    leLeafReq[inputSize() + 3] = 0x04;
    checkRejected(address(this), leLeafReq, registration_fee, "little-endian leaf index must fail");

    // Swapping the 40-byte public key from P || root to root || P must fail verification.
    bytes memory swappedPkReq = bytes.concat(req);
    for (uint256 k = 0; k < 20; k++) {
      swappedPkReq[pubkey_size + k] = req[pubkey_size + 20 + k];
      swappedPkReq[pubkey_size + 20 + k] = req[pubkey_size + k];
    }
    checkRejected(address(this), swappedPkReq, registration_fee, "swapped P/root public key must fail");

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

  // testCreate2Deployment checks that deploying ctor.hex through the EIP-7997
  // CREATE2 factory with deploySalt() lands at deployAddr() with the expected
  // runtime code.
  function testCreate2Deployment() public {
    vm.skip(vm.envExists(runtimeEnv()), "the runtime code is from the environment");
    vm.etch(eip7997_factory, readHex("bytecode/factory/main.hex"));
    bytes memory initcode = readHex(string.concat("bytecode/", bytecodeDir(), "/ctor.hex"));
    (bool ok, bytes memory ret) = eip7997_factory.call(bytes.concat(deploySalt(), initcode));
    assertTrue(ok, "EIP-7997 deployment failed");
    assertEq(ret.length, 20, "expected 20-byte deployed address");
    address deployed = address(bytes20(ret));
    assertEq(deployed, deployAddr(), "unexpected EIP-7997 contract address");
    assertEq(deployed.code, addr.code, "deployed runtime mismatch");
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

    assertEq(getCurrentFee(), registration_fee, "unexpected fee");
    addRequest(sender(count), makeRequest(count), registration_fee);

    checkRecords(systemCall(), maxPerBlock(), count + 1 - maxPerBlock());
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    assertEq(systemCall().length, 0, "expected an empty queue");

    addRequest(sender(count + 1), makeRequest(count + 1), registration_fee);
    checkRecords(systemCall(), count + 1, 1);
  }

  // testFeeGetterRejectsValue verifies the empty-calldata fee getter reverts
  // when value is attached, preventing accidentally lost funds.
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

    vm.prank(sysaddr);
    (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}(hex"01");
    assertEq(ret, true);
    assertEq(data.length, count * recordSize(), "system call should drain the queue");
    assertStorage(inhibitor_slot, inhibitor, "expected inhibitor in slot 0");
    assertStorage(unused_slot, 0, "expected unused slot untouched");

    assertTrue(reverts("", 0), "expected fee getter to fail");
    checkRejected(address(this), makeRequest(1), 1 ether);

    vm.prank(sysaddr);
    (ret,) = addr.call{gas: system_call_gas_limit}(hex"01");
    assertEq(ret, true);
    assertStorage(inhibitor_slot, inhibitor, "expected inhibitor in slot 0");

    systemCall();
    assertStorage(inhibitor_slot, 0, "expected inhibitor slot cleared");
    assertEq(getCurrentFee(), registration_fee, "unexpected fee after re-enabling");

    addRequest(address(this), makeRequest(2), registration_fee);
  }

  // testSystemCallInputs checks that a system call with any input disables
  // the queue, and still returns the records.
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

      assertEq(systemCall().length, 0, "expected an empty queue");
      assertStorage(inhibitor_slot, 0, "expected inhibitor slot cleared");
      assertEq(getCurrentFee(), registration_fee, "unexpected fee");
    }
  }

  // testCallersNextToSystemAddress checks that the two addresses next to the
  // system address are users like any other.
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
  // disables the queue.
  function testInhibitorValues() public {
    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor));
    assertTrue(reverts("", 0), "expected inhibitor to disable fee getter");
    checkRejected(address(this), makeRequest(0), 1 ether, "expected inhibitor to disable requests");

    for (uint256 bit = 0; bit < 256; bit++) {
      uint256 val = inhibitor ^ (uint256(1) << bit);
      vm.store(addr, bytes32(inhibitor_slot), bytes32(val));
      assertEq(getCurrentFee(), registration_fee, "only exact INHIBITOR disables the queue");
    }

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
  // tail, sender and value.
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
            uint256 sweepOst = base + 148;
            assembly {
              mstore(add(add(expected, 32), sweepOst), word)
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

  // checkRecords verifies that a system call's output holds count records,
  // those of the requests from startIndex on.
  function checkRecords(bytes memory out, uint256 startIndex, uint256 count) internal view {
    assertEq(out.length, count * recordSize());
    for (uint256 i = 0; i < count; i++) {
      bytes memory record = makeRecord(sender(startIndex + i), makeRequest(startIndex + i));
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
      uint16 s = uint16(0x0100 + (x % 0xff00));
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
  // the registration contract must send to verifier_addr for req on the current
  // chain.
  function expectedVerifierCalldata(bytes memory req) internal view returns (bytes memory) {
    bytes memory pk = slice(req, pubkey_size, xmss_pubkey_size);
    bytes32 m0 = keccak256(abi.encodePacked(pop_domain, vm.getChainId(), slice(req, 0, signed_size)));
    bytes memory message = abi.encodePacked(m0, bytes8(0));
    bytes memory sig = slice(req, inputSize(), proof_size);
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

  function makeRecord(address from, bytes memory req) internal pure returns (bytes memory) {
    if (sweepThresholdSize() == 2 && req.length == consolidation_size) {
      return abi.encodePacked(from, req, bytes2(0));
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

  // smokeRequest returns a real leanXMSS proof-of-possession request signed
  // with ethereum/lean-xmss's evm/xmss.py at leaf 0x04030201 (big-endian
  // 0x04030201 inside the 2264-byte signature) for chainId 31337.
  function smokeRequest() internal pure returns (bytes memory) {
    bytes memory bls = hex"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    bytes memory xmss = hex"13bb18d4663ae8bc58922b2bcf11cff836e39612d7e6afff441b6fdebfc11cc6d2ba243268311bd9";
    bytes memory extra = pqDataSize() == 80
      ? bytes(hex"a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8")
      : bytes("");
    bytes memory sweep = sweepThresholdSize() == 2 ? bytes(hex"3412") : bytes("");
    bytes memory sig = bytes.concat(
      hex"04030201598923516a48332b9d0030b072c30d48cf2983add064294cffaccfa6f57ce4d7749415ae601be348257e12f98f282db8282eec8441eaea8a337eb5431100dc851e8e6131244fbfa3b21c63f2573d94c71b83d3ee46d018ba2b8d0955254a5b1e9a7c69360a314cd9cad63da37a508d780d1fbd876e244981479d929a9903599b48fdabf8258abf7eaf352c64b959ffe387731616236574104a1985b0d9b3758e3241a1912928b1a4d2237d29fdfd5d20846afb9952bb23db487c658cac1d4ef1b70c28fb6f4e22deddbb27c2c21c6f6b6da42c843f994dafe07b3c29ad82d85e2d58c521261cdde1371dec6b7c1d252bdd4c1e752f53852062c53007c08d052abebf33eb9bda7f544c1b35b65cfbb2913e705984e89615aea842a499ac18187f63eabae83cc9d4873885e1cfe8cecdb37adf7ac7009b2174187e2aba6dd49012228aceb51cc5f4da6488211021778b0905ee8ddf0802e67db903c3d39f6b6357134ab36f109599f02b2fcf86b64ded9ecf8468a13e979763ad126a8b629f00f63a1f9d6db6c5583ede31f47541dfd01a2dc936fd6d59ba38389ce1301e3f81d4b71ee210a307e25894f3318ca7ec61a77719d21b662a848b3d2c6f60e95885d5938219d0b4bcf677910e1efc661a3b1d0502b2bebb58bb2e3aa2a1a091c80b00b42ec5e9ea347d427236423d8f01269e941886fdd68dea8dd26476d61afe22d68c80ee820696047cb33db24f93de40c516721d024b2178cd614d088c58cf33ecf871095ec3afb08cc15942bf1f91590e7122b707c178bc601fedae007ac372a4cbd6052bc6873d2d117c529c4d189ecb8df1bbc7d65e371fddb716f7fefe7518713866b555dcdad73babb62ad3d47108478fa3ea3f89453b0c8bed78051b8f4c3a039ca22ab62d7476142d6ecc58c9113eac1239c6558e432932ae9003092ee4f4557ed500e1d5c50516de82c18457a0c5c2a1cf9f8f53002de4d67cf20991cb0d11136f6ed8b8fd565e6b6bf9743b490183fe51a6e88ca91be5d9589cabe42a4ebffb2821ed38e5a66290c93c0086ea079c07718b772b0bd5b787f49cf18b7cc6ea8f5070b9ae21d657cc2fdee713637e3fefdc0aa4d4546a74a4a0a38ee52238d93d09455f34a3766ec85c48de4b6ae29487ce9782b90a14e3f23dcdfb5ac2a5c61fb01968e83b979d4d9967e1aeb48a749f5674abfce1010d9565e6a9a687fc1d979dfaa2febc5923a67e4fee377f5e6c8e841a10a091cc3e426da42d05b90bb823cc838aa54d83dad0b9acf636d718f59323f5497911e334bb93947c7a31ac0e0828f41e0e1e2a2ad15e2ec36a538dfaf788abeea38814fba8caca2b86c6a7b43863e6750d2de1be5492cd8bfa6967231ee280814e22653c9a7f8f3090ef8875c0dfbaf6b17953a5ba30f548c92cbd1a9ed46afa192852138601aefddaadf8afaeeb462f4ff9fdf106c39502e76c0580969dc5600b5d6e7e8376e579444f8da0f01a42811d3c4eda5bbeae58de14012b69af4ac66d7bb74d7c3dc186c7f9e037c840971c2fbb4d002913df8cff6c72c3a3f3e4e9bfaccb9269bb9542c472907138c9cd0678e9cf519752ce329d060ac4b1ce9c58ee12d0b1171e9768417f08d83df8d9b63c6f1c88f5d5e00d289801980f9f6e5005afa37a472c006fb5b5589d1b7702b9251d9689f1618f3270215eacc0bf2e63db143d2254e1854a24b64cbc8dc2d9f0c0117134aeee6bb6904f58855b0626775cded78caa1805c2a70101765045dabadaf1db065edbf3495ee0b41262d51273a9052de8c887bb9fded1f2f65b5e443304e96855fd1069829b804d737002d2ac0aa1226a6bc84441d292f1656c13af76539acf714434708614425f9086b8afc29bfddead3b29d69ab7b0c92e52be6e4d3196852535cf44dd522014f01dd95e2dcae51436ebeb2ca8e10364b356ac1140264ecb0e9ec4459e77dab7a40fad29ab99d71827d54ea26e85931b2848277fbbd2dfd710788ca38366502625454b16c7bcb83eb397898fe3580ce003d3e095b2238a1bc1f45fbbfafa5e6583820aea50ccb8b7f56d3303a2cddacf1ff1dd00fc00af5190bf95353dd163069e46eb03db767f21ebe6bce4f6f31810e54ea84d4451923c7a4fe6ede3e47b0e67a7a740aa776ca3beebe34f23cc90ca08c89d9df1f22ff2dc6238835d934e58a7ad29ea60406f456a7712bfd94bb7a13538d2e04ac7a9849cdfba3d12d8015b8ee60aba3261b54343cff9d34de2309a5118c3878f5f0edbf7e775d94606cb69e87fb67768c42438fbd9e1f079c103728772e3ea4190a5eac27cd052ebcc1719c5da9cc9ffc4ed5bc3c8ce32643d9ba231192d76f8a999560896445c0c17c42cb2dfec835b5bdfa77d59af92b1706cdfea770c9150bdcab213bbe61c933603d99b673fe747b5d7ae8a176bf44a1c0e941f85e7bdfced2fde15e18024562b920fa193c9c4065b7578ff0ea421b22e58f9aa7e855ca7f60e7cdc78a0ddf593895fabb0923cc4f8f390c4d21d45dd785cefadedafc5c8d3d939077e7491c11b41b3c009ee7ac4fe4756e95adc0cae255720c01f4ac9f247f6fda5767880ca88a15c29483ba6441f74946b3e5ef55fd527a146224ed84e397237d1afb6b60c4bcd3a58ffc14adb750b48af817cd548cc2f0f79747f99ce0d7dc18db245ec0a8d1adec5a6df3f4c5bfbb6cc956c96a0f858834aaa282332dfd11dade65338094eb40cc9c276d6728d9838629928e94ce32d1fb564915d4ae84dec3aa65a7edbd7cbfc6251c1e752302b9ad02123b59059f72ca742cdf4e0221ec66e38d87b67de50bc37f1fd01dbe5705a1ba2bb733fe8555b7009e93ee2515d45fc92b29a75b89c688f570dd2fba6d0d3cfc9a3b078342166913b27e16d95711737b69f4a0aa7ec1f4721dce93c13fa335fff08790bddfe1639269ad2b46415623fe0af8f89db5851ac9a359b08785cff8973d3e42490fa7419483ef637cdc90a86d25a1503e479ae9ec38bf7dcc1b5a96ef43b5e3db49137f90faa6b06b8c8cc0ebd8e3c29cff882cb35fdc8436a56ae3272259568dcedbf361e50b8ec0386302be4c764c79fc8498a23e842d6bb515a7fd034eb79eb4f884581ab7a1d1b38a4355749e898b46a7f9599086ef2f0439e8e6c663d829981cce129e3d064577f0d7fe2966b8154280bf34392"
    );
    return bytes.concat(bls, xmss, extra, sweep, sig);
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

  function pqDataSize() internal pure override returns (uint256) {
    return 80;
  }

  function sweepThresholdSize() internal pure override returns (uint256) {
    return 2;
  }

  function maxPerBlock() internal pure override returns (uint256) {
    return 1024;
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

  // testUnsignedData checks that the proof doesn't sign pq_data[40:80] or
  // sweep_threshold: a request registers under the real verifier across zero,
  // 0xff, and arbitrary values for both fields, packs sweep_threshold in slot 0
  // bits 240..255, emits the 150-byte LOG0, and dequeues the exact 150-byte
  // record.
  function testUnsignedData() public {
    deployRealVerifier();
    vm.chainId(31337);

    bytes[3] memory values = [
      new bytes(40),
      bytes.concat(bytes32(type(uint256).max), bytes8(type(uint64).max)),
      bytes.concat(keccak256("other values"), bytes8(keccak256("other values tail")))
    ];
    bytes2[3] memory sweeps = [bytes2(0x0000), bytes2(0xffff), bytes2(0x3412)];

    for (uint256 i = 0; i < values.length; i++) {
      assertEq(values[i].length, dataSize() - signed_size);
      bytes memory req = smokeRequest();
      for (uint256 k = 0; k < values[i].length; k++) {
        req[signed_size + k] = values[i][k];
      }
      req[dataSize()] = sweeps[i][0];
      req[dataSize() + 1] = sweeps[i][1];

      bytes memory record = makeRecord(address(this), req);
      assertEq(record.length, 150);

      vm.expectEmitAnonymous(false, false, false, false, true);
      assembly {
        log0(add(record, 32), mload(record))
      }

      addRequest(address(this), req, registration_fee);
      // Verify slot 0 packing explicitly: sweep_threshold (2B) ++ 0x00*10 ++ caller (20B).
      uint256 slot0 = load(queue_storage_offset);
      assertEq(uint16(slot0 >> 240), uint16(sweeps[i]), "unexpected sweep_threshold in slot 0");
      assertEq((slot0 >> 160) & ((uint256(1) << 80) - 1), 0, "expected 10 zero bytes in slot 0");
      assertEq(address(uint160(slot0)), address(this), "unexpected caller in slot 0");

      assertEq(systemCall(), record, "unexpected record");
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
    checkRejected(address(this), req, registration_fee, "registration with zero prefix must revert");
  }

  // testRegistrationAcceptsNonZeroPrefix verifies that a single non-zero bit
  // anywhere in pq_data[0:32] (first or last byte) passes the prefix check.
  function testRegistrationAcceptsNonZeroPrefix() public {
    bytes memory req = makeRequest(0);
    for (uint256 k = 0; k < 32; k++) {
      req[pubkey_size + k] = 0;
    }

    addRequest(address(this), flip(req, pubkey_size), registration_fee);
    addRequest(address(this), flip(req, pubkey_size + 31), registration_fee);
  }

  // testConsolidation checks 128-byte consolidations: fee and inhibitor checks,
  // zero-prefix enforcement, no verifier call (even with empty or rejecting
  // verifier), self-consolidations allowed, sweep_threshold = 0x0000 in slot 0,
  // 150-byte LOG0, storage write isolation, and 150-byte dequeue record.
  function testConsolidation() public {
    bytes memory cons = makeConsolidation(0);
    assertEq(cons.length, consolidation_size);

    // Fee checks.
    checkRejected(address(this), cons, 0, "consolidation with zero fee must revert");
    checkRejected(address(this), cons, registration_fee - 1, "consolidation with low fee must revert");

    // Non-zero byte anywhere in pq_data[0:32] must revert.
    uint256[3] memory badOffsets = [pubkey_size, pubkey_size + 15, pubkey_size + 31];
    for (uint256 i = 0; i < badOffsets.length; i++) {
      checkRejected(address(this), flip(cons, badOffsets[i]), registration_fee, "non-zero consolidation prefix must revert");
    }

    // Inhibitor blocks consolidations.
    vm.store(addr, bytes32(inhibitor_slot), bytes32(inhibitor));
    checkRejected(address(this), cons, registration_fee, "inhibited consolidation must revert");
    vm.store(addr, bytes32(inhibitor_slot), bytes32(0));

    // Must succeed without calling VERIFIER, even when VERIFIER rejects.
    mockVerifier().setMode(MockLeanXmssVerifier.Mode.Reject);
    vm.expectCall(verifier_addr, bytes(""), 0);

    bytes memory record = makeRecord(address(this), cons);
    assertEq(record.length, 150);
    assertEq(bytes2(slice(record, 148, 2)), bytes2(0), "consolidation record sweep_threshold must be zero");

    vm.expectEmitAnonymous(false, false, false, false, true);
    assembly {
      log0(add(record, 32), mload(record))
    }

    vm.record();
    addRequest(address(this), cons, registration_fee + 7);
    (, bytes32[] memory writes) = vm.accesses(addr);
    for (uint256 w = 0; w < writes.length; w++) {
      uint256 slot = uint256(writes[w]);
      assertTrue(slot == queue_tail_slot || (slot >= queue_storage_offset && slot < queue_storage_offset + slotsPerItem()), "unexpected slot written");
    }
    assertStorage(inhibitor_slot, 0, "consolidation changed inhibitor slot");
    assertStorage(unused_slot, 0, "consolidation changed unused slot");
    assertEq(load(queue_storage_offset), uint256(uint160(address(this))), "expected zero sweep_threshold in slot 0");
    assertEq(addr.balance, registration_fee + 7, "contract must keep fee + overpayment");

    // Still succeeds when VERIFIER has no deployed code at all.
    vm.etch(verifier_addr, "");
    bytes memory cons2 = makeConsolidation(1);
    addRequest(sender(1), cons2, registration_fee);

    // Self-consolidation (target_pubkey == validator_pubkey) is accepted by the EL contract.
    bytes memory pub = slice(cons, 0, pubkey_size);
    bytes memory selfCons = bytes.concat(pub, new bytes(32), pub);
    assertEq(selfCons.length, consolidation_size);
    addRequest(sender(2), selfCons, registration_fee);

    bytes memory out = systemCall();
    bytes memory expected = bytes.concat(
      makeRecord(address(this), cons),
      makeRecord(sender(1), cons2),
      makeRecord(sender(2), selfCons)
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
    addRequest(sender(0), reg, registration_fee);
    assertEq(uint16(load(queue_storage_offset) >> 240), 0xffff, "expected non-zero sweep_threshold");

    // Drain the queue so head and tail reset to 0 while queue_storage_offset
    // still holds the old registration's slot 0 value with 0xffff in bits 240..255.
    assertEq(systemCall(), makeRecord(sender(0), reg), "unexpected registration record");
    assertEq(uint16(load(queue_storage_offset) >> 240), 0xffff, "expected drained slot 0 to retain old word");

    // A consolidation written to index 0 must overwrite bits 240..255 with 0x0000.
    bytes memory cons = makeConsolidation(9);
    bytes memory expectedRecord = makeRecord(sender(1), cons);
    assertEq(bytes2(slice(expectedRecord, 148, 2)), bytes2(0));

    vm.expectEmitAnonymous(false, false, false, false, true);
    assembly {
      log0(add(expectedRecord, 32), mload(expectedRecord))
    }

    addRequest(sender(1), cons, registration_fee);
    assertEq(load(queue_storage_offset), uint256(uint160(sender(1))), "stale sweep_threshold remained in slot 0");
    assertEq(systemCall(), expectedRecord, "unexpected reused-slot consolidation record");
  }

  // testMixedRegistrationsAndConsolidations queues more than MAX_PER_BLOCK
  // interleaved registrations and consolidations and verifies FIFO dequeue
  // across blocks.
  function testMixedRegistrationsAndConsolidations() public {
    uint256 total = maxPerBlock() + 25;
    for (uint256 i = 0; i < total; i++) {
      bytes memory req = (i % 3 == 0) ? makeConsolidation(i) : makeRequest(i);
      addRequest(sender(i), req, registration_fee);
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
        keccak256(makeRecord(sender(i), req)),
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
        keccak256(makeRecord(sender(idx), req)),
        "unexpected mixed record in second batch"
      );
    }
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
  }

  // testValidatorInvalidSizes checks boundary calldata lengths around both
  // 128-byte consolidations and 2394-byte registrations.
  function testValidatorInvalidSizes() public {
    bytes memory cons = makeConsolidation(0);
    bytes memory reg = makeRequest(0);
    uint256[6] memory badSizes = [uint256(127), 129, 130, 2392, 2393, 2395];

    for (uint256 i = 0; i < badSizes.length; i++) {
      uint256 sz = badSizes[i];
      bytes memory src = sz <= 130 ? cons : reg;
      bytes memory data = new bytes(sz);
      uint256 copyLen = min(sz, src.length);
      for (uint256 k = 0; k < copyLen; k++) {
        data[k] = src[k];
      }
      checkRejected(address(this), data, registration_fee, "invalid validator calldata size accepted");
      checkRejected(address(this), data, 0, "invalid validator calldata size accepted with zero value");
    }
  }

  // testProofForBothContracts checks that one real leanXMSS proof registers a
  // key in both the validator (2394 B) and builder (2352 B) contracts.
  function testProofForBothContracts() public {
    deployRealVerifier();
    vm.chainId(31337);

    address builders = 0x000000000000000000000000000000000000CcCc;
    vm.etch(builders, readHex("bytecode/pq_builder_registrations/main.hex"));

    bytes memory req = smokeRequest();
    addRequest(address(this), req, registration_fee);

    // The builder request has no extra 40 bytes of pq_data or 2-byte sweep_threshold.
    bytes memory builderReq = bytes.concat(slice(req, 0, signed_size), slice(req, inputSize(), proof_size));
    assertEq(builderReq.length, signed_size + proof_size);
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

  function deploySalt() internal pure override returns (bytes32) {
    return builder_salt;
  }

  function deployAddr() internal pure override returns (address) {
    return builder_addr;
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

    addRequest(address(this), req, registration_fee);
    assertEq(systemCall(), makeRecord(address(this), req), "unexpected builder zero-prefix record");
    mockVerifier().setExpectedCalldataHash(bytes32(0));
  }
}
