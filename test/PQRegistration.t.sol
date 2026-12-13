// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./Test.sol";
import {Vm} from "forge-std/Vm.sol";

// The two values of the excess slot that aren't an excess. With the inhibitor
// the queue is disabled. With the pre-fork value, which the constructor
// stores, no system call was made yet and a request pays the fixed fee.
uint256 constant inhibitor = type(uint256).max;
uint256 constant pre_fork = type(uint256).max - 1;
uint256 constant pre_fork_fee = 0.0005 ether;

uint256 constant pubkey_size = 48;
uint256 constant signed_size = 84; // pubkey (48) ++ xmss_pubkey (36)
uint256 constant proof_size = 1894;
uint256 constant system_call_gas_limit = 30_000_000;

// The gas a request gets when a test checks how much of it is left. A call
// that reverts leaves most of it, and a halt takes all of it.
uint256 constant request_gas = 30_000_000;

string constant pop_file = "test/vectors/leanxmss/leanxmss_pop.json";
bytes32 constant pop_domain = keccak256("leanXMSS registration proof of possession v1");
bytes28 constant xmss_frame = hex"001a6c65616e584d53533a6e31383a6833323a773476373254313437";

// The addresses the tests put two wrappers at: the one of the leanXMSS
// verifier, and the one of its codeword check. The contracts don't call them.
// The tests use them to say why a request is rejected.
address constant verifier = 0x000000000000000000000000000000000000DdDD;
address constant codewordCheck = 0x000000000000000000000000000000000000EEEe;

// Entry is a request of the vectors file, with what the file says about it.
struct Entry {
  bytes blsPubkey;
  bytes xmssPubkey;
  // The 36 bytes that a validator's request has after the keys. The proof
  // doesn't sign them.
  bytes pqData;
  // The 36-byte message that the signature was made for.
  bytes message;
  uint256 leafIndex;
  bytes signature;
  // Whether the signature verifies for the message, under xmssPubkey.
  bool verifies;
  // Whether a contract has to accept the request, on the chain of the file.
  bool registers;
}

// PQRegistrationTest holds the tests shared by the two EIP-8483 contracts, the
// one for validators and the one for builders. They differ in the size of
// pq_data and in the fee and queue parameters.
//
// The requests come from leanxmss_pop.json, which leanxmss-evm-verifier
// generates and scripts/pq_vectors.sh copies with the other vectors. It has
// proofs of possession, and requests that a contract must reject, each one
// built for one mistake of a contract. The README.md next to it says what each
// entry is. The contracts verify a proof with the code of
// src/common/leanxmss.eas, which test/LeanXmss.t.sol tests through wrappers.
//
// setUp puts the runtime code at addr with empty storage, which is the state
// after the first system call: a zero excess and the dynamic fee. The tests of
// the fixed fee start with beforeFork.
//
// The runtime code is the one of bytecode/, unless the environment variable
// that runtimeEnv names has another one, in hex. That is for running these
// tests on a changed contract, to see that they catch the change.
abstract contract PQRegistrationTest is Test {
  // The requests of the three proofs of the vectors file.
  bytes[3] requests;

  function setUp() public {
    vm.etch(addr, runtime());
    vm.etch(fakeExpo, readHex("bytecode/fake_expo_test/main.hex"));
    vm.etch(verifier, readHex("bytecode/leanxmss_test/main.hex"));
    vm.etch(codewordCheck, readHex("bytecode/leanxmss_codeword_test/main.hex"));

    string memory pop = file();
    for (uint256 i = 0; i < 3; i++) {
      requests[i] = requestOf(entry(pop, item("proofs", i)));
    }
  }

  // --------------------------------------------------------------------------
  // parameters ---------------------------------------------------------------
  // --------------------------------------------------------------------------

  function bytecodeDir() internal pure virtual returns (string memory);
  function runtimeEnv() internal pure virtual returns (string memory);
  function pqDataSize() internal pure virtual returns (uint256);
  function targetPerBlock() internal pure virtual returns (uint256);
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

    checkRejected(address(this), hex"1234", 1, "request too small");
    checkRejected(address(this), slice(req, 0, inputSize()), 1, "input without the proof");
    checkRejected(address(this), slice(req, inputSize(), proof_size), 1, "proof without the input");
    checkRejected(address(this), slice(req, 0, req.length - 1), 1, "one byte short");
    checkRejected(address(this), bytes.concat(req, hex"00"), 1, "one byte long");
    checkRejected(address(this), bytes.concat(hex"deadbeef", req), 1, "ABI-style call (4-byte selector prefix)");
    checkRejected(address(this), req, 0, "fee too small");

    assertStorage(count_slot, 0, "expected no requests enqueued");
    assertStorage(queue_tail_slot, 0, "expected no requests enqueued");
  }

  // testRequest verifies a single request is accepted, logged and read
  // successfully, and that the proof is neither stored nor logged.
  function testRequest() public {
    checkRequest(1);
  }

  // testRequestBeforeFork verifies the same for a request added before the
  // first system call, which pays the fixed fee.
  function testRequestBeforeFork() public {
    beforeFork();
    checkRequest(pre_fork_fee);
  }

  // checkRequest adds a request that pays the given fee and reads it with a
  // system call.
  function checkRequest(uint256 fee) internal {
    bytes memory req = makeRequest(1);
    bytes memory record = makeRecord(address(this), req);
    assertEq(record.length, recordSize());
    uint256 excess = load(excess_slot);

    vm.expectEmitAnonymous(false, false, false, false, true);
    assembly {
      log0(add(record, 32), mload(record))
    }

    addRequest(address(this), req, fee);
    assertStorage(excess_slot, excess, "a request changed the excess slot");
    assertStorage(count_slot, 1, "unexpected request count");
    assertEq(addr.balance, fee, "the contract keeps the fee");

    // Nothing is written past the request's slots. The first bytes of the
    // proof would otherwise be in the last slot, and the rest after it.
    uint256 last = queue_storage_offset + slotsPerItem() - 1;
    uint256 trailing = (slotsPerItem() - 1) * 32 - inputSize();
    uint256 mask = (uint256(1) << (8 * trailing)) - 1;
    assertEq(load(last) & mask, 0, "proof bytes in the last slot");
    assertStorage(last + 1, 0, "unexpected write past the request");

    bytes memory out = systemCall();
    assertEq(out, record, "unexpected record");
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    assertStorage(count_slot, 0, "expected request count reset");
    checkExcess(0);
  }

  // testRequestRecordsCaller verifies the recorded source_address is the
  // caller, the field the consensus layer checks against the owner.
  function testRequestRecordsCaller() public {
    address caller = 0xCAfEcAfeCAfECaFeCaFecaFecaFECafECafeCaFe;
    bytes memory req = makeRequest(2);
    addRequest(caller, req, 1);

    bytes memory out = systemCall();
    assertEq(address(bytes20(slice(out, 0, 20))), caller, "source_address must be the caller");
    assertEq(slice(out, 20, inputSize()), slice(req, 0, inputSize()), "unexpected input");
  }

  // testOverpayment verifies the contract keeps all the value it is sent.
  function testOverpayment() public {
    addRequest(address(this), makeRequest(0), 5);
    assertEq(addr.balance, 5);
  }

  // testRequestWrites checks that a request writes only the request count, the
  // queue tail and its own slots, and that the contract logs only the record.
  function testRequestWrites() public {
    for (uint256 i = 0; i < 3; i++) {
      bytes memory req = makeRequest(i);
      vm.record();
      vm.recordLogs();
      (bool ret,) = send(address(this), req, 1);
      assertEq(ret, true, "expected call to succeed");

      uint256 first = queue_storage_offset + i*slotsPerItem();
      (, bytes32[] memory writes) = vm.accesses(addr);
      for (uint256 w = 0; w < writes.length; w++) {
        uint256 slot = uint256(writes[w]);
        bool header = slot == count_slot || slot == queue_tail_slot;
        assertTrue(header || (slot >= first && slot < first + slotsPerItem()), "unexpected slot written");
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

  // --------------------------------------------------------------------------
  // proof of possession ------------------------------------------------------
  // --------------------------------------------------------------------------
  //
  // A proof of possession is a leanXMSS signature at any leaf, by the leanXMSS
  // key of the request, of
  //
  //   M = keccak256(pop_domain ++ chain_id ++ pubkey ++ xmss_pubkey) ++ 0x00000000
  //
  // A contract accepts a request when its calldata has the size of a request
  // and the signature verifies for M: its digest is a codeword and its path
  // reaches the root of the key.

  // testEveryEntry sends the request of every entry of the vectors file, with
  // the dynamic fee. The contract accepts the ones that the file says
  // register, and rejects the others.
  function testEveryEntry() public {
    checkEveryEntry(false);
  }

  // testEveryEntryBeforeFork does the same before the first system call, with
  // the fixed fee.
  function testEveryEntryBeforeFork() public {
    beforeFork();
    checkEveryEntry(true);
  }

  // checkEveryEntry sends the 29 requests of the vectors file. Four of them
  // register: the three proofs (at leaves 0, 0xa5c37e19 and 0xffffffff) and
  // zeroLastSibling.
  function checkEveryEntry(bool fixedFee) internal {
    string memory pop = file();
    assertEq(abi.decode(vm.parseJson(pop, ".leftOut"), (string[])).length, 0, "expected no entry left out");

    uint32[3] memory proofLeaves = [uint32(0), 0xa5c37e19, 0xffffffff];
    for (uint256 i = 0; i < proofLeaves.length; i++) {
      assertEq(entry(pop, item("proofs", i)).leafIndex, proofLeaves[i], "unexpected proof leaf");
    }

    string[5] memory lists = ["proofs", "wrongMessage", "notCodeword", "wrongRoot", "otherChain"];
    uint8[5] memory sizes = [3, 18, 2, 3, 2];
    uint256 registered;
    for (uint256 l = 0; l < lists.length; l++) {
      assertFalse(vm.keyExistsJson(pop, item(lists[l], sizes[l])), lists[l]);
      for (uint256 i = 0; i < sizes[l]; i++) {
        registered += checkEntry(pop, item(lists[l], i), fixedFee) ? 1 : 0;
      }
    }
    registered += checkEntry(pop, ".zeroLastSibling", fixedFee) ? 1 : 0;
    assertEq(registered, 4, "unexpected number of requests that register");
    assertStorage(queue_tail_slot, 4, "unexpected tail");
  }

  // checkEntry sends the request of an entry, and returns whether it
  // registers. What the file says about the entry must hold: its signature
  // verifies or not, and any signature that verifies for M registers.
  function checkEntry(string memory pop, string memory key, bool fixedFee) internal returns (bool) {
    Entry memory e = entry(pop, key);
    assertEq(verifies(e), e.verifies, key);
    assertEq(e.registers, e.verifies && sameBytes(e.message, popMessage(e)), key);

    bytes memory req = requestOf(e);
    uint256 fee = fixedFee ? pre_fork_fee : getCurrentFee();
    if (e.registers) {
      addRequest(address(this), req, fee);
    } else {
      // The value covers any fee, so the fee isn't what rejects the request.
      checkRejected(address(this), req, 1 ether, key);
    }
    return e.registers;
  }

  // testWrongMessage checks that a request is rejected when its proof signs
  // another message than M. Each entry is a signature of what a contract with
  // one mistake in its computation of M would hash: a part left out, left at
  // zero, in another shape or with another value. The verifier accepts each
  // signature for the message of its entry.
  //
  // The entry withPqData signs M with the trailing 36 bytes of pq_data after
  // the keys. Only a validator's request has those bytes, so for builders it
  // is one more signature of another message.
  function testWrongMessage() public {
    string memory pop = file();
    string[18] memory names = [
      "noDomain", "noChainId", "noBlsPubkey", "noXmssPubkey", "noParameter", "zeroDomain", "zeroChainId", "swappedKeys",
      "chainIdEightBytes", "chainIdLittleEndian", "paddedBlsPubkey", "leftPaddedBlsPubkey", "domainNotHashed", "withPqData",
      "nextChainId", "xmss32Bytes", "leftPaddedMessage", "dirtyMessageTail"
    ];
    for (uint256 i = 0; i < names.length; i++) {
      string memory key = item("wrongMessage", i);
      assertEq(vm.parseJsonString(pop, string.concat(key, ".name")), names[i]);
      Entry memory e = entry(pop, key);
      assertFalse(sameBytes(e.message, popMessage(e)), names[i]);
      assertTrue(verifies(e), names[i]);
      checkRejected(address(this), requestOf(e), 1 ether, names[i]);
    }

    // What the contract hashes isn't in the list: the same computation in
    // Solidity gives the message of each proof.
    for (uint256 i = 0; i < 3; i++) {
      Entry memory e = entry(pop, item("proofs", i));
      assertEq(e.message, popMessage(e), "unexpected message of a proof");
    }
  }

  // testNotCodeword checks that a request is rejected when the digest of its
  // proof isn't a codeword. The digits of the two entries sum to 146 and to
  // 148, where a codeword sums to 147, and their chains reach the root of the
  // key. So the codeword check is the only one that rejects them.
  function testNotCodeword() public {
    string memory pop = file();
    string[2] memory names = ["sum146", "sum148"];
    for (uint256 i = 0; i < names.length; i++) {
      string memory key = item("notCodeword", i);
      assertEq(vm.parseJsonString(pop, string.concat(key, ".name")), names[i]);
      Entry memory e = entry(pop, key);
      assertEq(e.message, popMessage(e), names[i]);
      assertFalse(isCodeword(digestOf(e)), names[i]);
      checkRejected(address(this), requestOf(e), 1 ether, names[i]);
    }
  }

  // testWrongRoot checks that a request is rejected when its proof reaches a
  // root that isn't the key's. The digest of each entry is a codeword, for
  // the M of its keys, so the comparison of the root is the only check that
  // rejects it. The root that is reached differs from the key's in its first
  // 9 bytes only, in its last 9 bytes only, and from a key of zeros.
  function testWrongRoot() public {
    string memory pop = file();
    string[3] memory names = ["firstHalf", "lastHalf", "zeroKey"];
    for (uint256 i = 0; i < names.length; i++) {
      string memory key = item("wrongRoot", i);
      assertEq(vm.parseJsonString(pop, string.concat(key, ".name")), names[i]);
      Entry memory e = entry(pop, key);
      assertEq(e.message, popMessage(e), names[i]);
      assertTrue(isCodeword(digestOf(e)), names[i]);
      assertFalse(verifies(e), names[i]);
      checkRejected(address(this), requestOf(e), 1 ether, names[i]);
    }
    assertEq(entry(pop, item("wrongRoot", 2)).xmssPubkey, new bytes(36), "expected a key of zeros");
  }

  // testInvalidProof checks that a request is rejected with a part of another
  // valid request in it: its BLS key, its leanXMSS key or its proof.
  function testInvalidProof() public {
    bytes memory req = makeRequest(0);
    bytes memory other = makeRequest(1);

    checkRejected(address(this), splice(req, other, 0, pubkey_size), 1 ether, "the BLS key of another proof");
    checkRejected(address(this), splice(req, other, pubkey_size, 36), 1 ether, "the leanXMSS key of another proof");
    checkRejected(address(this), splice(req, other, inputSize(), proof_size), 1 ether, "the proof of another request");

    assertStorage(queue_tail_slot, 0, "expected no requests enqueued");
    addRequest(address(this), req, 1);
  }

  // testProofOtherChain checks that a proof is only valid on the chain it was
  // signed for. The vectors have a proof for the chain 0x8102030405060708,
  // whose id has the high bit of its 8 bytes set, and one for the chain whose
  // id has the same 8 bytes after 24 more. A forge test can't run on the
  // second chain.
  function testProofOtherChain() public {
    string memory pop = file();
    Entry memory e = entry(pop, item("otherChain", 0));
    Entry memory wide = entry(pop, item("otherChain", 1));
    uint256 chain = vm.parseJsonUint(pop, string.concat(item("otherChain", 0), ".chainId"));
    assertEq(chain, 0x8102030405060708);
    assertEq(vm.parseJsonUint(pop, string.concat(item("otherChain", 1), ".chainId")) & type(uint64).max, chain);
    assertTrue(verifies(e) && verifies(wide));

    // On the chain of the file, neither registers.
    checkRejected(address(this), requestOf(e), 1 ether, "a proof for another chain");
    checkRejected(address(this), requestOf(wide), 1 ether, "a proof for another chain");

    vm.chainId(chain);
    assertEq(e.message, popMessage(e));
    checkRejected(address(this), makeRequest(0), 1 ether, "a proof for the chain of the file");
    checkRejected(address(this), requestOf(wide), 1 ether, "a proof for the chain with the same low 8 bytes");
    addRequest(address(this), requestOf(e), 1);

    vm.chainId(1);
    checkRejected(address(this), makeRequest(0), 1 ether, "a proof for the chain of the file");
    checkRejected(address(this), requestOf(e), 1 ether, "a proof for another chain");
  }

  // testRequestOfOtherContract checks that a request of the other contract
  // is rejected: a validator's request by the builder contract, and a
  // builder's request by the validator contract. They differ in the 36 bytes
  // between the leanXMSS key and the proof, which only the first has.
  function testRequestOfOtherContract() public {
    Entry memory e = entry(file(), item("proofs", 0));
    bytes memory other = bytes.concat(e.blsPubkey, e.xmssPubkey, pqDataSize() == 72 ? bytes("") : e.pqData, e.signature);
    assertTrue(other.length != requestOf(e).length);
    checkRejected(address(this), other, 1 ether, "a request of the other contract");
    addRequest(address(this), requestOf(e), 1);
  }

  // testChangedBit checks that the request of each proof is rejected with one
  // bit changed, for every bit of it: in the pubkey, in the leanXMSS key and
  // in the proof. The exception is the data that the proof doesn't sign,
  // which only validator requests have. A request with a bit changed there
  // registers, with the bytes that were sent. The three proofs are at leaves
  // 0, 0xa5c37e19 and 0xffffffff.
  function testChangedBit() public {
    for (uint256 x = 0; x < 3; x++) {
      checkChangedBit(makeRequest(x));
    }
  }

  function checkChangedBit(bytes memory req) internal {
    // The state is put back after a request that registers, so those don't
    // fill the queue.
    uint256 snapshot = vm.snapshotState();
    uint256 fee = getCurrentFee();
    uint256 count = load(count_slot);
    uint256 tail = load(queue_tail_slot);
    uint256 balance = addr.balance;
    uint256 registered;
    for (uint256 bit = 0; bit < 8*req.length; bit++) {
      uint256 idx = bit / 8;
      bytes1 mask = bytes1(uint8(0x80 >> (bit % 8)));
      req[idx] ^= mask;
      if (idx >= signed_size && idx < inputSize()) {
        addRequest(address(this), req, fee);
        registered++;
        assertTrue(vm.revertToState(snapshot));
      } else if (!reverts(req, fee)) {
        revert(string.concat("a request with bit ", vm.toString(bit % 8), " of byte ", vm.toString(idx), " changed registers"));
      }
      req[idx] ^= mask;
    }
    assertEq(registered, 8*(inputSize() - signed_size), "unexpected number of requests that register");

    // None of the rejected requests left anything, and the request as it was
    // registers.
    assertStorage(count_slot, count, "expected no requests counted");
    assertStorage(queue_tail_slot, tail, "expected no requests enqueued");
    assertEq(addr.balance, balance, "expected no fee kept");
    addRequest(address(this), req, fee);
  }

  // testRequestSize checks that calldata of any size other than a request's
  // is rejected, but for no calldata, which returns the fee. The cases are a
  // request that registers with more bytes after it, two requests in a row,
  // and a request of every size from 1 byte to 64 bytes more than it has.
  //
  // The last one is of zeroLastSibling, whose last 18 bytes are zeros. A
  // contract that doesn't check the size reads zeros past the end of the
  // calldata, and accepts that request without its last bytes.
  //
  // Each case is sent twice: with a value that covers any fee, and with no
  // value. With no value and a wrong size, only the check of the size can
  // reject it, since the fee getter takes a call with no value.
  function testRequestSize() public {
    string memory pop = file();
    bytes memory req = makeRequest(0);

    // 256 and 65,536 more bytes, which a comparison of the low bytes of the
    // size takes for the right size.
    checkWrongSize(bytes.concat(req, new bytes(256)), "256 more bytes");
    checkWrongSize(bytes.concat(req, new bytes(65536)), "65,536 more bytes");
    checkWrongSize(bytes.concat(req, req), "two requests");

    Entry memory e = entry(pop, ".zeroLastSibling");
    req = requestOf(e);
    for (uint256 i = req.length - 18; i < req.length; i++) {
      assertEq(req[i], 0, "expected a last sibling of zeros");
    }
    bytes memory input = bytes.concat(req, new bytes(64));
    uint256 length = input.length;
    uint256 sizes;
    for (uint256 size = 1; size <= length; size++) {
      if (size == req.length) {
        continue;
      }
      assembly ("memory-safe") {
        mstore(input, size)
      }
      checkWrongSize(input, string.concat("calldata of ", vm.toString(size), " bytes"));
      sizes++;
    }
    assertEq(sizes, req.length + 63, "unexpected number of sizes");
    addRequest(address(this), req, 1);

    // The call with no data and no value still returns the fee.
    assertEq(getCurrentFee(), 1, "unexpected fee");
  }

  // checkWrongSize sends calldata that doesn't have the size of a request,
  // with a value that covers any fee and with no value. The contract rejects
  // both.
  function checkWrongSize(bytes memory data, string memory err) internal {
    assertTrue(data.length != 0 && data.length != inputSize() + proof_size, err);
    checkRejected(address(this), data, 1 ether, err);
    checkRejected(address(this), data, 0, err);
  }

  // testFuzzRequestSize checks that calldata of any size other than a
  // request's is rejected, with a value and with none: a request cut short,
  // or with zeros after it.
  function testFuzzRequestSize(uint256 x, uint256 size) public {
    bytes memory req = makeRequest(x);
    size = bound(size, 1, 4*req.length);
    vm.assume(size != req.length);
    if (size > req.length) {
      req = bytes.concat(req, new bytes(size - req.length));
    }
    assembly ("memory-safe") {
      mstore(req, size)
    }
    assertTrue(reverts(req, 1), "expected request to fail");
    assertTrue(reverts(req, 0), "expected calldata with no value to fail");
  }

  // testProofChecks sends requests that fail at each of the two checks the
  // verifier makes on a proof, in the order it makes them. Each request is a
  // valid one with one bit of its proof changed:
  //
  //  - in byte 3 (leaf index) or byte 4 (randomizer). The digest isn't a
  //    codeword.
  //  - in byte 22 (first chain value) or byte 1318 (first sibling). The
  //    digest is the same codeword, and the path reaches a root that isn't
  //    the key's.
  //
  // The wrappers of the verifier and of its codeword check say which check
  // each change reaches for these three proofs.
  //
  // The contract checks the proof before it writes anything. So each request
  // reverts with no data, writes no storage, logs nothing and leaves the
  // balance of the contract as it was.
  function testProofChecks() public {
    string memory pop = file();
    uint16[4] memory offsets = [uint16(3), 4, 22, 1318];
    for (uint256 x = 0; x < 3; x++) {
      Entry memory e = entry(pop, item("proofs", x));
      assertTrue(isCodeword(digestOf(e)), "expected a codeword");
      for (uint256 i = 0; i < offsets.length; i++) {
        Entry memory changed = entry(pop, item("proofs", x));
        changed.signature = flip(e.signature, offsets[i]);
        assertEq(isCodeword(digestOf(changed)), i > 1, "unexpected digest");
        assertFalse(verifies(changed), "expected a signature that doesn't verify");
        checkRejected(address(this), requestOf(changed), 1 ether, "a proof with a bit changed");
      }
      addRequest(sender(x), makeRequest(x), 1);
    }
  }

  // --------------------------------------------------------------------------
  // fee before the fork ------------------------------------------------------
  // --------------------------------------------------------------------------

  // testDeployment checks that the constructor deploys the runtime code and
  // stores only the pre-fork value, in the excess slot. The contract then
  // takes requests for the fixed fee as soon as it is deployed.
  function testDeployment() public {
    // The constructor deploys the runtime code of bytecode/, which isn't the
    // one under test when the environment has another.
    vm.skip(vm.envExists(runtimeEnv()), "the runtime code is from the environment");
    address deployed = deploy(readHex(string.concat("bytecode/", bytecodeDir(), "/ctor.hex")));
    assertEq(deployed.code, addr.code);
    assertEq(vm.load(deployed, bytes32(excess_slot)), bytes32(pre_fork), "expected the pre-fork value in the excess slot");
    for (uint256 slot = 1; slot < queue_storage_offset + slotsPerItem(); slot++) {
      assertEq(vm.load(deployed, bytes32(slot)), bytes32(0), "expected no other storage written");
    }

    (bool ret, bytes memory data) = deployed.call{gas: request_gas}("");
    assertEq(ret, true);
    assertEq(uint256(bytes32(data)), pre_fork_fee, "unexpected fee");
    (ret,) = deployed.call{value: pre_fork_fee - 1, gas: request_gas}(makeRequest(0));
    assertEq(ret, false, "expected request to fail");
    (ret,) = deployed.call{value: pre_fork_fee, gas: request_gas}(makeRequest(0));
    assertEq(ret, true, "expected request to succeed");
  }

  // testFeeBeforeFork checks that a request pays the fixed fee until the first
  // system call, however many requests are added and whatever the block.
  function testFeeBeforeFork() public {
    beforeFork();

    // More requests than the target in one block don't raise the fee.
    uint256 count = targetPerBlock() + 20;
    for (uint256 i = 0; i < count; i++) {
      assertEq(getCurrentFee(), pre_fork_fee, "unexpected fee");
      checkRejected(sender(i), makeRequest(i), pre_fork_fee - 1);
      addRequest(sender(i), makeRequest(i), pre_fork_fee);
    }

    // Blocks without requests don't lower it.
    vm.roll(block.number + 1000);
    assertEq(getCurrentFee(), pre_fork_fee, "unexpected fee");
    checkRejected(sender(count), makeRequest(count), pre_fork_fee - 1);
    addRequest(sender(count), makeRequest(count), pre_fork_fee);
    count++;

    assertStorage(excess_slot, pre_fork, "a request changed the excess slot");
    assertStorage(count_slot, count, "unexpected request count");
    assertStorage(queue_tail_slot, count, "unexpected tail");
    assertEq(addr.balance, count * pre_fork_fee, "the contract keeps the fees");

    // The fee getter rejects value before the fork too, the fixed fee as any
    // other.
    assertTrue(reverts("", 1), "fee getter must reject callvalue");
    assertTrue(reverts("", pre_fork_fee), "fee getter must reject callvalue");
  }

  // testFirstSystemCall queues more requests than a block takes with no system
  // call, as before the fork that starts it. The first system call returns the
  // maximum per block, in order, and starts the dynamic fee from a zero excess:
  // the requests added before it don't count.
  function testFirstSystemCall() public {
    beforeFork();
    uint256 count = maxPerBlock() + targetPerBlock() + 1;
    for (uint256 i = 0; i < count; i++) {
      addRequest(sender(i), makeRequest(i), pre_fork_fee);
    }
    assertStorage(queue_head_slot, 0, "unexpected head");
    assertStorage(queue_tail_slot, count, "unexpected tail");
    assertStorage(count_slot, count, "unexpected request count");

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

    // The requests added before the fork are more than the target, and they
    // leave no excess.
    checkExcess(0);
    assertStorage(count_slot, 0, "expected request count reset");

    // A request now pays the minimum fee, while the queue is still draining.
    addRequest(sender(count), makeRequest(count), 1);

    // The second system call reads the rest and resets the queue.
    checkRecords(systemCall(), maxPerBlock(), count + 1 - maxPerBlock());
    assertStorage(queue_head_slot, 0, "expected queue head reset");
    assertStorage(queue_tail_slot, 0, "expected queue tail reset");
    assertEq(systemCall().length, 0, "expected an empty queue");

    // New requests go to the start of the queue again.
    addRequest(sender(count + 1), makeRequest(count + 1), 1);
    checkRecords(systemCall(), count + 1, 1);
  }

  // --------------------------------------------------------------------------
  // fee after the fork -------------------------------------------------------
  // --------------------------------------------------------------------------

  // testFeeGetterRejectsValue verifies the empty-calldata fee getter reverts
  // when value is attached, preventing accidentally lost funds. That is for
  // any value, so it sends more than one: a getter that only rejected 1 wei
  // would keep the rest.
  function testFeeGetterRejectsValue() public {
    uint256[4] memory values = [uint256(1), 2, pre_fork_fee, 1 ether];
    for (uint256 i = 0; i < values.length; i++) {
      assertTrue(reverts("", values[i]), "fee getter must reject callvalue");
    }
  }

  // testFeePerTx checks how fees are computed within a single block. The
  // requests above the target raise the fee before the system call adds them
  // to the excess.
  function testFeePerTx() public {
    uint256 count = targetPerBlock() + 40;
    for (uint256 i = 0; i < count; i++) {
      uint256 fee = getCurrentFee();
      if (i <= targetPerBlock()) {
        assertEq(fee, 1, "unexpected fee for request below target");
      } else {
        assertEq(fee, computeFee(i - targetPerBlock()), "unexpected fee");
      }
      checkRejected(sender(i), makeRequest(i), fee-1);
      addRequest(sender(i), makeRequest(i), fee);
    }
    assertStorage(count_slot, count, "unexpected request count");
    assertStorage(excess_slot, 0, "only the system call updates the excess");
  }

  // testFeeAcrossBlocks checks that the system call carries the requests of a
  // block above the target over to the next blocks as excess, and that the
  // excess decays by the target in every block without requests.
  function testFeeAcrossBlocks() public {
    // More requests than the target, and no more than one system call reads.
    uint256 count = min(3*targetPerBlock() + 1, maxPerBlock());
    for (uint256 i = 0; i < count; i++) {
      addRequest(sender(i), makeRequest(i), getCurrentFee());
    }
    checkRecords(systemCall(), 0, count);

    uint256 excess = count - targetPerBlock();
    checkExcess(excess);
    assertStorage(count_slot, 0, "expected request count reset");

    // The excess sets the fee of the next block.
    uint256 fee = computeFee(excess);
    checkRejected(sender(count), makeRequest(count), fee-1);
    addRequest(sender(count), makeRequest(count), fee);

    // That block has one request, so the excess decays by the target minus
    // one. Then it decays by the target in every block without requests.
    systemCall();
    excess = excess + 1 - targetPerBlock();
    checkExcess(excess);
    while (excess > 0) {
      systemCall();
      excess = excess > targetPerBlock() ? excess - targetPerBlock() : 0;
      checkExcess(excess);
    }
  }

  // testFeeAroundTarget checks the fee getter for each request count from 2
  // below the target to 20 above it, with each excess from 0 to 40. The
  // requests of a block above the target add to the excess. The fee doesn't
  // change with every excess: it is 1 up to an excess of 12 and 2 at 13. So a
  // count that is off by a few only shows with some excesses, and the other
  // tests of the fee start from a zero excess.
  function testFeeAroundTarget() public {
    uint256 target = targetPerBlock();
    uint256[] memory fees = new uint256[](61);
    for (uint256 total = 0; total < fees.length; total++) {
      fees[total] = computeFee(total);
    }
    assertEq(fees[12], 1);
    assertEq(fees[13], 2);

    for (uint256 count = target - 2; count <= target + 20; count++) {
      for (uint256 excess = 0; excess <= 40; excess++) {
        vm.store(addr, bytes32(excess_slot), bytes32(excess));
        vm.store(addr, bytes32(count_slot), bytes32(count));
        uint256 total = count > target ? excess + count - target : excess;
        if (getCurrentFee() != fees[total]) {
          revert(string.concat("unexpected fee with an excess of ", vm.toString(excess), " and a count of ", vm.toString(count)));
        }
      }
    }
  }

  // testExcessUpdate checks the excess that the system call stores, for an
  // excess and a request count that are each 0, 1, half the target, the
  // target minus 1, the target, the target plus 1 and twice the target. The
  // new excess is their sum minus the target, or zero when the sum isn't
  // above the target. Some of the pairs are each at the target or below it
  // with a sum above it.
  function testExcessUpdate() public {
    uint256 target = targetPerBlock();
    uint256[7] memory values = [0, 1, target / 2, target - 1, target, target + 1, 2 * target];
    for (uint256 i = 0; i < values.length; i++) {
      for (uint256 j = 0; j < values.length; j++) {
        uint256 excess = values[i];
        uint256 count = values[j];
        vm.store(addr, bytes32(excess_slot), bytes32(excess));
        vm.store(addr, bytes32(count_slot), bytes32(count));
        assertEq(systemCall().length, 0);
        uint256 expected = excess + count > target ? excess + count - target : 0;
        if (load(excess_slot) != expected) {
          revert(string.concat("unexpected excess after an excess of ", vm.toString(excess), " and a count of ", vm.toString(count)));
        }
        assertStorage(count_slot, 0, "expected request count reset");
      }
    }
  }

  // --------------------------------------------------------------------------
  // disabling the queue ------------------------------------------------------
  // --------------------------------------------------------------------------

  // testSystemCallWithInput verifies that a system call with input drains the
  // queue and stores the inhibitor to prevent further additions, and that a
  // system call with no input re-enables the queue with a zero excess.
  function testSystemCallWithInput() public {
    uint256 count = targetPerBlock() + 2;
    for (uint256 i = 0; i < count; i++) {
      addRequest(sender(i), makeRequest(i), getCurrentFee());
    }
    disableAndEnable(count);
  }

  // testSystemCallWithInputBeforeFork verifies the same when the system call
  // with input is the first one. Re-enabling the queue then starts the dynamic
  // fee, and the fixed fee doesn't come back.
  function testSystemCallWithInputBeforeFork() public {
    beforeFork();
    uint256 count = targetPerBlock() + 2;
    for (uint256 i = 0; i < count; i++) {
      addRequest(sender(i), makeRequest(i), pre_fork_fee);
    }
    disableAndEnable(count);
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
      addRequest(sender(i), makeRequest(i), 1);

      vm.prank(sysaddr);
      (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}(inputs[i]);
      assertEq(ret, true, "system call failed");
      assertEq(data, makeRecord(sender(i), makeRequest(i)), "unexpected record");
      assertStorage(excess_slot, inhibitor, "expected inhibitor in excess storage slot");
      assertStorage(count_slot, 0, "expected request count reset");
      checkRejected(address(this), makeRequest(1), 1 ether);

      // Enable the queue again for the next input.
      assertEq(systemCall().length, 0, "expected an empty queue");
      checkExcess(0);
    }
  }

  // testCallersNextToSystemAddress checks that the two addresses next to the
  // system address are users like any other: the last address, which is the
  // one after it, and the one before it. An empty call from them returns the
  // fee and leaves the queue as it is, a call with one byte is a request of
  // the wrong size, and a request from them is queued under their address.
  function testCallersNextToSystemAddress() public {
    address[2] memory callers = [address(type(uint160).max), address(uint160(sysaddr) - 1)];
    addRequest(address(this), makeRequest(0), 1);
    for (uint256 i = 0; i < callers.length; i++) {
      uint256 fee = getCurrentFee();
      vm.prank(callers[i]);
      (bool ret, bytes memory data) = addr.call{gas: request_gas}("");
      assertEq(ret, true, "expected the fee getter to succeed");
      assertEq(data, abi.encode(fee), "expected the fee");
      assertStorage(count_slot, 1 + i, "expected the request count as it was");
      assertStorage(queue_tail_slot, 1 + i, "expected the tail as it was");

      checkRejected(callers[i], hex"01", 0, "expected a call with one byte to fail");
      assertStorage(excess_slot, 0, "expected the excess as it was");

      addRequest(callers[i], makeRequest(1 + i), fee);
    }
  }

  // disableAndEnable disables the queue, which holds the given count of
  // requests, checks that it takes no requests, and enables it again.
  function disableAndEnable(uint256 queued) internal {
    // Disable the queue with a system call that carries input data.
    vm.prank(sysaddr);
    (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}(hex"01");
    assertEq(ret, true);
    assertEq(data.length, queued * recordSize(), "system call should drain the queue");
    assertStorage(excess_slot, inhibitor, "expected inhibitor in excess storage slot");
    assertStorage(count_slot, 0, "expected request count reset");

    // Check that requesting the current fee fails, with a revert.
    assertTrue(reverts("", 0), "expected fee getter to fail");

    // Check that adding a request fails, whatever it pays.
    checkRejected(address(this), makeRequest(1), 1 ether);

    // A system call with input keeps the queue disabled.
    vm.prank(sysaddr);
    (ret,) = addr.call{gas: system_call_gas_limit}(hex"01");
    assertEq(ret, true);
    assertStorage(excess_slot, inhibitor, "expected inhibitor in excess storage slot");

    // Now re-enable the queue through a system call with no input.
    systemCall();
    checkExcess(0);
    assertStorage(count_slot, 0, "expected zero request count after re-enabling queue");

    // Check that adding a request succeeds again with fee 1.
    addRequest(address(this), makeRequest(2), 1);
  }

  // testExcessBelowPreFork checks that the largest word below the pre-fork
  // value is an excess, for the system call and for a request. The contract
  // tells the two values that aren't an excess from one with a comparison to
  // the pre-fork value, and the other tests only reach an excess far below.
  function testExcessBelowPreFork() public {
    uint256 excess = pre_fork - 1;
    vm.store(addr, bytes32(excess_slot), bytes32(excess));

    // A request doesn't pay the fixed fee, and the queue isn't disabled: the
    // contract computes the fee of that excess, which takes more gas than
    // any call has.
    uint256 before = gasleft();
    (bool ret,) = addr.staticcall{gas: 1_000_000}("");
    assertEq(ret, false, "expected the fee getter to fail");
    assertGt(before - gasleft(), 900_000, "expected the fee getter to run out of gas");

    // The system call takes the target off it, and doesn't start from zero.
    assertEq(systemCall().length, 0);
    assertStorage(excess_slot, excess - targetPerBlock(), "unexpected excess");
  }

  // --------------------------------------------------------------------------
  // fee and queue from any state ---------------------------------------------
  // --------------------------------------------------------------------------
  //
  // These tests set the storage directly and compare the contract with the
  // rules that expectedFee and the tests state again.

  // testFuzzFee checks the fee getter from any fee state. It fails only when
  // the queue is disabled.
  function testFuzzFee(uint256 excess, uint256 count) public {
    setFeeState(excess, count);
    (bool open, uint256 fee) = expectedFee();
    if (open) {
      assertEq(getCurrentFee(), fee, "unexpected fee");
    } else {
      assertTrue(reverts("", 0), "expected fee getter to fail");
    }
  }

  // testFuzzAdd adds a request from any fee state and queue tail, from any
  // sender and with any value. The request is accepted if the queue isn't
  // disabled and it pays the fee, and then it adds one to the request count
  // and to the tail, and nothing else. A rejected request changes nothing.
  function testFuzzAdd(uint256 excess, uint256 count, uint256 tail, address from, uint256 value, uint256 x) public {
    // The system address would take the system call path, and the contract
    // can't be the sender because the test sets the sender's balance.
    vm.assume(from != sysaddr && from != addr);
    setFeeState(excess, count);
    tail = bound(tail, 0, type(uint64).max);
    vm.store(addr, bytes32(queue_tail_slot), bytes32(tail));

    (bool open, uint256 fee) = expectedFee();
    value = bound(value, 0, open ? 2*fee + 1 : 1 ether);
    bool accepted = open && value >= fee;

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
    assertStorage(excess_slot, header[excess_slot], "a request changed the excess slot");
    assertStorage(count_slot, header[count_slot]+1, "unexpected request count");
    assertStorage(queue_head_slot, header[queue_head_slot], "unexpected head");
    assertStorage(queue_tail_slot, tail+1, "unexpected tail");
    assertQueued(tail, from, req);
    assertEq(addr.balance, value, "the contract keeps the value");
  }

  // testQueueAroundMaximum runs the system call on queues of each length from
  // the maximum per block minus 1 to the maximum plus 8. It returns the
  // records of every item, or of the maximum when the queue has more, and
  // then moves the head by as many. The first slot of an item has its index,
  // which is the address of its record.
  function testQueueAroundMaximum() public {
    uint256 max = maxPerBlock();
    uint256 head = 3;
    for (uint256 i = 0; i < max + 8; i++) {
      vm.store(addr, bytes32(queue_storage_offset + (head + i)*slotsPerItem()), bytes32(0x1000 + head + i));
    }

    for (uint256 len = max - 1; len <= max + 8; len++) {
      vm.store(addr, bytes32(queue_head_slot), bytes32(head));
      vm.store(addr, bytes32(queue_tail_slot), bytes32(head + len));
      bytes memory out = systemCall();

      uint256 n = min(len, max);
      string memory err = string.concat("a queue of ", vm.toString(len), " items");
      assertEq(out.length, n*recordSize(), err);
      assertEq(address(bytes20(slice(out, 0, 20))), address(uint160(0x1000 + head)), err);
      assertEq(address(bytes20(slice(out, (n - 1)*recordSize(), 20))), address(uint160(0x1000 + head + n - 1)), err);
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
  // contents, any fee state, and with or without input. It returns the
  // records of up to the maximum per block, in order, and moves the head, or
  // resets the queue when it empties it. It always resets the request count.
  //
  // Input stores the inhibitor. With no input, the excess starts from zero if
  // the slot held the inhibitor or the pre-fork value. Otherwise the request
  // count is added to it and the target taken off, down to zero.
  function testFuzzSystemCall(uint256 head, uint256 len, uint256 excess, uint256 count, bytes32 seed, bool withInput) public {
    // Most queues are short, and some are longer than a block takes.
    head = bound(head, 0, type(uint64).max);
    len = bound(len, 0, len % 8 == 0 ? maxPerBlock() + 40 : 40);
    // One state in four is before the first system call, and one in eight has
    // the queue disabled. In the others, most have an excess and a count
    // around the target, so the excess is seen to grow, decay and reach zero.
    if (excess % 4 == 0) {
      excess = pre_fork;
    } else if (excess % 8 == 1) {
      excess = inhibitor;
    } else {
      excess = bound(excess, 0, excess % 3 == 0 ? type(uint64).max : 2*targetPerBlock());
    }
    count = bound(count, 0, count % 3 == 0 ? type(uint64).max : 2*targetPerBlock());
    vm.store(addr, bytes32(excess_slot), bytes32(excess));
    vm.store(addr, bytes32(count_slot), bytes32(count));
    vm.store(addr, bytes32(queue_head_slot), bytes32(head));
    vm.store(addr, bytes32(queue_tail_slot), bytes32(head + len));

    // Fill the items the call reads with any words, and build the records
    // they make: the low 20 bytes of the first slot, then the other slots up
    // to the size of the input.
    uint256 n = min(len, maxPerBlock());
    bytes memory expected = new bytes(n*recordSize() + 32);
    for (uint256 i = 0; i < n; i++) {
      uint256 idx = queue_storage_offset + (head+i)*slotsPerItem();
      uint256 ost = i*recordSize();
      for (uint256 k = 0; k < slotsPerItem(); k++) {
        uint256 word = uint256(keccak256(abi.encode(seed, i, k)));
        vm.store(addr, bytes32(idx+k), bytes32(word));
        if (k == 0) {
          word = word << 96;
        }
        // A word written past the end of a record is overwritten by the
        // next record, or cut off below.
        assembly {
          mstore(add(add(expected, 32), ost), word)
        }
        ost += k == 0 ? 20 : 32;
      }
    }
    uint256 size = n*recordSize();
    assembly {
      mstore(expected, size)
    }

    // An input is from 1 to 64 bytes, all zeros but for the last one: only
    // its size counts.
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
    if (withInput) {
      assertStorage(excess_slot, inhibitor, "expected inhibitor in excess storage slot");
    } else if (excess >= pre_fork) {
      assertStorage(excess_slot, 0, "expected the excess to start from zero");
    } else {
      assertStorage(excess_slot, excess + count > targetPerBlock() ? excess + count - targetPerBlock() : 0, "unexpected excess");
    }
    assertStorage(count_slot, 0, "expected request count reset");
  }

  // --------------------------------------------------------------------------
  // helpers ------------------------------------------------------------------
  // --------------------------------------------------------------------------

  // beforeFork puts the contract in the state its constructor leaves it in,
  // where no system call was made yet.
  function beforeFork() internal {
    vm.store(addr, bytes32(excess_slot), bytes32(pre_fork));
  }

  // setFeeState sets the excess slot and the request count. One state in four
  // is before the first system call, and one in eight has the queue disabled.
  // The count can be anything in those, since it doesn't set the fee. In the
  // others, the excess and the count are small enough to compute the fee.
  function setFeeState(uint256 excess, uint256 count) internal {
    if (excess % 4 == 0) {
      excess = pre_fork;
      count = bound(count, 0, type(uint64).max);
    } else if (excess % 8 == 1) {
      excess = inhibitor;
      count = bound(count, 0, type(uint64).max);
    } else {
      excess = bound(excess, 0, 600);
      count = bound(count, 0, 2*targetPerBlock() + 40);
    }
    vm.store(addr, bytes32(excess_slot), bytes32(excess));
    vm.store(addr, bytes32(count_slot), bytes32(count));
  }

  // expectedFee computes, from the fee state in storage, whether the queue
  // takes requests and the fee of the next one.
  //
  // The queue takes no requests while the excess slot holds the inhibitor.
  // The fee is fixed while it holds the pre-fork value. Otherwise the fee
  // grows with the excess plus the requests of this block above the target.
  function expectedFee() internal returns (bool open, uint256 fee) {
    uint256 excess = load(excess_slot);
    if (excess == inhibitor) {
      return (false, 0);
    }
    if (excess == pre_fork) {
      return (true, pre_fork_fee);
    }
    uint256 count = load(count_slot);
    return (true, computeFee(count > targetPerBlock() ? excess + count - targetPerBlock() : excess));
  }

  // addRequest submits a request to the system contract, expects it to succeed
  // and checks what it wrote.
  function addRequest(address from, bytes memory req, uint256 value) internal {
    // Load the request count and the tail index before adding the request.
    uint256 count = load(count_slot);
    uint256 tail = load(queue_tail_slot);

    // Send request from address.
    (bool ret, bytes memory data) = send(from, req, value);
    assertEq(ret, true, "expected call to succeed");
    assertEq(data.length, 0, "expected no return data");

    // Verify the request count and the queue data were updated correctly.
    assertStorage(count_slot, count+1, "unexpected request count");
    assertStorage(queue_tail_slot, tail+1, "unexpected tail slot");

    assertQueued(tail, from, req);
  }

  // assertQueued verifies that a request is in the queue at the given index:
  // the address, then the input in 32-byte words, the last one padded with
  // zeros.
  function assertQueued(uint256 index, address from, bytes memory req) internal view {
    uint256 idx = queue_storage_offset+index*slotsPerItem();
    assertStorage(idx, uint256(uint160(from)), "addr not written to queue");
    for (uint256 k = 1; k < slotsPerItem(); k++) {
      uint256 start = (k-1)*32;
      assertStorage(idx+k, toFixed(req, start, min(start+32, inputSize())), "input not written to queue");
    }
  }

  // checkRecords verifies that a system call's output holds count records,
  // those of the requests from startIndex on.
  //
  // It assumes that request i was added by sender(i) with makeRequest(i).
  function checkRecords(bytes memory out, uint256 startIndex, uint256 count) internal view {
    assertEq(out.length, count*recordSize());
    for (uint256 i = 0; i < count; i++) {
      bytes memory record = makeRecord(sender(startIndex+i), makeRequest(startIndex+i));
      assertEq(keccak256(slice(out, i*recordSize(), recordSize())), keccak256(record), "unexpected record returned");
    }
  }

  // sender returns the address that adds request x.
  function sender(uint256 x) internal pure returns (address) {
    return address(uint160(0x10000 + x));
  }

  // makeRequest returns the request (pubkey ++ pq_data ++ proof) of one of the
  // three proofs of the vectors file.
  function makeRequest(uint256 x) internal view returns (bytes memory) {
    return requests[x % 3];
  }

  // file reads the vectors file, which is for the chain the tests run on. A
  // test reads it once and keeps it in memory.
  function file() internal view returns (string memory pop) {
    pop = vm.readFile(pop_file);
    assertEq(vm.parseJsonUint(pop, ".chainId"), vm.getChainId(), "the vectors are for another chain");
    assertEq(vm.parseJsonBytes32(pop, ".popDomain"), pop_domain, "unexpected domain");
  }

  // item returns the key of entry i of a list of the vectors file.
  function item(string memory list, uint256 i) internal pure returns (string memory) {
    return string.concat(".", list, "[", vm.toString(i), "]");
  }

  // entry reads the entry at the given key of the vectors file.
  function entry(string memory pop, string memory key) internal pure returns (Entry memory e) {
    e.blsPubkey = vm.parseJsonBytes(pop, string.concat(key, ".blsPubkey"));
    e.xmssPubkey = vm.parseJsonBytes(pop, string.concat(key, ".xmssPubkey"));
    e.pqData = vm.parseJsonBytes(pop, string.concat(key, ".pqData"));
    e.message = vm.parseJsonBytes(pop, string.concat(key, ".message"));
    e.leafIndex = vm.parseJsonUint(pop, string.concat(key, ".leafIndex"));
    e.signature = vm.parseJsonBytes(pop, string.concat(key, ".signature"));
    e.verifies = vm.parseJsonBool(pop, string.concat(key, ".verifies"));
    e.registers = vm.parseJsonBool(pop, string.concat(key, ".registers"));
    assertEq(e.blsPubkey.length, pubkey_size, key);
    assertEq(e.xmssPubkey.length, 36, key);
    assertEq(e.pqData.length, 36, key);
    assertEq(e.message.length, 36, key);
    assertEq(e.leafIndex, leafIndex(e.signature), key);
  }

  // requestOf builds the request (pubkey ++ pq_data ++ proof) of an entry.
  // pq_data is the leanXMSS public key. For validators, the 36 bytes of
  // pqData follow it, which the proof doesn't sign.
  function requestOf(Entry memory e) internal pure returns (bytes memory) {
    return bytes.concat(e.blsPubkey, e.xmssPubkey, pqDataSize() == 72 ? e.pqData : bytes(""), e.signature);
  }

  // popMessage returns the 36-byte M for the two keys of an entry, on the
  // chain the test runs on.
  function popMessage(Entry memory e) internal view returns (bytes memory) {
    return bytes.concat(keccak256(abi.encodePacked(pop_domain, vm.getChainId(), e.blsPubkey, e.xmssPubkey)), bytes4(0));
  }

  function sameBytes(bytes memory a, bytes memory b) internal pure returns (bool) {
    return keccak256(a) == keccak256(b);
  }

  // leafIndex returns the leaf index of a signature, which is its first four
  // bytes, little-endian.
  function leafIndex(bytes memory s) internal pure returns (uint256) {
    return uint256(uint8(s[0])) | uint256(uint8(s[1])) << 8 | uint256(uint8(s[2])) << 16 | uint256(uint8(s[3])) << 24;
  }

  // verifies returns whether the wrapper of the verifier accepts the
  // signature of an entry, for the message of the entry and under its
  // leanXMSS key. The wrapper returns the word 1 or reverts with no data.
  function verifies(Entry memory e) internal view returns (bool ret) {
    bytes memory data;
    (ret, data) = verifier.staticcall(bytes.concat(e.xmssPubkey, e.message, e.signature));
    if (ret) {
      assertEq(data, abi.encode(uint256(1)), "expected the word 1");
    } else {
      assertEq(data.length, 0, "expected no return data");
    }
  }

  // digestOf returns the hash whose first 18 bytes are the digest of the
  // signature of an entry, for the message of the entry. It is the hash of
  //
  //   randomizer (18) ++ parameter (18) ++ root (18) ++ frame (28) ++ message (36) ++ BE_32(e) (4)
  //
  // where root and parameter are the two 18-byte halves of the leanXMSS key,
  // and the little-endian leaf index and the randomizer are the first 22 bytes
  // of the signature.
  function digestOf(Entry memory e) internal pure returns (bytes32) {
    return keccak256(
      bytes.concat(
        slice(e.signature, 4, 18),
        slice(e.xmssPubkey, 18, 18),
        slice(e.xmssPubkey, 0, 18),
        xmss_frame,
        e.message,
        bytes4(uint32(leafIndex(e.signature)))
      )
    );
  }

  // isCodeword returns whether the wrapper of the codeword check takes the
  // first 18 bytes of a hash for a codeword.
  function isCodeword(bytes32 hash) internal view returns (bool ret) {
    (ret,) = codewordCheck.staticcall(abi.encode(hash));
  }

  // send calls the contract from the given address, with the given value. A
  // call that fails has to be a revert: it has no return data and leaves most
  // of the gas of the call. A halt, as on a bad jump or with no gas left,
  // takes all of it, and fails the test.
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

  // reverts sends calldata to the contract with the given value, and returns
  // whether the call reverts.
  function reverts(bytes memory data, uint256 value) internal returns (bool) {
    (bool ret,) = send(address(this), data, value);
    return !ret;
  }

  // checkRejected sends a request that the contract must reject, from the
  // given address. The call reverts, and it writes no storage, logs nothing
  // and leaves the balance of the contract as it was.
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

  // runtime returns the runtime code under test. A variable that is set and
  // isn't code in hex fails the test, so it never runs on the code of
  // bytecode/ by mistake.
  function runtime() internal view returns (bytes memory code) {
    if (vm.envExists(runtimeEnv())) {
      code = vm.envBytes(runtimeEnv());
    } else {
      code = readHex(string.concat("bytecode/", bytecodeDir(), "/main.hex"));
    }
    assertGt(code.length, 0, "no runtime code");
  }

  // makeRecord returns the record of a request: source_address ++ input.
  function makeRecord(address from, bytes memory req) internal pure returns (bytes memory) {
    return abi.encodePacked(from, slice(req, 0, inputSize()));
  }

  // flip returns a copy of data with the lowest bit of the byte at idx changed.
  function flip(bytes memory data, uint256 idx) internal pure returns (bytes memory out) {
    out = bytes.concat(data);
    out[idx] = out[idx] ^ 0x01;
  }

  // splice returns a copy of data with len bytes at start replaced by the same
  // bytes of other.
  function splice(bytes memory data, bytes memory other, uint256 start, uint256 len) internal pure returns (bytes memory out) {
    out = bytes.concat(data);
    for (uint256 i = start; i < start+len; i++) {
      out[i] = other[i];
    }
  }

  // deploy runs init code and returns the address of the created contract.
  function deploy(bytes memory code) internal returns (address deployed) {
    assembly {
      deployed := create(0, add(code, 32), mload(code))
    }
    assertTrue(deployed != address(0), "deployment failed");
  }

  // readHex reads a file with hex-encoded bytes.
  function readHex(string memory path) internal view returns (bytes memory) {
    return vm.parseBytes(vm.readFile(path));
  }

  // getCurrentFee returns the current fee computed by the system contract.
  function getCurrentFee() internal view returns (uint256) {
    (bool ok, bytes memory data) = addr.staticcall{gas: request_gas}("");
    assertTrue(ok, "expected the fee getter to succeed");
    assertEq(data.length, 32, "expected a word");
    return uint256(bytes32(data));
  }

  // systemCall makes a call to the system contract as the system address, with
  // no input and the gas limit of a system call, and returns the records.
  function systemCall() internal returns (bytes memory) {
    vm.prank(sysaddr);
    (bool ret, bytes memory data) = addr.call{gas: system_call_gas_limit}("");
    assertEq(ret, true, "system call failed");
    return data;
  }

  // checkExcess verifies that the excess slot has the given excess, and that
  // the fee getter returns the fee of that excess.
  function checkExcess(uint256 excess) internal {
    assertStorage(excess_slot, excess, "unexpected excess requests");
    assertEq(getCurrentFee(), computeFee(excess), "unexpected fee returned");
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
    return 72;
  }

  function targetPerBlock() internal pure override returns (uint256) {
    return 512;
  }

  function maxPerBlock() internal pure override returns (uint256) {
    return 1024;
  }

  // testUnsignedData checks that the proof doesn't sign the trailing 36 bytes
  // of pq_data: a request registers with those bytes at zero, at 0xff and at
  // other values, and the record has the bytes that were sent.
  function testUnsignedData() public {
    bytes[3] memory values = [
      new bytes(36),
      bytes.concat(bytes32(type(uint256).max), bytes4(type(uint32).max)),
      bytes.concat(keccak256("other values"), bytes4(keccak256("other values tail")))
    ];
    for (uint256 i = 0; i < values.length; i++) {
      assertEq(values[i].length, inputSize() - signed_size);
      bytes memory req = makeRequest(i);
      for (uint256 k = 0; k < values[i].length; k++) {
        req[signed_size + k] = values[i][k];
      }
      addRequest(address(this), req, 1);
      assertEq(systemCall(), makeRecord(address(this), req), "unexpected record");
    }
  }

  // testProofForBothContracts checks that one proof registers a leanXMSS key
  // in both contracts, across all three proof leaves (0, 0xa5c37e19 and
  // 0xffffffff). The proof signs the BLS key and the leanXMSS key, and not
  // which contract it is for, so a validator and a builder that share a BLS
  // key share the proof.
  function testProofForBothContracts() public {
    address builders = 0x000000000000000000000000000000000000CcCc;
    vm.etch(builders, readHex("bytecode/pq_builder_registrations/main.hex"));

    for (uint256 i = 0; i < 3; i++) {
      bytes memory req = makeRequest(i);
      addRequest(address(this), req, 1);

      // The builder request has no data between the leanXMSS key and the proof.
      bytes memory builderReq = bytes.concat(slice(req, 0, signed_size), slice(req, inputSize(), proof_size));
      vm.deal(address(this), 1);
      (bool ret,) = builders.call{value: 1, gas: request_gas}(builderReq);
      assertEq(ret, true, "expected the builder request to succeed");
    }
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
    return 36;
  }

  function targetPerBlock() internal pure override returns (uint256) {
    return 2;
  }

  function maxPerBlock() internal pure override returns (uint256) {
    return 1024;
  }
}
