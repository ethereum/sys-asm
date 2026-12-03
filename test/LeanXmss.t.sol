// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./Test.sol";
import {Vm} from "forge-std/Vm.sol";

// The address the tests put the wrapper of the leanXMSS verifier at, and the
// one for a wrapper with a bit taken out of the mask of its index check.
address constant leanXmss = 0x000000000000000000000000000000000000CcCc;
address constant leanXmssOtherMask = 0x000000000000000000000000000000000000cCCD;

uint256 constant key_size = 32;
uint256 constant message_size = 32;
uint256 constant signature_size = 2404;

// The reserved leaves of a key are its first 2^15, XMSS_RESERVED_LEAVES in the
// consensus specs.
uint32 constant reserved_leaves = 1 << 15;

string constant ethlib_dir = "test/vectors/ethlib/xmss/verify";

// The vectors that scripts/pq_vectors.sh copies from leanxmss-evm-verifier.
// The cases are in the format of EthLib's, and the format.md next to them
// there says how each one is built.
string constant leaf0_dir = "test/vectors/pq_proof_of_possession/leaf0/verify";
string constant leaf_last_dir = "test/vectors/pq_proof_of_possession/leaf_last/verify";
string constant leaf_mixed_dir = "test/vectors/pq_proof_of_possession/leaf_mixed/verify";
string constant reserved_dir = "test/vectors/pq_proof_of_possession/reserved/verify";
string constant index_check_dir = "test/vectors/pq_proof_of_possession/index_check/verify";
string constant proofs_file = "test/vectors/pq_proof_of_possession/leanxmss_pop.json";

// VerifyCase is a test vector in the format of EthLib's leanXMSS `verify`
// cases: a directory named after the case, with a data.yaml in it.
struct VerifyCase {
  string name;
  bytes key;
  bytes message;
  bytes signature;
  // Whether the signature verifies. It is also false when the output is null,
  // which is what a case with an input of the wrong length has.
  bool output;
}

// LeanXmssTest tests the leanXMSS verifier of src/common/leanxmss.eas through
// its wrapper, src/common/leanxmss_test.eas. The wrapper takes
// key ++ message ++ signature as calldata. It returns the word 1 when the
// signature verifies at a reserved leaf, and reverts with no data otherwise.
contract LeanXmssTest is Test {
  function setUp() public {
    vm.etch(leanXmss, vm.parseBytes(vm.readFile("bytecode/leanxmss_test/main.hex")));
  }

  // testEthLibCases runs EthLib's `verify` cases. The verifier only accepts a
  // signature at a reserved leaf, and two of the cases are at one, leaf 0:
  // valid_first_leaf, which it accepts, and zero_inputs. Of the other 38, four
  // have a field of the wrong length and 34 are at a leaf that isn't reserved.
  // So today these cases cover one accepted signature, the size of the
  // calldata and the check of the leaf index. testLeafZeroCases and the two
  // tests after it cover the checks that come after it, testReservedLeafCases
  // the other reserved leaves and testIndexCheckCases the check of the index.
  function testEthLibCases() public {
    VerifyCase[] memory cases = loadCases(ethlib_dir);
    assertEq(cases.length, 40, "unexpected number of cases");

    uint256 accepted;
    uint256 atReservedLeaf;
    for (uint256 i = 0; i < cases.length; i++) {
      VerifyCase memory c = cases[i];
      if (expected(c)) {
        assertEq(c.name, "verify_valid_first_leaf", "unexpected accepted case");
        accepted++;
      }
      if (rightSize(c) && leafIndex(c) < reserved_leaves) {
        assertEq(leafIndex(c), 0, c.name);
        atReservedLeaf++;
      }
      check(c);
    }
    assertEq(accepted, 1, "expected one accepted case");
    assertEq(atReservedLeaf, 2, "unexpected number of cases at a reserved leaf");
  }

  // testLeafZeroCases runs the `verify` cases at leaf 0, where every node of
  // the bottom path is a left child. The name of a case starts with its kind:
  //
  //  - valid: signatures that verify. The chain loop has a block for each of
  //    the four positions of a chain in a byte of the digest, and a block
  //    branches on the digit. In each layer, these signatures have each digit
  //    at each position.
  //  - last_chains: signatures that verify, with each digit at each of the
  //    last two chains in each layer. The loop ends after those two.
  //  - other_top: a valid signature with other chain values and siblings in
  //    its top layer. It verifies under the root it now reaches, and not under
  //    the old one.
  //  - past_all_106, past_first_106 and sum: the digest of one layer isn't a
  //    codeword, and that is all that is wrong with the signature. A digit past
  //    the 58th isn't zero, or the digits don't sum to 106.
  function testLeafZeroCases() public {
    checkLeafCases(leaf0_dir, "verify_leaf0_", 0);
  }

  // testLastLeafCases runs the same cases at the last reserved leaf, where
  // every node of the bottom path is a right child.
  function testLastLeafCases() public {
    checkLeafCases(leaf_last_dir, "verify_leaf_last_", reserved_leaves - 1);
  }

  // testMixedLeafCases runs the same cases at the leaf 0x5aa5, where 8 of the
  // nodes of the bottom path are right children.
  function testMixedLeafCases() public {
    checkLeafCases(leaf_mixed_dir, "verify_leaf_mixed_", 0x5aa5);
  }

  // testReservedLeafCases runs the `verify` cases at the reserved leaves and
  // past them. Every one is a signature by leanVM that verifies, so the
  // verifier accepts it when its leaf is reserved. The index of a reserved
  // leaf has 15 bits, and bit l says whether the node of level l on the path
  // of the bottom layer is a right child. The name of a case is
  // verify_reserved_ and its kind. Under the first key:
  //
  //  - bit: only one of the 15 bits is set, so one node of the path is a right
  //    child. There is a case for each bit.
  //  - all_but_bit: only one of the 15 bits is clear, so one node of the path
  //    is a left child. There is a case for each bit.
  //  - last: the last reserved leaf, with the 15 bits set.
  //  - past_bit: the leaf 2^k, for each of the 17 bits past those 15. It isn't
  //    reserved, so the verifier rejects a signature that verifies.
  //
  // Under the second key, drawn is 16 reserved leaves drawn from a hash. And
  // under each of six more keys, from key_c to key_h: the first reserved leaf,
  // the last, four drawn ones, and past, a leaf drawn from the ones that
  // follow them in the first bottom tree.
  function testReservedLeafCases() public {
    assertEq(loadCases(reserved_dir).length, 106, "unexpected number of cases");

    for (uint256 k = 0; k < 15; k++) {
      checkReservedCase(string.concat("bit_", vm.toString(k)), 1 << k);
      checkReservedCase(string.concat("all_but_bit_", vm.toString(k)), (reserved_leaves - 1) ^ (1 << k));
    }
    checkReservedCase("last", reserved_leaves - 1);
    for (uint256 k = 15; k < 32; k++) {
      VerifyCase memory c = loadReservedCase(string.concat("past_bit_", vm.toString(k)));
      assertEq(leafIndex(c), 1 << k, c.name);
      reject(inputOf(c), c.name);
    }

    for (uint256 i = 0; i < 16; i++) {
      checkDrawnCase(string.concat("drawn_", vm.toString(i)));
    }

    string[6] memory keys = ["key_c_", "key_d_", "key_e_", "key_f_", "key_g_", "key_h_"];
    for (uint256 i = 0; i < keys.length; i++) {
      checkReservedCase(string.concat(keys[i], "first"), 0);
      checkReservedCase(string.concat(keys[i], "last"), reserved_leaves - 1);
      for (uint256 j = 0; j < 4; j++) {
        checkDrawnCase(string.concat(keys[i], "drawn_", vm.toString(j)));
      }
      VerifyCase memory c = loadReservedCase(string.concat(keys[i], "past"));
      assertTrue(leafIndex(c) >= reserved_leaves && leafIndex(c) < 1 << 16, c.name);
      reject(inputOf(c), c.name);
    }
  }

  // testIndexCheckCases runs the cases that only the check of the leaf index
  // rejects. The verifier checks the index first, and what it does after that
  // only follows the spec for a reserved leaf. So a signature that verifies at
  // a leaf from 2^16 on is rejected with or without the check, and says
  // nothing about it.
  //
  // The case of bit k, from 16 to 31, is at the leaf 2^k. Its signature
  // doesn't verify. It is built to pass everything the verifier does after the
  // check of the index. So the verifier accepts it once the bit of 2^k is
  // taken out of the mask of the check, and not with another of those 16 bits
  // taken out.
  //
  // For the bit of 2^15 the signatures by leanVM are enough: the verifier
  // accepts the ones from 2^15 to 2^16 - 1 once that bit is taken out.
  function testIndexCheckCases() public {
    assertEq(loadCases(index_check_dir).length, 16, "unexpected number of cases");

    VerifyCase[] memory cases = new VerifyCase[](16);
    for (uint256 k = 16; k < 32; k++) {
      VerifyCase memory c = loadCase(string.concat(index_check_dir, "/verify_index_check_bit_", vm.toString(k)));
      assertTrue(rightSize(c) && !c.output, c.name);
      assertEq(leafIndex(c), 1 << k, c.name);
      reject(inputOf(c), c.name);
      cases[k - 16] = c;
    }
    for (uint256 k = 16; k < 32; k++) {
      etchWithoutMaskBit(k);
      for (uint256 i = 0; i < cases.length; i++) {
        string memory err = string.concat(cases[i].name, " without the bit of 2^", vm.toString(k));
        assertEq(verifies(leanXmssOtherMask, inputOf(cases[i]), err), i == k - 16, err);
      }
    }

    etchWithoutMaskBit(15);
    string[7] memory past = ["past_bit_15", "key_c_past", "key_d_past", "key_e_past", "key_f_past", "key_g_past", "key_h_past"];
    for (uint256 i = 0; i < past.length; i++) {
      VerifyCase memory c = loadReservedCase(past[i]);
      reject(inputOf(c), c.name);
      assertTrue(verifies(leanXmssOtherMask, inputOf(c), c.name), c.name);
    }
  }

  // testProofVectors runs the signatures of leanxmss_pop.json, which the tests
  // of the registration contracts send as proofs. Each one has the message it
  // signs:
  //
  //  - The three proofs, leafOne, lastReservedLeaf and the 15 signatures of
  //    leafPowersOfTwo are at reserved leaves, and the verifier accepts them.
  //    leafPowersOfTwo has one at each leaf 2^k below 2^15. The contracts only
  //    accept the three proofs, which are at leaf 0.
  //  - noDomain is a signature of another message than the one of a proof. The
  //    verifier accepts it, and the contracts reject it since they compute the
  //    message.
  //  - notReservedLeaf is at the first leaf that isn't reserved. The verifier
  //    rejects it, and accepts it once the bit of 2^15 is taken out of the
  //    mask.
  function testProofVectors() public {
    string memory vectors = vm.readFile(proofs_file);
    assertEq(vm.parseJsonUint(vectors, ".reservedLeaves"), reserved_leaves);

    for (uint256 i = 0; i < 3; i++) {
      accept(proofInput(vectors, string.concat(".proofs[", vm.toString(i), "]"), 0), "a proof");
    }
    accept(proofInput(vectors, ".leafOne", 1), "leafOne");
    accept(proofInput(vectors, ".lastReservedLeaf", reserved_leaves - 1), "lastReservedLeaf");
    for (uint256 k = 0; k < 15; k++) {
      string memory key = string.concat(".leafPowersOfTwo[", vm.toString(k), "]");
      accept(proofInput(vectors, key, 1 << k), key);
    }
    accept(proofInput(vectors, ".noDomain", 0), "noDomain");

    bytes memory input = proofInput(vectors, ".notReservedLeaf", reserved_leaves);
    reject(input, "notReservedLeaf");
    etchWithoutMaskBit(15);
    assertTrue(verifies(leanXmssOtherMask, input, "notReservedLeaf"), "notReservedLeaf without the bit of 2^15");
  }

  // testChangedBit checks that a valid input with one bit changed is rejected,
  // for every bit of it. The input is key ++ message ++ signature:
  //
  //   +------+-----------+---------+-------+--------------+-----------+
  //   | root | parameter | message | index | bottom layer | top layer |
  //   +------+-----------+---------+-------+--------------+-----------+
  //      16       16          32       4         1200          1200
  //
  // and a layer is a randomizer, 58 chain values and 16 siblings of 16 bytes
  // each. So the bottom layer starts at byte 68 and the top one at byte 1268.
  function testChangedBit() public {
    checkChangedBit(validInput());
  }

  // testChangedBitAtReservedLeaf does the same for two inputs at reserved
  // leaves other than leaf 0, where every node of the bottom path is a left
  // child. At the last reserved leaf every one is a right child, and at the
  // drawn leaf some are. A changed bit of the index gives another reserved
  // leaf, or a leaf that isn't reserved.
  function testChangedBitAtReservedLeaf() public {
    VerifyCase memory c = loadReservedCase("last");
    assertEq(leafIndex(c), reserved_leaves - 1, c.name);
    accept(inputOf(c), c.name);
    checkChangedBit(inputOf(c));

    c = loadReservedCase("drawn_0");
    assertTrue(leafIndex(c) != 0 && leafIndex(c) != reserved_leaves - 1, c.name);
    accept(inputOf(c), c.name);
    checkChangedBit(inputOf(c));
  }

  // testChangedIndexBitAtReservedLeaves checks that a signature at a reserved
  // leaf is rejected with one bit of its index changed, for each of the 32
  // bits and each of the 83 cases at a reserved leaf. The index is then of
  // another leaf, reserved or not, and the signature isn't one at that leaf.
  function testChangedIndexBitAtReservedLeaves() public {
    VerifyCase[] memory cases = loadCases(reserved_dir);
    uint256 atReservedLeaf;
    for (uint256 i = 0; i < cases.length; i++) {
      VerifyCase memory c = cases[i];
      if (leafIndex(c) >= reserved_leaves) {
        continue;
      }
      atReservedLeaf++;
      accept(inputOf(c), c.name);
      checkChangedBits(inputOf(c), 8*(key_size + message_size), 32, c.name);
    }
    assertEq(atReservedLeaf, 83, "unexpected number of cases at a reserved leaf");
  }

  // testInputSize checks that calldata of any size other than an input's is
  // rejected: a valid input cut short, or with zeros after it. The sizes
  // include no calldata, a key and a message with no signature, and an input
  // one byte short or one byte long.
  function testInputSize() public {
    bytes memory valid = validInput();
    bytes memory input = bytes.concat(valid, new bytes(valid.length));
    for (uint256 size = 0; size <= 2*valid.length; size++) {
      if (size == valid.length) {
        continue;
      }
      assembly {
        mstore(input, size)
      }
      reject(input, string.concat("calldata of ", vm.toString(size), " bytes"));
    }
  }

  // testOnes checks that an input of 0xff bytes at leaf 0 is rejected. The one
  // of zero bytes is EthLib's zero_inputs.
  function testOnes() public {
    bytes memory input = new bytes(key_size + message_size + signature_size);
    for (uint256 i = 0; i < input.length; i++) {
      input[i] = 0xff;
    }
    for (uint256 i = 0; i < 4; i++) {
      input[key_size + message_size + i] = 0;
    }
    reject(input, "an input of 0xff bytes");
  }

  // --------------------------------------------------------------------------
  // helpers ------------------------------------------------------------------
  // --------------------------------------------------------------------------

  // check calls the wrapper with the three fields of a case as calldata. It
  // asserts that the wrapper accepts the case when it should, and that it
  // rejects it when it shouldn't.
  function check(VerifyCase memory c) internal {
    // A field of the wrong length must give calldata of the wrong size. With
    // the right size, the wrapper would read the fields at other offsets.
    if (!rightSize(c)) {
      assertTrue(inputOf(c).length != key_size + message_size + signature_size, c.name);
    }

    if (expected(c)) {
      accept(inputOf(c), c.name);
    } else {
      reject(inputOf(c), c.name);
    }
  }

  // checkLeafCases runs the 66 cases of a directory, which are at one leaf
  // and have the kinds that testLeafZeroCases describes.
  function checkLeafCases(string memory dir, string memory prefix, uint256 leaf) internal {
    string[6] memory kinds = ["valid_", "last_chains_", "other_top_", "past_all_106_", "past_first_106_", "sum_"];
    uint8[6] memory counts = [4, 4, 2, 26, 24, 6];
    uint256[6] memory found;

    VerifyCase[] memory cases = loadCases(dir);
    assertEq(cases.length, 66, "unexpected number of cases");
    for (uint256 i = 0; i < cases.length; i++) {
      VerifyCase memory c = cases[i];
      assertTrue(rightSize(c) && leafIndex(c) == leaf, c.name);

      bool valid;
      for (uint256 k = 0; k < kinds.length; k++) {
        if (vm.indexOf(c.name, string.concat(prefix, kinds[k])) == 0) {
          found[k]++;
          valid = k < 2;
        }
      }
      bool newRoot = keccak256(bytes(c.name)) == keccak256(bytes(string.concat(prefix, "other_top_new_root")));
      assertEq(c.output, valid || newRoot, c.name);
      check(c);
    }
    for (uint256 k = 0; k < kinds.length; k++) {
      assertEq(found[k], counts[k], kinds[k]);
    }
  }

  // checkChangedBit asserts that the wrapper rejects an input with one bit
  // changed, for every bit of it.
  function checkChangedBit(bytes memory data) internal {
    checkChangedBits(data, 0, 8*data.length, "an input");
  }

  // checkChangedBits asserts that the wrapper rejects an input with one bit
  // changed, for each of the count bits that start at bit first.
  function checkChangedBits(bytes memory data, uint256 first, uint256 count, string memory name) internal {
    for (uint256 bit = first; bit < first + count; bit++) {
      bytes1 mask = bytes1(uint8(0x80 >> (bit % 8)));
      data[bit / 8] ^= mask;
      reject(data, string.concat(name, " with bit ", vm.toString(bit % 8), " of byte ", vm.toString(bit / 8), " changed"));
      data[bit / 8] ^= mask;
    }
  }

  // checkReservedCase asserts that the case of that name is at the given leaf,
  // which is reserved, and that the wrapper accepts it.
  function checkReservedCase(string memory name, uint256 leaf) internal {
    VerifyCase memory c = loadReservedCase(name);
    assertEq(leafIndex(c), leaf, c.name);
    assertLt(leaf, reserved_leaves, c.name);
    accept(inputOf(c), c.name);
  }

  // checkDrawnCase asserts that the case of that name is at a reserved leaf,
  // and that the wrapper accepts it.
  function checkDrawnCase(string memory name) internal {
    VerifyCase memory c = loadReservedCase(name);
    assertLt(leafIndex(c), reserved_leaves, c.name);
    accept(inputOf(c), c.name);
  }

  // loadReservedCase reads one of the cases at the reserved leaves and past
  // them, by its name, and checks that its signature verifies.
  function loadReservedCase(string memory name) internal view returns (VerifyCase memory c) {
    c = loadCase(string.concat(reserved_dir, "/verify_reserved_", name));
    assertTrue(rightSize(c) && c.output, c.name);
  }

  // inputOf returns the input of a case: its three fields.
  function inputOf(VerifyCase memory c) internal pure returns (bytes memory) {
    return bytes.concat(c.key, c.message, c.signature);
  }

  // proofInput returns the input of a signature of leanxmss_pop.json: its
  // leanXMSS key, the message it signs and the signature. It checks the leaf
  // the vectors say it is at.
  function proofInput(string memory vectors, string memory key, uint256 leaf) internal pure returns (bytes memory) {
    assertEq(vm.parseJsonUint(vectors, string.concat(key, ".leafIndex")), leaf, key);
    VerifyCase memory c;
    c.key = vm.parseJsonBytes(vectors, string.concat(key, ".xmssPubkey"));
    c.message = vm.parseJsonBytes(vectors, string.concat(key, ".message"));
    c.signature = vm.parseJsonBytes(vectors, string.concat(key, ".signature"));
    assertTrue(rightSize(c) && leafIndex(c) == leaf, key);
    return inputOf(c);
  }

  // etchWithoutMaskBit puts at leanXmssOtherMask the wrapper with one bit
  // taken out of the mask of its index check: the bit of 2^bit of the leaf
  // index, from 15 to 31. The mask is the operand of the only PUSH3 0x80ffff
  // of the code. Its three bytes are for the last three bytes of the index, in
  // the order they have in the signature.
  function etchWithoutMaskBit(uint256 bit) internal {
    bytes memory code = leanXmss.code;
    uint256 found;
    uint256 operand;
    for (uint256 i = 0; i + 4 <= code.length; i++) {
      if (code[i] == 0x62 && code[i+1] == 0x80 && code[i+2] == 0xff && code[i+3] == 0xff) {
        found++;
        operand = i + 1;
      }
    }
    assertEq(found, 1, "expected one mask in the code");

    bytes1 b = bytes1(uint8(1 << (bit % 8)));
    assertTrue(bit >= 15 && bit < 32 && code[operand + bit / 8 - 1] & b != 0, "expected a bit of the mask");
    code[operand + bit / 8 - 1] ^= b;
    vm.etch(leanXmssOtherMask, code);
  }

  // accept asserts that the wrapper returns the word 1 for an input.
  function accept(bytes memory input, string memory err) internal {
    assertTrue(verifies(leanXmss, input, err), err);
  }

  // reject asserts that the wrapper reverts with no data for an input.
  function reject(bytes memory input, string memory err) internal {
    assertFalse(verifies(leanXmss, input, err), err);
  }

  // verifies calls a wrapper with an input and returns whether it accepts it.
  // A wrapper returns the word 1 or reverts with no data.
  function verifies(address wrapper, bytes memory input, string memory err) internal returns (bool ret) {
    bytes memory data;
    (ret, data) = wrapper.call(input);
    if (ret) {
      assertEq(data, abi.encode(uint256(1)), err);
    } else {
      assertEq(data.length, 0, err);
    }
  }

  // validInput returns the input of valid_first_leaf, EthLib's valid case at
  // leaf 0, after checking that the wrapper accepts it.
  function validInput() internal returns (bytes memory data) {
    VerifyCase memory c = loadCase(string.concat(ethlib_dir, "/verify_valid_first_leaf"));
    data = inputOf(c);
    accept(data, c.name);
  }

  // expected returns whether the wrapper accepts a case: its signature
  // verifies and is at a reserved leaf.
  function expected(VerifyCase memory c) internal pure returns (bool) {
    return c.output && leafIndex(c) < reserved_leaves;
  }

  // leafIndex returns the leaf index of a case's signature, which is its
  // first four bytes, little-endian.
  function leafIndex(VerifyCase memory c) internal pure returns (uint32) {
    bytes memory s = c.signature;
    return uint32(uint8(s[0])) | uint32(uint8(s[1])) << 8 | uint32(uint8(s[2])) << 16 | uint32(uint8(s[3])) << 24;
  }

  // rightSize returns whether the three fields of a case have the size the
  // wrapper reads them with.
  function rightSize(VerifyCase memory c) internal pure returns (bool) {
    return c.key.length == key_size && c.message.length == message_size && c.signature.length == signature_size;
  }

  // loadCases reads the cases of a directory, which has one directory per case.
  function loadCases(string memory dir) internal view returns (VerifyCase[] memory cases) {
    Vm.DirEntry[] memory entries = vm.readDir(dir);
    uint256 count;
    for (uint256 i = 0; i < entries.length; i++) {
      if (entries[i].isDir) {
        count++;
      }
    }
    cases = new VerifyCase[](count);
    count = 0;
    for (uint256 i = 0; i < entries.length; i++) {
      if (entries[i].isDir) {
        cases[count++] = loadCase(entries[i].path);
      }
    }
  }

  // loadCase reads the data.yaml of a case:
  //
  //   input:
  //     public_key: '0x...'
  //     message: '0x...'
  //     signature: '0x...'
  //   output: true
  //
  // The file has no other quotes, so they split it into the three hex strings
  // and the fixed text around them.
  function loadCase(string memory path) internal view returns (VerifyCase memory c) {
    string[] memory dirs = vm.split(path, "/");
    c.name = dirs[dirs.length - 1];

    string[] memory parts = vm.split(vm.readFile(string.concat(path, "/data.yaml")), "'");
    assertEq(parts.length, 7, c.name);
    assertEq(parts[0], "input:\n  public_key: ", c.name);
    assertEq(parts[2], "\n  message: ", c.name);
    assertEq(parts[4], "\n  signature: ", c.name);
    c.key = vm.parseBytes(parts[1]);
    c.message = vm.parseBytes(parts[3]);
    c.signature = vm.parseBytes(parts[5]);

    bytes32 output = keccak256(bytes(parts[6]));
    if (output == keccak256("\noutput: true\n")) {
      c.output = true;
    } else if (output != keccak256("\noutput: false\n")) {
      assertEq(parts[6], "\noutput: null\n", c.name);
    }
  }
}
