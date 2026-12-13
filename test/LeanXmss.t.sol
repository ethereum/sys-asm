// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./Test.sol";
import {Vm} from "forge-std/Vm.sol";

// The address the tests put a wrapper of the leanXMSS verifier at.
address constant leanXmss = 0x000000000000000000000000000000000000CcCc;

uint256 constant key_size = 36;
uint256 constant message_size = 36;
uint256 constant signature_size = 1894;
bytes28 constant xmss_frame = hex"001a6c65616e584d53533a6e31383a6833323a773476373254313437";

// The gas a call to a wrapper gets. A verification takes about 20k.
uint256 constant wrapper_gas = 1_000_000;

// The copy of the vectors of leanxmss-evm-verifier that scripts/pq_vectors.sh
// makes. Its README.md says what the files are, and the format.md next to the
// cases of a suite says how each one is built.
string constant vectors_dir = "test/vectors/leanxmss/";

// What the spec answers for a case: true, false, or null for a field of the
// wrong length. A verifier rejects the last two.
enum Output {
  True,
  False,
  Null
}

// VerifyCase is a test vector: a directory with a data.yaml in it.
struct VerifyCase {
  // The directory of the case, from vectors_dir.
  string path;
  bytes key;
  bytes message;
  bytes signature;
  Output output;
}

// Family is a family of cases of a suite, with the number of its cases.
struct Family {
  string suite;
  string name;
  uint256 count;
}

// LeanXmssVectors reads the vectors.
abstract contract LeanXmssVectors is Test {
  uint256 constant case_count = 733;
  uint256 constant valid_count = 210;

  // casePaths returns the directory of every case, from cases.json, which is
  // the list of them.
  function casePaths() internal view returns (string[] memory) {
    return strings(vm.readFile(string.concat(vectors_dir, "cases.json")), ".cases[*].path");
  }

  // strings returns the strings that a path with several matches gives in a
  // JSON document.
  function strings(string memory json, string memory key) internal pure returns (string[] memory) {
    return abi.decode(vm.parseJson(json, key), (string[]));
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
    c.path = path;
    string[] memory parts = vm.split(vm.readFile(string.concat(vectors_dir, path, "/data.yaml")), "'");
    assertEq(parts.length, 7, path);
    assertEq(parts[0], "input:\n  public_key: ", path);
    assertEq(parts[2], "\n  message: ", path);
    assertEq(parts[4], "\n  signature: ", path);
    c.key = vm.parseBytes(parts[1]);
    c.message = vm.parseBytes(parts[3]);
    c.signature = vm.parseBytes(parts[5]);

    bytes32 output = keccak256(bytes(parts[6]));
    if (output == keccak256("\noutput: true\n")) {
      c.output = Output.True;
    } else if (output == keccak256("\noutput: false\n")) {
      c.output = Output.False;
    } else {
      assertEq(parts[6], "\noutput: null\n", path);
      c.output = Output.Null;
    }
  }

  // leafIndex returns the leaf index of a signature, which is its first four
  // bytes, little-endian.
  function leafIndex(bytes memory s) internal pure returns (uint32) {
    return uint32(uint8(s[0])) | uint32(uint8(s[1])) << 8 | uint32(uint8(s[2])) << 16 | uint32(uint8(s[3])) << 24;
  }

  // rightSize returns whether the three fields of a case have the sizes of
  // the spec.
  function rightSize(VerifyCase memory c) internal pure returns (bool) {
    return c.key.length == key_size && c.message.length == message_size && c.signature.length == signature_size;
  }

  function eq(string memory a, string memory b) internal pure returns (bool) {
    return keccak256(bytes(a)) == keccak256(bytes(b));
  }

  // numbered returns a name followed by a number in two digits.
  function numbered(string memory name, uint256 k) internal pure returns (string memory) {
    return string.concat(name, k < 10 ? "0" : "", vm.toString(k));
  }
}

// LeanXmssVectorsTest checks that the copy of the vectors has the cases that
// the tests of the verifier count on. leanxmss-evm-verifier checks every case
// against the spec, and the copy has its sums. So these tests only say which
// suites and families are there, and at which leaves the valid cases are that
// are named after their leaf.
contract LeanXmssVectorsTest is LeanXmssVectors {
  // families returns the families that the vectors have, in the order of
  // cases.json. The first three are leanVM's 12 cases, and the others are the
  // suites of leanxmss-evm-verifier.
  function families() internal pure returns (Family[] memory f) {
    f = new Family[](50);
    uint256 n;
    f[n++] = Family("leanvm", "valid", 1);
    f[n++] = Family("leanvm", "changed_byte", 9);
    f[n++] = Family("leanvm", "digit_sum", 2);
    f[n++] = Family("valid", "bit", 32);
    f[n++] = Family("valid", "all_but_bit", 32);
    f[n++] = Family("valid", "low_ones", 29);
    f[n++] = Family("valid", "high_ones", 29);
    f[n++] = Family("valid", "named", 16);
    f[n++] = Family("valid", "drawn", 32);
    f[n++] = Family("valid", "range", 16);
    f[n++] = Family("valid", "top_split", 2);
    f[n++] = Family("valid", "unusual_bytes", 11);
    f[n++] = Family("valid", "zero_in_root", 2);
    f[n++] = Family("valid", "digest_byte", 1);
    f[n++] = Family("valid", "from_starts", 3);
    f[n++] = Family("valid", "refilled", 3);
    f[n++] = Family("leaf_index", "changed_bit", 96);
    f[n++] = Family("leaf_index", "reversed_bytes", 1);
    f[n++] = Family("codeword", "off_by_one", 6);
    f[n++] = Family("codeword", "bit_of_sum", 8);
    f[n++] = Family("codeword", "low_bits_of_sum", 4);
    f[n++] = Family("codeword", "steps", 2);
    f[n++] = Family("codeword", "wrong_constant", 2);
    f[n++] = Family("tampered", "randomizer_bit", 6);
    f[n++] = Family("tampered", "message_bit", 6);
    f[n++] = Family("tampered", "parameter_bit", 6);
    f[n++] = Family("tampered", "other_codeword", 3);
    f[n++] = Family("tampered", "chain_value_bit", 72);
    f[n++] = Family("tampered", "sibling_bit", 45);
    f[n++] = Family("tampered", "other_key", 6);
    f[n++] = Family("tampered", "other_message", 3);
    f[n++] = Family("transplant", "walked_chain", 24);
    f[n++] = Family("transplant", "swapped_chain_values", 9);
    f[n++] = Family("transplant", "swapped_siblings", 9);
    f[n++] = Family("transplant", "two_signatures", 16);
    f[n++] = Family("root", "zero_root_early_exit", 4);
    f[n++] = Family("root", "zero_root", 3);
    f[n++] = Family("root", "zero_key", 1);
    f[n++] = Family("root", "changed_bit", 28);
    f[n++] = Family("root", "folded_halves", 5);
    f[n++] = Family("root", "swapped_children", 12);
    f[n++] = Family("root", "value_on_the_way", 99);
    f[n++] = Family("root", "swapped_halves_of_key", 3);
    f[n++] = Family("root", "refilled", 3);
    f[n++] = Family("length", "shorter", 2);
    f[n++] = Family("length", "longer", 11);
    f[n++] = Family("length", "key_or_message", 7);
    f[n++] = Family("degenerate", "same_byte", 2);
    f[n++] = Family("full_key", "next_leaf", 1);
    f[n++] = Family("full_key", "two_signatures", 8);
    assertEq(n, f.length);
  }

  // testFamilies checks that cases.json lists the families above, each with
  // that many cases, and that each case is in the directory of its suite.
  function testFamilies() public view {
    string memory list = vm.readFile(string.concat(vectors_dir, "cases.json"));
    string[] memory paths = strings(list, ".cases[*].path");
    string[] memory suites = strings(list, ".cases[*].suite");
    string[] memory names = strings(list, ".cases[*].family");
    assertEq(paths.length, case_count, "unexpected number of cases");

    Family[] memory f = families();
    uint256 i;
    for (uint256 k = 0; k < f.length; k++) {
      string memory dir = eq(f[k].suite, "leanvm") ? "leanvm/xmss/verify/" : string.concat("verify/", f[k].suite, "/");
      for (uint256 end = i + f[k].count; i < end; i++) {
        assertEq(suites[i], f[k].suite, paths[i]);
        assertEq(names[i], f[k].name, paths[i]);
        assertEq(vm.indexOf(paths[i], dir), 0, paths[i]);
      }
    }
    assertEq(i, case_count, "unexpected number of cases");
  }

  // testDirectories checks that the copy has a directory for each case of
  // cases.json and no other: leanVM's are the directories of
  // leanvm/xmss/verify, and the others the ones of each directory of verify.
  function testDirectories() public view {
    string[] memory paths = casePaths();
    for (uint256 i = 0; i < paths.length; i++) {
      assertTrue(vm.isFile(string.concat(vectors_dir, paths[i], "/data.yaml")), paths[i]);
    }

    uint256 found = directories(string.concat(vectors_dir, "leanvm/xmss/verify"));
    Vm.DirEntry[] memory suites = vm.readDir(string.concat(vectors_dir, "verify"));
    assertEq(suites.length, 9, "unexpected number of suites");
    for (uint256 i = 0; i < suites.length; i++) {
      found += directories(suites[i].path);
    }
    assertEq(found, case_count, "unexpected number of directories");
  }

  // directories returns how many directories a directory has. Every other
  // entry of it has to be its format.md.
  function directories(string memory dir) internal view returns (uint256 count) {
    Vm.DirEntry[] memory entries = vm.readDir(dir);
    for (uint256 i = 0; i < entries.length; i++) {
      if (entries[i].isDir) {
        count++;
      }
    }
    assertEq(entries.length, count + 1, dir);
    assertTrue(vm.isFile(string.concat(dir, "/format.md")), dir);
  }

  // testOutputsAndLeaves checks cases.json against the file of each case: the
  // output, and the leaf index of the signature. 210 cases verify.
  function testOutputsAndLeaves() public view {
    string memory list = vm.readFile(string.concat(vectors_dir, "cases.json"));
    string[] memory paths = strings(list, ".cases[*].path");
    uint256[] memory leaves = abi.decode(vm.parseJson(list, ".cases[*].leaf"), (uint256[]));
    // A null reads as false in a list of every case, so the outputs are read
    // with a filter each.
    string[] memory accepted = strings(list, ".cases[?(@.output == true)].path");
    string[] memory rejected = strings(list, ".cases[?(@.output == false)].path");
    assertEq(accepted.length, valid_count, "unexpected number of cases that verify");

    uint256[3] memory seen;
    for (uint256 i = 0; i < paths.length; i++) {
      VerifyCase memory c = loadCase(paths[i]);
      if (c.output == Output.True) {
        assertEq(accepted[seen[0]++], paths[i]);
      } else if (c.output == Output.False) {
        assertEq(rejected[seen[1]++], paths[i]);
      } else {
        // The spec has no answer when a field has the wrong size, and only
        // then.
        assertFalse(rightSize(c), paths[i]);
        seen[2]++;
      }
      if (c.output != Output.Null) {
        assertTrue(rightSize(c), paths[i]);
      }
      // A signature of fewer than four bytes has no leaf, which is a null.
      assertEq(leaves[i], c.signature.length < 4 ? 0 : leafIndex(c.signature), paths[i]);
    }
    assertEq(seen[0], accepted.length);
    assertEq(seen[1], rejected.length);
    assertEq(seen[2], 23, "unexpected number of cases with no answer");
  }

  // testLeavesOfValidCases checks the leaf of the valid cases that are named
  // after it. The path of the verifier is a loop over the 32 levels, and at
  // each one a bit of the leaf index says on which side the node goes. These
  // cases are the ones that take each side at each level:
  //
  //  - bit: only one bit of the index is set, so one node is a right child.
  //  - all_but_bit: only one bit is clear, so one node is a left child.
  //  - low_ones and high_ones: the low bits set up to one place, and the high
  //    bits set from one place.
  //  - named: leaf 0, the last leaf, leanVM's 0xa5c37e19 and other patterns.
  //  - top_split: the last leaf under the left child of the root and the
  //    first under the right one.
  function testLeavesOfValidCases() public view {
    for (uint256 k = 0; k < 32; k++) {
      checkLeaf(numbered("bit_", k), 1 << k);
      checkLeaf(numbered("all_but_bit_", k), type(uint32).max ^ (1 << k));
    }
    for (uint256 k = 2; k <= 30; k++) {
      checkLeaf(numbered("low_ones_", k), (1 << k) - 1);
      checkLeaf(numbered("high_ones_", k), (1 << 32) - (1 << k));
    }

    uint32[16] memory named = [
      0x00000000, 0xffffffff, 0xa5c37e19, 0x55555555, 0xaaaaaaaa, 0x5a5a5a5a, 0xa5a5a5a5, 0x00ff00ff,
      0xff00ff00, 0x01020304, 0x12345678, 0xdeadbeef, 0x00000180, 0x00018000, 0x01800000, 0x80000001
    ];
    for (uint256 i = 0; i < named.length; i++) {
      // The name has the leaf as 8 hex digits.
      string memory digits = vm.replace(vm.toString(abi.encodePacked(named[i])), "0x", "");
      checkLeaf(string.concat("leaf_", digits), named[i]);
    }

    checkLeaf("top_split_0", 0x7fffffff);
    checkLeaf("top_split_1", 0x80000000);
  }

  // checkLeaf asserts that the case of that name of the valid suite verifies
  // and is at the given leaf.
  function checkLeaf(string memory name, uint256 leaf) internal view {
    VerifyCase memory c = loadCase(string.concat("verify/valid/", name));
    assertTrue(c.output == Output.True, c.path);
    assertEq(leafIndex(c.signature), leaf, c.path);
  }
}

// LeanXmssWrapperTest tests the leanXMSS verifier of src/common/leanxmss.eas
// through a wrapper around it. A wrapper takes a key, a message and a
// signature in its calldata. It returns the word 1 when the signature
// verifies, and reverts with no data otherwise.
abstract contract LeanXmssWrapperTest is LeanXmssVectors {
  function setUp() public {
    vm.etch(leanXmss, vm.parseBytes(vm.readFile(string.concat("bytecode/", bytecodeDir(), "/main.hex"))));
  }

  // --------------------------------------------------------------------------
  // the wrapper under test ---------------------------------------------------
  // --------------------------------------------------------------------------

  function bytecodeDir() internal pure virtual returns (string memory);

  // inputOf returns the calldata of the wrapper for a key, a message and a
  // signature, of any sizes. The bytes of it that the wrapper doesn't read,
  // if it has any, are set to filler.
  function inputOf(bytes memory key, bytes memory message, bytes memory signature, bytes1 filler)
    internal
    pure
    virtual
    returns (bytes memory);

  // unread returns whether the wrapper doesn't read the byte of its calldata
  // at the given offset, for a key, a message and a signature of the right
  // sizes.
  function unread(uint256 offset) internal pure virtual returns (bool);

  function inputOf(VerifyCase memory c) internal pure returns (bytes memory) {
    return inputOf(c.key, c.message, c.signature, 0);
  }

  // --------------------------------------------------------------------------
  // tests --------------------------------------------------------------------
  // --------------------------------------------------------------------------

  // testCases runs every case of the vectors. The wrapper accepts the 210
  // that verify and rejects the others, of which 23 have a field of the wrong
  // size. The vectors have valid cases at leaves that take each side at each
  // level of the path, and with each of the 72 chains at each of the 4
  // digits. Each rejected case is for a mistake that a verifier can make and
  // still accept every valid signature.
  function testCases() public view {
    string[] memory paths = casePaths();
    assertEq(paths.length, case_count, "unexpected number of cases");

    uint256 accepted;
    for (uint256 i = 0; i < paths.length; i++) {
      VerifyCase memory c = loadCase(paths[i]);
      // A field of the wrong length must give calldata of the wrong size.
      // With the right size, the wrapper would read the fields at other
      // offsets.
      bytes memory input = inputOf(c);
      assertEq(input.length == inputOf(new bytes(key_size), new bytes(message_size), new bytes(signature_size), 0).length, rightSize(c), c.path);

      assertEq(verifies(input), c.output == Output.True, c.path);
      if (c.output == Output.True) {
        accepted++;
      }
    }
    assertEq(accepted, valid_count, "unexpected number of accepted cases");
  }

  // The three tests below check that a valid input with one bit changed is
  // rejected, for every bit of the key, the message and the signature:
  //
  //   +------+-----------+---------+-------+------------+--------+----------+
  //   | root | parameter | message | index | randomizer | values | siblings |
  //   +------+-----------+---------+-------+------------+--------+----------+
  //      18       18          36       4         18        1296      576
  //
  // A bit that the wrapper doesn't read changes nothing. Every node of the
  // path is a left child at leaf 0 and a right child at the last leaf.
  // leanVM's test signature is at the leaf 0xa5c37e19, which has both in each
  // byte of its index, and it is under a key over every leaf.
  function testChangedBitAtLeafZero() public view {
    checkChangedBit("verify/valid/leaf_00000000", 0);
  }

  function testChangedBitAtLastLeaf() public view {
    checkChangedBit("verify/valid/leaf_ffffffff", 0xffffffff);
  }

  function testChangedBitOfLeanVmSignature() public view {
    checkChangedBit("leanvm/xmss/verify/verify_valid", 0xa5c37e19);
  }

  // testInputSize checks that calldata of any size other than an input's is
  // rejected: a valid input cut short, or with zeros after it. The input is
  // of the valid case whose last sibling is zeros, so a wrapper that doesn't
  // look at the size accepts it without its last bytes. The sizes go from no
  // calldata to 2100 bytes, and then the size of an input plus 256 and plus
  // 65,536, which a comparison of the low bytes of the size takes for the
  // right one.
  function testInputSize() public view {
    VerifyCase memory c = loadCase("verify/valid/last_sibling_zeros");
    bytes memory valid = inputOf(c);
    assertTrue(verifies(valid), c.path);

    bytes memory input = bytes.concat(valid, new bytes(65536));
    for (uint256 size = 0; size <= 2100; size++) {
      checkSize(input, size, size == valid.length);
    }
    checkSize(input, valid.length + 256, false);
    checkSize(input, valid.length + 65536, false);
  }

  // testGas logs the gas that the wrapper takes for the three signatures of
  // the tests of the changed bit, and the least and the most that it takes
  // over the cases that verify.
  function testGas() public {
    emit log_named_uint("gas at leaf 0", gasOf("verify/valid/leaf_00000000"));
    emit log_named_uint("gas at the last leaf", gasOf("verify/valid/leaf_ffffffff"));
    emit log_named_uint("gas of leanVM's signature", gasOf("leanvm/xmss/verify/verify_valid"));

    string[] memory paths = strings(vm.readFile(string.concat(vectors_dir, "cases.json")), ".cases[?(@.output == true)].path");
    uint256 least = type(uint256).max;
    uint256 most;
    for (uint256 i = 0; i < paths.length; i++) {
      uint256 gas = gasOf(paths[i]);
      least = gas < least ? gas : least;
      most = gas > most ? gas : most;
    }
    emit log_named_uint("least gas of a valid case", least);
    emit log_named_uint("most gas of a valid case", most);
  }

  // --------------------------------------------------------------------------
  // helpers ------------------------------------------------------------------
  // --------------------------------------------------------------------------

  // checkChangedBit asserts that the wrapper accepts the case at that path,
  // which is at the given leaf, and that it rejects its input with one bit
  // changed, for every bit that it reads.
  function checkChangedBit(string memory path, uint256 leaf) internal view {
    VerifyCase memory c = loadCase(path);
    assertEq(leafIndex(c.signature), leaf, path);
    bytes memory input = inputOf(c);
    assertTrue(verifies(input), path);

    uint256 read;
    for (uint256 bit = 0; bit < 8*input.length; bit++) {
      bytes1 mask = bytes1(uint8(0x80 >> (bit % 8)));
      input[bit / 8] ^= mask;
      if (verifies(input) != unread(bit / 8)) {
        revert(string.concat(path, " with bit ", vm.toString(bit % 8), " of byte ", vm.toString(bit / 8), " changed"));
      }
      input[bit / 8] ^= mask;
      if (!unread(bit / 8)) {
        read++;
      }
    }
    assertEq(read, 8*(key_size + message_size + signature_size), "unexpected number of bits");
  }

  // checkSize calls the wrapper with the first size bytes of an input.
  function checkSize(bytes memory input, uint256 size, bool accepted) internal view {
    uint256 length = input.length;
    assembly ("memory-safe") {
      mstore(input, size)
    }
    bool ret = verifies(input);
    assembly ("memory-safe") {
      mstore(input, length)
    }
    assertEq(ret, accepted, string.concat("calldata of ", vm.toString(size), " bytes"));
  }

  // gasOf returns the gas that the wrapper takes for the case at that path,
  // which it accepts.
  function gasOf(string memory path) internal view returns (uint256) {
    assertTrue(verifies(inputOf(loadCase(path))), path);
    return vm.lastFrameGas().gasTotalUsed;
  }

  // verifies calls the wrapper with an input and returns whether it accepts
  // it. The wrapper returns the word 1 or reverts with no data. A revert
  // leaves most of the gas of the call. A halt, as on a bad jump, takes all
  // of it and would also read as a rejection, so it fails the test.
  function verifies(bytes memory input) internal view returns (bool ret) {
    uint256 word;
    uint256 size;
    uint256 used;
    assembly ("memory-safe") {
      let before := gas()
      ret := staticcall(wrapper_gas, leanXmss, add(input, 32), mload(input), 0, 32)
      used := sub(before, gas())
      size := returndatasize()
      word := mload(0)
    }
    if (ret) {
      require(size == 32 && word == 1, "expected the word 1");
    } else {
      require(size == 0, "expected no return data");
      require(used < wrapper_gas / 2, "expected a revert with gas left");
    }
  }
}

// LeanXmssTest tests the wrapper of src/common/leanxmss_test.eas, whose
// calldata is key ++ message ++ signature. It reads every byte of it.
contract LeanXmssTest is LeanXmssWrapperTest {
  function bytecodeDir() internal pure override returns (string memory) {
    return "leanxmss_test";
  }

  function inputOf(bytes memory key, bytes memory message, bytes memory signature, bytes1)
    internal
    pure
    override
    returns (bytes memory)
  {
    return bytes.concat(key, message, signature);
  }

  function unread(uint256) internal pure override returns (bool) {
    return false;
  }
}

// LeanXmssOffsetsTest tests a wrapper that runs the verifier as a
// registration contract does (src/common/leanxmss_offsets_test.eas): with the
// key and the signature at the calldata offsets of a request, and in memory
// full of 0xff bytes. Its calldata is
//
//   message (36) ++ 12 bytes ++ key (36) ++ filler ++ signature (1894)
//
// and it doesn't read the 12 bytes or the filler. The wrapper also checks that
// the verifier writes no memory past LeanXmssMemoryEnd, and reverts with data
// if it does, which fails these tests.
abstract contract LeanXmssOffsetsTest is LeanXmssWrapperTest {
  // fillerSize returns the number of bytes between the key and the signature.
  function fillerSize() internal pure virtual returns (uint256);

  function inputOf(bytes memory key, bytes memory message, bytes memory signature, bytes1 filler)
    internal
    pure
    override
    returns (bytes memory)
  {
    return bytes.concat(message, filled(12, filler), key, filled(fillerSize(), filler), signature);
  }

  function unread(uint256 offset) internal pure override returns (bool) {
    return (offset >= 36 && offset < 48) || (offset >= 84 && offset < 84 + fillerSize());
  }

  // testUnreadBytes runs every case with the bytes that the wrapper doesn't
  // read at 0xff, and at a value that changes with the case. The answers are
  // the same.
  function testUnreadBytes() public view {
    string[] memory paths = casePaths();
    for (uint256 i = 0; i < paths.length; i++) {
      VerifyCase memory c = loadCase(paths[i]);
      assertEq(verifies(inputOf(c.key, c.message, c.signature, 0xff)), c.output == Output.True, c.path);
      assertEq(verifies(inputOf(c.key, c.message, c.signature, bytes1(uint8(0x5a + i)))), c.output == Output.True, c.path);
    }
  }

  // filled returns size bytes of the given value.
  function filled(uint256 size, bytes1 value) internal pure returns (bytes memory out) {
    out = new bytes(size);
    for (uint256 i = 0; i < size; i++) {
      out[i] = value;
    }
  }
}

// LeanXmssBuilderOffsetsTest tests the wrapper with the offsets of the builder
// contract, where the signature follows the key.
contract LeanXmssBuilderOffsetsTest is LeanXmssOffsetsTest {
  function bytecodeDir() internal pure override returns (string memory) {
    return "leanxmss_builder_test";
  }

  function fillerSize() internal pure override returns (uint256) {
    return 0;
  }
}

// LeanXmssValidatorOffsetsTest tests the wrapper with the offsets of the
// validator contract, where 36 bytes of pq_data are between the key and the
// signature.
contract LeanXmssValidatorOffsetsTest is LeanXmssOffsetsTest {
  function bytecodeDir() internal pure override returns (string memory) {
    return "leanxmss_validator_test";
  }

  function fillerSize() internal pure override returns (uint256) {
    return 36;
  }
}

// LeanXmssCodewordTest tests the codeword check of the verifier by itself,
// through the wrapper of src/common/leanxmss_codeword_test.eas. The wrapper
// takes the 32 bytes of a hash. It returns the word 1 when the digest, which
// is the first 18 bytes, is a codeword, and reverts with no data otherwise.
//
// A digest has 72 digits of two bits, and it is a codeword when they sum to
// 147. Digit i is bits (7 - 2*(i % 4)) and (6 - 2*(i % 4)) of byte i / 4
// (MSB-first, FIPS 205 base_2b). Signatures reach few of the digests that the
// check takes, and none with a sum far from 147. These tests build the digest
// from its digits.
contract LeanXmssCodewordTest is LeanXmssVectors {
  uint256 constant target_sum = 147;

  function setUp() public {
    vm.etch(leanXmss, vm.parseBytes(vm.readFile("bytecode/leanxmss_codeword_test/main.hex")));
  }

  // testEverySum checks digests of every sum from 0 to 216, in eight shapes
  // each. The sum is put on the digits in one of the four orders of placeOf,
  // either three at a time, so most digits are 3 or 0, or one at a time
  // around the digits, so they are close to each other. A check that leaves a
  // bit of the sum out, or that compares part of it, takes a sum other than
  // 147 for a codeword, and no signature has a sum like 19 or 179.
  function testEverySum() public view {
    for (uint256 sum = 0; sum <= 216; sum++) {
      for (uint256 order = 0; order < 4; order++) {
        uint8[72] memory packed;
        uint8[72] memory spread;
        for (uint256 k = 0; k < sum; k++) {
          packed[placeOf(order, k / 3)]++;
          spread[placeOf(order, k % 72)]++;
        }
        check(packed);
        check(spread);
      }
    }
  }

  // testEachDigitAtEachValue puts each of the 72 digits at each of its four
  // values in a digest that sums to 147, and then moves that digit by one,
  // which gives 146 and 148. So every bit of the digest counts for what it is
  // worth. A digit alone in a digest of zeros sums to 3 at most, and says
  // nothing about a digit that the check leaves out.
  function testEachDigitAtEachValue() public view {
    for (uint256 i = 0; i < 72; i++) {
      for (uint8 value = 0; value < 4; value++) {
        // The other digits get what is left, three at a time, from the one
        // after i.
        uint8[72] memory digits;
        digits[i] = value;
        uint256 left = target_sum - value;
        for (uint256 k = 1; left > 0; k++) {
          uint8 take = left >= 3 ? 3 : uint8(left);
          digits[(i + k) % 72] = take;
          left -= take;
        }
        assertTrue(check(digits), "expected a codeword");
        if (value < 3) {
          digits[i] = value + 1;
          assertFalse(check(digits), "expected a sum of 148");
        }
        if (value > 0) {
          digits[i] = value - 1;
          assertFalse(check(digits), "expected a sum of 146");
        }
      }
    }
  }

  // testEqualDigits checks the four digests with all their digits equal,
  // which sum to 0, 72, 144 and 216.
  function testEqualDigits() public view {
    for (uint8 value = 0; value < 4; value++) {
      uint8[72] memory digits;
      for (uint256 i = 0; i < 72; i++) {
        digits[i] = value;
      }
      assertFalse(check(digits), "expected no codeword");
    }
  }

  // testFuzzDigest checks any hash. Then it moves digits of it by one until
  // they sum to 147, from a place that the seed gives, and checks that
  // codeword.
  function testFuzzDigest(bytes32 hash, uint256 seed) public view {
    uint8[72] memory digits = digitsOf(bytes18(hash));
    uint256 sum = sumOf(digits);
    assertEq(isCodeword(hash), sum == target_sum, "unexpected result for a hash");

    for (uint256 i = seed % 72; sum != target_sum; i = (i + 1) % 72) {
      if (sum < target_sum && digits[i] < 3) {
        digits[i]++;
        sum++;
      } else if (sum > target_sum && digits[i] > 0) {
        digits[i]--;
        sum--;
      }
    }
    assertTrue(check(digits), "expected a codeword");
  }

  // testInputSize checks that the wrapper takes 32 bytes and no other size.
  // The hash is a codeword followed by zeros. The sizes go from no calldata
  // to 64 bytes, and then 32 plus 256 and plus 65,536, which a comparison of
  // the low bytes of the size takes for the right one.
  function testInputSize() public view {
    uint8[72] memory digits;
    for (uint256 k = 0; k < target_sum; k++) {
      digits[k / 3]++;
    }
    bytes memory input = bytes.concat(digestOf(digits), new bytes(14 + 65536));
    for (uint256 size = 0; size <= 64; size++) {
      checkSize(input, size);
    }
    checkSize(input, 32 + 256);
    checkSize(input, 32 + 65536);
  }

  // checkSize sends the first size bytes of the input to the wrapper, which
  // has to return the word 1 for 32 bytes and revert with no data otherwise.
  function checkSize(bytes memory input, uint256 size) internal view {
    uint256 length = input.length;
    assembly ("memory-safe") {
      mstore(input, size)
    }
    uint256 before = gasleft();
    (bool ret, bytes memory data) = leanXmss.staticcall{gas: wrapper_gas}(input);
    assertLt(before - gasleft(), wrapper_gas / 2, "expected gas left");
    assertEq(ret, size == 32, "unexpected result for a size");
    assertEq(data, ret ? abi.encode(uint256(1)) : bytes(""), "unexpected return data");
    assembly ("memory-safe") {
      mstore(input, length)
    }
  }

  // testDigestsOfCases computes the digest of every case with fields of the
  // right sizes, and checks that it is a codeword unless cases.json says that
  // the case fails the codeword check. The digest is the hash of
  //
  //   randomizer (18) ++ parameter (18) ++ root (18) ++ frame (28) ++ message (36) ++ BE_32(e) (4)
  //
  // where root and parameter are the two 18-byte halves of the key, and the
  // little-endian leaf index and the randomizer are the first 22 bytes of the
  // signature.
  function testDigestsOfCases() public view {
    string memory list = vm.readFile(string.concat(vectors_dir, "cases.json"));
    string[] memory paths = strings(list, ".cases[*].path");
    string[][] memory fails = abi.decode(vm.parseJson(list, ".cases[*].fails"), (string[][]));

    uint256 codewords;
    uint256 others;
    for (uint256 i = 0; i < paths.length; i++) {
      VerifyCase memory c = loadCase(paths[i]);
      if (!rightSize(c)) {
        continue;
      }
      bool codeword = true;
      for (uint256 k = 0; k < fails[i].length; k++) {
        if (eq(fails[i][k], "codeword")) {
          codeword = false;
        }
      }
      bytes32 hash = keccak256(
        bytes.concat(
          slice(c.signature, 4, 18),
          slice(c.key, 18, 18),
          slice(c.key, 0, 18),
          xmss_frame,
          c.message,
          bytes4(leafIndex(c.signature))
        )
      );
      assertEq(isCodeword(hash), codeword, paths[i]);
      // Every case that verifies has a codeword.
      if (c.output == Output.True) {
        assertTrue(codeword, paths[i]);
      }
      if (codeword) {
        codewords++;
      } else {
        others++;
      }
    }
    // Most of the rejected cases have a codeword too, and fail at the root.
    assertEq(codewords, 539, "unexpected number of codewords");
    assertEq(others, 171, "unexpected number of digests that aren't codewords");
  }

  // --------------------------------------------------------------------------
  // helpers ------------------------------------------------------------------
  // --------------------------------------------------------------------------

  // check calls the wrapper with the digest of those digits, which must be a
  // codeword when they sum to 147 and only then. The wrapper drops the
  // trailing 14 bytes of the hash, so it gets the digest followed by zeros, by
  // 0xff bytes and by other bytes.
  function check(uint8[72] memory digits) internal view returns (bool codeword) {
    bytes18 digest = digestOf(digits);
    uint8[72] memory read = digitsOf(digest);
    for (uint256 i = 0; i < 72; i++) {
      assertEq(read[i], digits[i], "unexpected digit");
    }

    codeword = sumOf(digits) == target_sum;
    assertEq(isCodeword(bytes32(digest)), codeword, vm.toString(digest));
    assertEq(isCodeword(bytes32(digest) | bytes32(uint256(type(uint112).max))), codeword, vm.toString(digest));
    assertEq(isCodeword(bytes32(digest) | (keccak256(abi.encode(digest)) >> 144)), codeword, vm.toString(digest));
  }

  // isCodeword calls the wrapper with a hash and returns whether it takes its
  // digest for a codeword. The wrapper returns the word 1, or reverts with no
  // data and with gas left.
  function isCodeword(bytes32 hash) internal view returns (bool ret) {
    bytes memory data;
    uint256 before = gasleft();
    (ret, data) = leanXmss.staticcall{gas: wrapper_gas}(abi.encode(hash));
    uint256 used = before - gasleft();
    if (ret) {
      assertEq(data, abi.encode(uint256(1)), "expected the word 1");
    } else {
      assertEq(data.length, 0, "expected no return data");
      assertLt(used, wrapper_gas / 2, "expected a revert with gas left");
    }
  }

  // digestOf returns the digest with those 72 digits (MSB-first).
  function digestOf(uint8[72] memory digits) internal pure returns (bytes18) {
    bytes memory digest = new bytes(18);
    for (uint256 i = 0; i < 72; i++) {
      digest[i / 4] |= bytes1(digits[i] << uint8(6 - 2 * (i % 4)));
    }
    return bytes18(digest);
  }

  // digitsOf returns the 72 digits of a digest, read as the spec does
  // (MSB-first, FIPS 205 base_2b).
  function digitsOf(bytes18 digest) internal pure returns (uint8[72] memory digits) {
    for (uint256 i = 0; i < 72; i++) {
      digits[i] = (uint8(digest[i / 4]) >> uint8(6 - 2 * (i % 4))) & 3;
    }
  }

  function sumOf(uint8[72] memory digits) internal pure returns (uint256 sum) {
    for (uint256 i = 0; i < 72; i++) {
      sum += digits[i];
    }
  }

  // placeOf returns the digit that step k of a walk over the 72 digits is
  // at, in one of four orders: from the first digit, from the last one, and
  // two that jump.
  function placeOf(uint256 order, uint256 k) internal pure returns (uint256) {
    if (order == 0) {
      return k;
    }
    if (order == 1) {
      return 71 - k;
    }
    return order == 2 ? (37 * k + 11) % 72 : (5 * k) % 72;
  }
}
