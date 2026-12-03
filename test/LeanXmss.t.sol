// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./Test.sol";
import {Vm} from "forge-std/Vm.sol";

// The address the tests put the wrapper of the leanXMSS verifier at.
address constant leanXmss = 0x000000000000000000000000000000000000CcCc;

uint256 constant key_size = 32;
uint256 constant message_size = 32;
uint256 constant signature_size = 2404;

// The reserved leaves of a key are its first 2^15, XMSS_RESERVED_LEAVES in the
// consensus specs.
uint32 constant reserved_leaves = 1 << 15;

string constant ethlib_dir = "test/vectors/ethlib/xmss/verify";
string constant leaf0_dir = "test/vectors/pq_proof_of_possession/verify";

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
  // calldata and the check of the leaf index. testLeafZeroCases covers the
  // checks that come after it.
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

  // testLeafZeroCases runs the `verify` cases at leaf 0. They come from
  // leanxmss-evm-verifier in the format of EthLib's, and the format.md next to
  // them there says how each one is built. The name of a case starts with its
  // kind:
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
    string[6] memory kinds = ["valid_", "last_chains_", "other_top_", "past_all_106_", "past_first_106_", "sum_"];
    uint8[6] memory counts = [4, 4, 2, 26, 24, 6];
    uint256[6] memory found;

    VerifyCase[] memory cases = loadCases(leaf0_dir);
    assertEq(cases.length, 66, "unexpected number of cases");
    for (uint256 i = 0; i < cases.length; i++) {
      VerifyCase memory c = cases[i];
      assertTrue(rightSize(c) && leafIndex(c) == 0, c.name);

      bool valid;
      for (uint256 k = 0; k < kinds.length; k++) {
        if (vm.indexOf(c.name, string.concat("verify_leaf0_", kinds[k])) == 0) {
          found[k]++;
          valid = k < 2;
        }
      }
      bool newRoot = keccak256(bytes(c.name)) == keccak256("verify_leaf0_other_top_new_root");
      assertEq(c.output, valid || newRoot, c.name);
      check(c);
    }
    for (uint256 k = 0; k < kinds.length; k++) {
      assertEq(found[k], counts[k], kinds[k]);
    }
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

  // checkChangedBit asserts that the wrapper rejects an input with one bit
  // changed, for every bit of it.
  function checkChangedBit(bytes memory data) internal {
    for (uint256 bit = 0; bit < 8*data.length; bit++) {
      bytes1 mask = bytes1(uint8(0x80 >> (bit % 8)));
      data[bit / 8] ^= mask;
      reject(data, string.concat("changed bit ", vm.toString(bit % 8), " of byte ", vm.toString(bit / 8)));
      data[bit / 8] ^= mask;
    }
  }

  // inputOf returns the input of a case: its three fields.
  function inputOf(VerifyCase memory c) internal pure returns (bytes memory) {
    return bytes.concat(c.key, c.message, c.signature);
  }

  // accept asserts that the wrapper returns the word 1 for an input.
  function accept(bytes memory input, string memory err) internal {
    (bool ret, bytes memory data) = leanXmss.call(input);
    assertEq(ret, true, err);
    assertEq(data, abi.encode(uint256(1)), err);
  }

  // reject asserts that the wrapper reverts with no data for an input.
  function reject(bytes memory input, string memory err) internal {
    (bool ret, bytes memory data) = leanXmss.call(input);
    assertEq(ret, false, err);
    assertEq(data.length, 0, err);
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
