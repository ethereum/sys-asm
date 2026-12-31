// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "forge-std/Test.sol";

address constant addr = 0x0000000000000000000000000000000000000bBB;
address constant sysaddr = 0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
uint256 constant buflen = 8191;

// A SHAKE256/320 root is 40 bytes long and takes two storage slots. root_head is
// root[0:32] and root_tail is root[32:40].
bytes32 constant root_head = hex"88e96d4537bea4d9c05d12549907b32561d3bf31f45aae734cdc119f13406cb6";
bytes8 constant root_tail = hex"d4e56740f876aef8";

function timestamp() view returns (bytes32) {
    return bytes32(uint256(block.timestamp));
}

function timestamp_idx() view returns (bytes32) {
    return bytes32(uint256(block.timestamp % buflen));
}

function root_idx() view returns (bytes32) {
    return bytes32(uint256(block.timestamp % buflen + buflen));
}

// entry returns the value that is stored at timestamp_idx, which is root[32:40]
// in the first 8 bytes and the timestamp in the last 8 bytes.
function entry(bytes8 tail, uint256 time) pure returns (bytes32) {
    return bytes32(tail) | bytes32(time);
}

// fakeRoot returns a 40-byte root in which both parts depend on i.
function fakeRoot(uint256 i) pure returns (bytes memory) {
    return abi.encodePacked(bytes32(i * 1337), bytes8(uint64(i * 7919)));
}

contract ShakeBeaconRootTest is Test {
    address unit;
    bytes root = abi.encodePacked(root_head, root_tail);

    function setUp() public {
        vm.etch(addr, vm.parseBytes(vm.readFile("bytecode/shake_beacon_root/main.hex")));
        unit = addr;
    }

    // checkSet simulates the pre-block call that submits a root.
    function checkSet(bytes memory value) internal {
        vm.prank(sysaddr);
        (bool ret, bytes memory data) = unit.call(value);
        assertTrue(ret);
        assertEq(data, hex"");
    }

    // checkSetReverts simulates a pre-block call that has to fail.
    function checkSetReverts(bytes memory value) internal {
        vm.prank(sysaddr);
        (bool ret, bytes memory data) = unit.call(value);
        assertFalse(ret);
        assertEq(data, hex"");
    }

    // checkGet calls the contract as a normal account and expects a root.
    function checkGet(uint256 time, bytes memory want) internal {
        (bool ret, bytes memory data) = unit.call(bytes.concat(bytes32(time)));
        assertTrue(ret);
        assertEq(data, want);
    }

    // checkGetReverts calls the contract as a normal account and expects a revert
    // without return data.
    function checkGetReverts(bytes memory input) internal {
        (bool ret, bytes memory data) = unit.call(input);
        assertFalse(ret);
        assertEq(data, hex"");
    }

    function checkGetReverts(uint256 time) internal {
        checkGetReverts(bytes.concat(bytes32(time)));
    }

    // testRead verifies the contract returns the expected beacon root.
    function testRead() public {
        // Store entry and root[0:32] at expected indexes.
        vm.store(unit, timestamp_idx(), entry(root_tail, block.timestamp));
        vm.store(unit, root_idx(), root_head);

        // Read root associated with current timestamp.
        checkGet(block.timestamp, root);
    }

    // testReadBadCalldataSize verifies that the input has to be 32 bytes long. The
    // timestamp ends with two zero bytes, so all inputs of 30 bytes and more would
    // be a valid timestamp without the length check.
    function testReadBadCalldataSize() public {
        vm.warp(0x743a0000);
        checkSet(root);

        for (uint256 size = 0; size <= 96; size++) {
            // Cut the timestamp and 64 zero bytes to the first size bytes.
            bytes memory input = bytes.concat(timestamp(), new bytes(64));
            assembly {
                mstore(input, size)
            }
            if (size != 32) {
                checkGetReverts(input);
            }
        }
        checkGet(block.timestamp, root);
    }

    function testReadWrongTimestamp() public {
        // Set reasonable timestamp.
        vm.warp(1641070800);
        uint256 time = block.timestamp;
        checkSet(root);

        // Wrap around buflen once forward and once backward.
        checkGetReverts(time + buflen);
        checkGetReverts(time - buflen);

        // Timestamp without any associated root.
        checkGetReverts(time + 1);

        // Timestamp zero should fail.
        checkGetReverts(0);

        // Same index and same last 8 bytes as the stored timestamp.
        checkGetReverts(time + (buflen << 64));

        // The whole entry isn't a valid timestamp either. With a root[32:40] that
        // is a multiple of buflen, it has the same index as the timestamp.
        bytes8 tail = bytes8(uint64(buflen * 1337));
        checkSet(abi.encodePacked(root_head, tail));
        uint256 stored = uint256(entry(tail, time));
        assertEq(stored % buflen, time % buflen);
        assertEq(vm.load(unit, timestamp_idx()), bytes32(stored));
        checkGetReverts(stored);

        // The stored timestamp still works.
        checkGet(time, abi.encodePacked(root_head, tail));
    }

    // testUpdate verifies the set functionality of the contract.
    function testUpdate() public {
        checkSet(root);

        // Verify entry.
        bytes32 got = vm.load(unit, timestamp_idx());
        assertEq(got, entry(root_tail, block.timestamp));

        // Verify root[0:32].
        got = vm.load(unit, root_idx());
        assertEq(got, root_head);
    }

    // testUpdateBadCalldataSize verifies that only 40-byte roots are stored. The
    // most important size is 32 bytes, which is the size of a SHA-256 root.
    function testUpdateBadCalldataSize() public {
        for (uint256 size = 0; size <= 96; size++) {
            if (size != 40) {
                checkSetReverts(new bytes(size));
            }
        }
        checkSetReverts(bytes.concat(root_head));

        // Nothing was stored.
        assertEq(vm.load(unit, timestamp_idx()), bytes32(0));
        assertEq(vm.load(unit, root_idx()), bytes32(0));
        checkGetReverts(block.timestamp);
    }

    // testRingBuffers verifies the integrity of the ring buffer is maintained
    // as the write indexes loop back to the start and begin overwriting
    // values.
    function testRingBuffers() public {
        for (uint256 i = 0; i < 10000; i += 1) {
            // Simulate pre-block call to set root.
            checkSet(fakeRoot(i));

            // Call contract as normal account to get beacon root associated
            // with current timestamp.
            checkGet(block.timestamp, fakeRoot(i));

            // Skip forward 12 seconds.
            skip(12);
        }
    }

    // testHistoricalReads verifies that it is possible to read all previously
    // saved values in the beacon root contract.
    function testHistoricalReads() public {
        uint256 start = block.timestamp;

        // Saturate storage with fake roots.
        for (uint256 i = 0; i < buflen; i += 1) {
            checkSet(fakeRoot(i));
            skip(12);
        }

        // Attempt to read all values in same block context.
        for (uint256 i = 0; i < buflen; i += 1) {
            checkGet(start + i * 12, fakeRoot(i));
        }
    }

    // testCasesFromEIP runs the test cases of EIP-8595 in the same order.
    function testCasesFromEIP() public {
        uint256 T = 1950000000;
        bytes memory R1 = hex"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728";
        bytes memory R2 = hex"fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0dfdedddcdbdad9d8";

        vm.warp(T);
        checkGetReverts(T); // 1
        checkSet(R1); // 2
        assertEq(
            vm.load(unit, bytes32(uint256(1394))),
            0x21222324252627280000000000000000000000000000000000000000743aa380
        );
        assertEq(
            vm.load(unit, bytes32(uint256(9585))),
            0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
        );
        checkGet(T, R1); // 3
        checkGetReverts(T + 1); // 4
        checkGetReverts(T + 8191); // 5
        checkGetReverts(T + 2 ** 64); // 6
        checkGetReverts(0); // 7
        checkGetReverts(abi.encodePacked(uint248(T))); // 8
        checkGetReverts(R1); // 9
        checkSetReverts(hex"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"); // 10
        checkGet(T, R1); // 11

        vm.warp(T + 8191);
        checkSet(R2); // 12
        checkGetReverts(T); // 13
        checkGet(T + 8191, R2); // 14
    }

    // testFuzzMatchesBeaconRoot verifies that the contract accepts and rejects the
    // same timestamps as the EIP-4788 contract, and that it returns the same first
    // 32 bytes.
    function testFuzzMatchesBeaconRoot(bytes32 head, bytes8 tail, uint64 time, uint256 other) public {
        address ref = address(0x4788);
        vm.etch(ref, vm.parseBytes(vm.readFile("bytecode/beacon_root/main.hex")));

        vm.warp(time);
        checkSet(abi.encodePacked(head, tail));
        vm.prank(sysaddr);
        (bool ok,) = ref.call(bytes.concat(head));
        assertTrue(ok);

        uint256[5] memory inputs = [
            uint256(time),
            uint256(time) + buflen,
            uint256(time) + (buflen << 64),
            uint256(entry(tail, time)),
            other
        ];
        for (uint256 i = 0; i < inputs.length; i++) {
            bytes memory input = bytes.concat(bytes32(inputs[i]));
            (bool ret, bytes memory data) = unit.call(input);
            (bool refRet, bytes memory refData) = ref.call(input);
            assertEq(ret, refRet);
            assertEq(data, ret ? abi.encodePacked(refData, tail) : refData);
        }
    }

    // testDeployment verifies that the constructor deploys the runtime code and
    // writes no storage.
    function testDeployment() public {
        bytes memory initcode = vm.parseBytes(vm.readFile("bytecode/shake_beacon_root/ctor.hex"));

        vm.record();
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 32), mload(initcode))
        }
        assertEq(deployed.code, unit.code);
        (, bytes32[] memory writes) = vm.accesses(deployed);
        assertEq(writes.length, 0);
    }
}
