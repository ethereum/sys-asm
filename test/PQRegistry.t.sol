// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "forge-std/Test.sol";

interface IPQRegistry {
    function getValue(bytes calldata key) external view returns (bytes memory);
    function setValue(bytes calldata key, bytes calldata value) external;
    function setAuthority(address authority, bool enabled) external;
}

contract PQRegistryTest is Test {
    address constant SYSTEM = 0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
    bytes constant KEY = hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627";
    bytes constant OTHER_KEY = hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252628";
    bytes constant PENDING = hex"28292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f";

    IPQRegistry registry;
    bytes initcode;

    function setUp() public {
        initcode = vm.parseBytes(vm.readFile("bytecode/pq_registry/ctor.hex"));
        registry = IPQRegistry(deploy(initcode, 0));
        assertTrue(address(registry) != address(0));
    }

    function deploy(bytes memory code, uint256 value) internal returns (address deployed) {
        assembly {
            deployed := create(value, add(code, 0x20), mload(code))
        }
    }

    function grant(bool enabled) internal {
        vm.prank(SYSTEM);
        registry.setAuthority(address(this), enabled);
    }

    function entrySlot(bytes memory key) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(keccak256("PQ validator registry entry"), key))) & ~uint256(3);
    }

    function authoritySlot(address writer) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(keccak256("PQ validator registry authority"), writer))) | 3;
    }

    function testConstructorInstallsRuntimeAndSystemWriter() public {
        assertEq(address(registry).code, vm.parseBytes(vm.readFile("bytecode/pq_registry/main.hex")));
        assertEq(registry.getValue(KEY), new bytes(40));
        uint256 slot = authoritySlot(SYSTEM);
        assertEq(slot % 4, 3);
        assertEq(vm.load(address(registry), bytes32(slot)), bytes32(uint256(uint160(SYSTEM))));

        vm.prank(SYSTEM);
        registry.setValue(KEY, PENDING);
        assertEq(registry.getValue(KEY), PENDING);
    }

    function testConstructorRejectsValue() public {
        vm.deal(address(this), 1);
        assertEq(deploy(initcode, 1), address(0));
    }

    function testSetReplaceAndClear() public {
        grant(true);
        registry.setValue(KEY, PENDING);
        assertEq(registry.getValue(KEY), PENDING);
        assertEq(registry.getValue(OTHER_KEY), new bytes(40));
        uint256 slot = entrySlot(KEY);
        assertEq(slot % 4, 0);
        assertEq(vm.load(address(registry), bytes32(slot)), bytes32(KEY));

        bytes memory occupied = abi.encodePacked(bytes32(0), bytes8(uint64(1)));
        registry.setValue(KEY, occupied);
        assertEq(registry.getValue(KEY), occupied);

        registry.setValue(KEY, new bytes(40));
        assertEq(registry.getValue(KEY), new bytes(40));
        for (uint256 i = 0; i < 3; i++) {
            assertEq(vm.load(address(registry), bytes32(slot + i)), bytes32(0));
        }
    }

    function testOnlySystemCanManageWriters() public {
        vm.expectRevert();
        registry.setAuthority(address(this), true);
        vm.expectRevert();
        registry.setValue(KEY, PENDING);

        grant(true);
        registry.setValue(KEY, PENDING);
        grant(false);
        vm.expectRevert();
        registry.setValue(KEY, new bytes(40));
        assertEq(registry.getValue(KEY), PENDING);
    }

    function testRejectsMalformedCalldataAndStaticWrites() public {
        grant(true);
        vm.expectRevert();
        registry.getValue(new bytes(39));
        vm.expectRevert();
        registry.setValue(KEY, new bytes(41));

        bytes memory data = abi.encodeCall(IPQRegistry.getValue, (KEY));
        (bool ok,) = address(registry).staticcall(bytes.concat(data, hex"00"));
        assertFalse(ok);
        data[data.length - 1] = bytes1(uint8(1));
        (ok,) = address(registry).staticcall(data);
        assertFalse(ok);

        data = abi.encodeCall(IPQRegistry.setValue, (KEY, PENDING));
        (ok,) = address(registry).staticcall(data);
        assertFalse(ok);
        assertEq(registry.getValue(KEY), new bytes(40));
    }

    function testFullKeyConflictRejectsReadAndClear() public {
        grant(true);
        uint256 slot = entrySlot(KEY);
        bytes memory record = bytes.concat(OTHER_KEY, PENDING, new bytes(16));
        for (uint256 i = 0; i < 3; i++) {
            bytes32 word;
            assembly {
                word := mload(add(add(record, 0x20), mul(i, 0x20)))
            }
            vm.store(address(registry), bytes32(slot + i), word);
        }
        bytes32 lastWord = vm.load(address(registry), bytes32(slot + 2));

        vm.expectRevert();
        registry.getValue(KEY);
        vm.expectRevert();
        registry.setValue(KEY, new bytes(40));
        assertEq(vm.load(address(registry), bytes32(slot + 2)), lastWord);
    }
}
