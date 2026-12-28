// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "forge-std/Test.sol";

interface IPQRegistry {
    function getValue(bytes32 key) external view returns (bytes32);
    function setValue(bytes32 key, bytes32 value) external;
    function setAuthority(address authority, bool enabled) external;
}

contract PQRegistryTest is Test {
    address constant SYSTEM = 0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
    bytes32 constant KEY = bytes32(uint256(42));
    bytes32 constant OTHER_KEY = bytes32(uint256(43));
    bytes32 constant PENDING = bytes32(uint256(2));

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

    function entrySlot(bytes32 key) internal pure returns (bytes32) {
        return keccak256(abi.encode(key, uint256(0)));
    }

    function authoritySlot(address writer) internal pure returns (bytes32) {
        return keccak256(abi.encode(writer, uint256(1)));
    }

    function testConstructorInstallsRuntimeAndSystemWriter() public {
        assertEq(address(registry).code, vm.parseBytes(vm.readFile("bytecode/pq_registry/main.hex")));
        assertEq(registry.getValue(KEY), bytes32(0));
        assertEq(vm.load(address(registry), authoritySlot(SYSTEM)), bytes32(uint256(1)));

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
        assertEq(registry.getValue(OTHER_KEY), bytes32(0));
        assertEq(vm.load(address(registry), entrySlot(KEY)), PENDING);
        assertEq(vm.load(address(registry), authoritySlot(address(this))), bytes32(uint256(1)));

        bytes32 occupied = bytes32(uint256(1));
        registry.setValue(KEY, occupied);
        assertEq(registry.getValue(KEY), occupied);

        registry.setValue(KEY, bytes32(0));
        assertEq(registry.getValue(KEY), bytes32(0));
        assertEq(vm.load(address(registry), entrySlot(KEY)), bytes32(0));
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
        registry.setValue(KEY, bytes32(0));
        assertEq(registry.getValue(KEY), PENDING);
    }

    function testSystemCanRevokeAndRestoreItsOwnWriterGrant() public {
        vm.startPrank(SYSTEM);
        registry.setAuthority(SYSTEM, false);
        vm.expectRevert();
        registry.setValue(KEY, PENDING);
        registry.setAuthority(SYSTEM, true);
        registry.setValue(KEY, PENDING);
        vm.stopPrank();
        assertEq(registry.getValue(KEY), PENDING);
    }

    function testRejectsMalformedCalldataAndStaticWrites() public {
        grant(true);
        bytes memory data = abi.encodeCall(IPQRegistry.getValue, (KEY));
        (bool ok,) = address(registry).staticcall(bytes.concat(data, hex"00"));
        assertFalse(ok);

        data = abi.encodeCall(IPQRegistry.setValue, (KEY, PENDING));
        (ok,) = address(registry).call(bytes.concat(data, hex"00"));
        assertFalse(ok);
        (ok,) = address(registry).staticcall(data);
        assertFalse(ok);
        assertEq(registry.getValue(KEY), bytes32(0));

        vm.startPrank(SYSTEM);
        data = abi.encodePacked(IPQRegistry.setAuthority.selector, bytes32(uint256(1) << 160), bytes32(uint256(1)));
        (ok,) = address(registry).call(data);
        assertFalse(ok);
        data = abi.encodePacked(IPQRegistry.setAuthority.selector, bytes32(uint256(uint160(address(this)))), bytes32(uint256(2)));
        (ok,) = address(registry).call(data);
        assertFalse(ok);
        vm.stopPrank();
    }
}
