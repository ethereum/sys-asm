// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "forge-std/Test.sol";
import {IRegistry} from "./Registry.t.sol";

contract IzarDepositTest is Test {
    address constant SYSTEM = 0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
    address constant REGISTRY = address(0x8395);
    address constant VERIFIER = address(bytes20(hex"0435cdb9d078c10dd7bf49838f916c1a260c8483"));
    bytes32 constant VALIDATOR_KEY_DOMAIN = keccak256("PQ validator key occupancy v1");
    bytes32 constant BUILDER_KEY_DOMAIN = keccak256("PQ builder key occupancy v1");
    bytes32 constant PREREGISTRATION_DOMAIN = keccak256("PQ validator preregistration v1");
    bytes32 constant BUILDER_PROOF_DOMAIN = keccak256("PQ builder deposit v1");
    bytes8 constant AMOUNT = hex"00ca9a3b00000000"; // 1 ETH in Gwei, little-endian.

    IRegistry registry = IRegistry(REGISTRY);
    address deposit;
    bytes pubkey = abi.encodePacked(bytes32(uint256(42)), bytes8(uint64(43)));
    bytes proof = new bytes(2264);

    function setUp() public {
        bytes memory initcode = vm.parseBytes(vm.readFile("bytecode/deposit/ctor.hex"));
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 32), mload(initcode))
        }
        deposit = deployed;
        assertGt(deposit.code.length, 0);
        vm.etch(REGISTRY, vm.parseBytes(vm.readFile("bytecode/registry/main.hex")));
        vm.etch(VERIFIER, hex"600060005260206000f3");

        vm.prank(SYSTEM);
        registry.setAuthority(deposit, true);
        vm.prank(SYSTEM);
        (bool ok,) = deposit.call(hex"8000");
        assertTrue(ok);
    }

    function mockProof(bytes32 domain, bytes memory payload) internal {
        bytes32 digest = keccak256(abi.encodePacked(domain, block.chainid, payload));
        vm.mockCall(
            VERIFIER,
            abi.encodeWithSignature("verify(bytes,bytes,bytes)", pubkey, abi.encodePacked(digest, bytes8(0)), proof),
            abi.encode(uint256(1))
        );
    }

    function commitment(bytes32 domain, uint8 tag, bytes memory config) internal pure returns (bytes32) {
        return bytes32(uint256(tag) << 248) | bytes32(uint256(keccak256(abi.encodePacked(domain, config))) >> 8);
    }

    function testMatchingPreregistrationChecksProofAndSkipsWriteAndReceipt() public {
        bytes memory config = abi.encodePacked(pubkey, new bytes(68));
        bytes memory request = abi.encodePacked(hex"0b", config, proof);
        bytes32 key = keccak256(abi.encodePacked(VALIDATOR_KEY_DOMAIN, pubkey));
        mockProof(PREREGISTRATION_DOMAIN, config);
        vm.recordLogs();
        (bool ok,) = deposit.call(request);
        assertTrue(ok);
        assertEq(vm.getRecordedLogs().length, 1);
        assertEq(registry.getValue(key), commitment(VALIDATOR_KEY_DOMAIN, 2, config));

        vm.prank(SYSTEM);
        registry.setAuthority(deposit, false);
        vm.recordLogs();
        (ok,) = deposit.call(request);
        assertTrue(ok);
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(registry.getValue(key), commitment(VALIDATOR_KEY_DOMAIN, 2, config));

        vm.clearMockedCalls();
        (ok,) = deposit.call(request);
        assertFalse(ok);

        vm.prank(SYSTEM);
        registry.setAuthority(deposit, true);
        bytes memory differentConfig = abi.encodePacked(pubkey, new bytes(67), hex"01");
        mockProof(PREREGISTRATION_DOMAIN, differentConfig);
        (ok,) = deposit.call(abi.encodePacked(hex"0b", differentConfig, proof));
        assertFalse(ok);

        vm.deal(address(this), 1 ether);
        (ok,) = deposit.call{value: 1 ether}(abi.encodePacked(hex"0c", config, AMOUNT));
        assertTrue(ok);
        assertEq(registry.getValue(key), commitment(VALIDATOR_KEY_DOMAIN, 1, config));
        mockProof(PREREGISTRATION_DOMAIN, config);
        (ok,) = deposit.call(request);
        assertFalse(ok);
    }

    function testBuilderDepositAndTopUpUseTypedRegistryAndPerBlockCapacity() public {
        bytes memory config = abi.encodePacked(pubkey, address(this));
        bytes memory record = abi.encodePacked(config, AMOUNT);
        bytes memory request = abi.encodePacked(hex"08", record, proof);
        mockProof(BUILDER_PROOF_DOMAIN, config);
        vm.deal(address(this), 2 ether);

        (bool ok,) = deposit.call{value: 1 ether}(request);
        assertFalse(ok);
        mockProof(BUILDER_PROOF_DOMAIN, record);
        uint256 burnBefore = address(0).balance;
        (ok,) = deposit.call{value: 1 ether}(request);
        assertTrue(ok);
        bytes32 key = keccak256(abi.encodePacked(BUILDER_KEY_DOMAIN, pubkey));
        assertEq(registry.getValue(key), commitment(BUILDER_KEY_DOMAIN, 1, config));
        assertEq(capacity(hex"82"), 63);

        vm.roll(block.number + 1);
        assertEq(capacity(hex"82"), 64);
        (ok,) = deposit.call{value: 1 ether}(abi.encodePacked(hex"0a", pubkey, AMOUNT));
        assertTrue(ok);
        assertEq(capacity(hex"82"), 63);
        assertEq(capacity(hex"81"), 64);
        assertEq(address(0).balance - burnBefore, 2 ether);
        assertEq(deposit.balance, 0);
        assertEq(registry.getValue(key), commitment(BUILDER_KEY_DOMAIN, 1, config));

        vm.prank(SYSTEM);
        (ok,) = deposit.call("");
        assertFalse(ok);
    }

    function capacity(bytes memory request) internal view returns (uint256) {
        (bool ok, bytes memory result) = deposit.staticcall(request);
        assertTrue(ok);
        return abi.decode(result, (uint256));
    }
}
