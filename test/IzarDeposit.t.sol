// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IRegistry} from "./Registry.t.sol";

contract IzarDepositTest is Test {
    address constant SYSTEM = 0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
    address constant REGISTRY = address(0x8395);
    address constant VERIFIER = address(bytes20(hex"0435cdb9d078c10dd7bf49838f916c1a260c8483"));
    bytes32 constant VALIDATOR_KEY_DOMAIN = keccak256("PQ validator key occupancy v1");
    bytes32 constant BUILDER_KEY_DOMAIN = keccak256("PQ builder key occupancy v1");
    bytes32 constant PREREGISTRATION_DOMAIN = keccak256("PQ validator preregistration v1");
    bytes32 constant VALIDATOR_PROOF_DOMAIN = keccak256("PQ validator deposit v1");
    bytes32 constant BUILDER_PROOF_DOMAIN = keccak256("PQ builder deposit v1");
    bytes8 constant AMOUNT = hex"00ca9a3b00000000"; // 1 ETH in Gwei, little-endian.

    IRegistry registry = IRegistry(REGISTRY);
    address deposit;
    bytes pubkey = abi.encodePacked(bytes32(uint256(42)), bytes8(uint64(43)));
    bytes proof = new bytes(2264);

    function setUp() public {
        bytes memory initcode = vm.parseBytes(vm.readFile("bytecode/deposit/ctor.hex"));
        deposit = deploy(initcode, 0);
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
        assertReceipt(abi.encodePacked(hex"0b", config));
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
        vm.recordLogs();
        (ok,) = deposit.call{value: 1 ether}(abi.encodePacked(hex"0c", config, AMOUNT));
        assertTrue(ok);
        assertReceipt(abi.encodePacked(hex"07", config, AMOUNT));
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
        vm.recordLogs();
        (ok,) = deposit.call{value: 1 ether}(request);
        assertTrue(ok);
        assertReceipt(abi.encodePacked(hex"08", record));
        bytes32 key = keccak256(abi.encodePacked(BUILDER_KEY_DOMAIN, pubkey));
        assertEq(registry.getValue(key), commitment(BUILDER_KEY_DOMAIN, 1, config));
        assertEq(capacity(hex"82"), 63);

        vm.roll(block.number + 1);
        assertEq(capacity(hex"82"), 64);
        bytes memory topUp = abi.encodePacked(hex"0a", pubkey, AMOUNT);
        vm.recordLogs();
        (ok,) = deposit.call{value: 1 ether}(topUp);
        assertTrue(ok);
        assertReceipt(topUp);
        assertEq(capacity(hex"82"), 63);
        assertEq(capacity(hex"81"), 64);
        assertEq(address(0).balance - burnBefore, 2 ether);
        assertEq(deposit.balance, 0);
        assertEq(registry.getValue(key), commitment(BUILDER_KEY_DOMAIN, 1, config));

        vm.prank(SYSTEM);
        (ok,) = deposit.call("");
        assertFalse(ok);
    }

    function testIneligibleKeysSkipProofVerification() public {
        bytes memory validatorConfig = abi.encodePacked(pubkey, new bytes(68));
        bytes memory builderConfig = abi.encodePacked(pubkey, address(this));
        bytes memory builderRecord = abi.encodePacked(builderConfig, AMOUNT);
        admitKey(VALIDATOR_KEY_DOMAIN, validatorConfig);
        admitKey(BUILDER_KEY_DOMAIN, builderConfig);
        vm.deal(address(this), 1 ether);

        vm.expectCall(VERIFIER, abi.encodeWithSignature("verify(bytes,bytes,bytes)"), 0);
        (bool ok,) = deposit.call(abi.encodePacked(hex"0b", validatorConfig, proof));
        assertFalse(ok);
        (ok,) = deposit.call{value: 1 ether}(abi.encodePacked(hex"08", builderRecord, proof));
        assertFalse(ok);
        assertEq(capacity(hex"82"), 64);
    }

    function testPackedCountsKeepRoleCapacityIndependentAcrossBlocks() public {
        admitKey(VALIDATOR_KEY_DOMAIN, abi.encodePacked(pubkey, new bytes(68)));
        admitKey(BUILDER_KEY_DOMAIN, abi.encodePacked(pubkey, address(this)));
        bytes memory validatorTopUp = abi.encodePacked(hex"09", pubkey, AMOUNT);
        bytes memory builderTopUp = abi.encodePacked(hex"0a", pubkey, AMOUNT);
        vm.deal(address(this), 67 ether);

        for (uint256 i; i < 64; ++i) {
            (bool ok,) = deposit.call{value: 1 ether}(validatorTopUp);
            assertTrue(ok);
        }
        (bool accepted,) = deposit.call{value: 1 ether}(validatorTopUp);
        assertFalse(accepted);
        (accepted,) = deposit.call{value: 1 ether}(builderTopUp);
        assertTrue(accepted);
        assertEq(capacity(hex"81"), 0);
        assertEq(capacity(hex"82"), 63);
        assertEq(uint256(vm.load(deposit, bytes32(uint256(1)))), (block.number << 16) | (1 << 8) | 64);

        vm.roll(block.number + 1);
        assertEq(capacity(hex"81"), 64);
        assertEq(capacity(hex"82"), 64);
        (accepted,) = deposit.call{value: 1 ether}(validatorTopUp);
        assertTrue(accepted);
        assertEq(uint256(vm.load(deposit, bytes32(uint256(1)))), (block.number << 16) | 1);
    }

    function testValidatorFundingMethodsShareCapacityAndEmitReceipts() public {
        bytes memory config = abi.encodePacked(pubkey, new bytes(68));
        bytes memory record = abi.encodePacked(config, AMOUNT);
        mockProof(VALIDATOR_PROOF_DOMAIN, record);
        vm.deal(address(this), 65 ether);
        vm.recordLogs();
        assertCall(abi.encodePacked(hex"07", record, proof), 1 ether, true);
        assertReceipt(abi.encodePacked(hex"07", record));
        assertEq(
            registry.getValue(keccak256(abi.encodePacked(VALIDATOR_KEY_DOMAIN, pubkey))),
            commitment(VALIDATOR_KEY_DOMAIN, 1, config)
        );
        assertCall(abi.encodePacked(hex"0a", pubkey, AMOUNT), 1 ether, false);

        pubkey = abi.encodePacked(bytes32(uint256(44)), bytes8(uint64(45)));
        config = abi.encodePacked(pubkey, new bytes(68));
        mockProof(PREREGISTRATION_DOMAIN, config);
        assertCall(abi.encodePacked(hex"0b", config, proof), 0, true);
        assertEq(capacity(hex"81"), 63);
        assertCall(abi.encodePacked(hex"0c", config, AMOUNT), 1 ether, true);

        bytes memory topUp = abi.encodePacked(hex"09", pubkey, AMOUNT);
        vm.recordLogs();
        assertCall(topUp, 1 ether, true);
        assertReceipt(topUp);
        for (uint256 i; i < 61; ++i) {
            assertCall(topUp, 1 ether, true);
        }
        assertCall(topUp, 1 ether, false);
        assertEq(capacity(hex"81"), 0);
        assertEq(capacity(hex"82"), 64);
    }

    function testPaymentBoundaries() public {
        admitKey(BUILDER_KEY_DOMAIN, abi.encodePacked(pubkey, address(this)));
        bytes memory prefix = abi.encodePacked(hex"0a", pubkey);
        uint64 upperHalfAmount = 0x0102030405060708;
        uint256 weiAmount = uint256(upperHalfAmount) * 1 gwei;
        uint256 maxWei = uint256(type(uint64).max) * 1 gwei;
        vm.deal(address(this), weiAmount + maxWei);
        bytes memory request = abi.encodePacked(prefix, amountLE(upperHalfAmount));

        assertCall(abi.encodePacked(prefix, amountLE(999999999)), 999999999 gwei, false);
        assertCall(request, weiAmount - 1, false);
        assertCall(request, weiAmount + 1, false);
        assertEq(capacity(hex"82"), 64);
        assertCall(request, weiAmount, true);
        assertCall(abi.encodePacked(prefix, amountLE(type(uint64).max)), maxWei, true);
        assertEq(capacity(hex"82"), 62);
    }

    function testAdmissionAndConstructor() public {
        bytes memory initcode = vm.parseBytes(vm.readFile("bytecode/deposit/ctor.hex"));
        address freshDeposit = deploy(initcode, 0);
        assertEq(freshDeposit.code, vm.parseBytes(vm.readFile("bytecode/deposit/main.hex")));
        vm.deal(address(this), 2 ether);
        assertEq(deploy(initcode, 1), address(0));

        admitKey(BUILDER_KEY_DOMAIN, abi.encodePacked(pubkey, address(this)));
        bytes memory topUp = abi.encodePacked(hex"0a", pubkey, AMOUNT);
        address openDeposit = deposit;
        deposit = freshDeposit;
        assertEq(capacity(hex"81"), 0);
        assertEq(capacity(hex"82"), 0);
        assertCall(topUp, 1 ether, false);
        deposit = openDeposit;

        assertCall(hex"8001", 0, false);
        vm.prank(SYSTEM);
        assertCall(hex"8002", 0, false);
        assertCall(topUp, 1 ether, true);
        vm.prank(SYSTEM);
        assertCall(hex"8001", 0, true);
        assertEq(capacity(hex"82"), 0);
        assertCall(topUp, 1 ether, false);
        vm.prank(SYSTEM);
        assertCall(hex"8000", 0, true);
        assertEq(capacity(hex"82"), 63);
    }

    function testMalformedVerifierAndRegistryResponses() public {
        bytes memory config = abi.encodePacked(pubkey, address(this));
        bytes memory record = abi.encodePacked(config, AMOUNT);
        bytes memory request = abi.encodePacked(hex"08", record, proof);
        bytes32 key = keccak256(abi.encodePacked(BUILDER_KEY_DOMAIN, pubkey));
        vm.deal(address(this), 1 ether);

        vm.mockCall(VERIFIER, abi.encodeWithSignature("verify(bytes,bytes,bytes)"), hex"01");
        assertCall(request, 1 ether, false);
        vm.clearMockedCalls();
        mockProof(BUILDER_PROOF_DOMAIN, record);

        vm.mockCall(REGISTRY, abi.encodeCall(IRegistry.getValue, (key)), hex"00");
        assertCall(request, 1 ether, false);
        vm.clearMockedCalls();
        mockProof(BUILDER_PROOF_DOMAIN, record);
        vm.mockCall(
            REGISTRY, abi.encodeCall(IRegistry.setValue, (key, commitment(BUILDER_KEY_DOMAIN, 1, config))), hex"01"
        );
        assertCall(request, 1 ether, false);
        assertEq(registry.getValue(key), bytes32(0));

        vm.clearMockedCalls();
        mockProof(BUILDER_PROOF_DOMAIN, record);
        vm.mockCall(REGISTRY, abi.encodeCall(IRegistry.getValue, (key)), abi.encode(bytes32(0)));
        vm.etch(REGISTRY, "");
        assertCall(request, 1 ether, false);
        assertEq(capacity(hex"82"), 64);
    }

    function testDirectValidatorDepositWithVendoredVerifier() public {
        vm.chainId(31337);
        vm.etch(VERIFIER, vm.parseBytes(vm.readFile("bytecode/lean-xmss/leanxmss.hex")));
        vm.deal(address(this), 1 ether);

        // Generated with the vendored revision's evm/xmss.py, seed bytes 0 through 31,
        // and leaf 0x04030201. The validator configuration after the key is all zero.
        bytes memory key = hex"975d0864cb811e08a259b4cfd2b29f3f404944b34b5e43b9b9431d1e3897c1a404da710cc6f4a063";
        bytes memory signature = hex"04030201bfd750b1bf4f9aebe4a83a62a9be5e3d86b799bc3cc5b7380a9500e45a76491d59a9c4f771332c8a2e36974e3ea071ad8934b4448235f9aa0360a9f45287dacb479026174d27bcf9a52bbbe7"
            hex"ff22e16a0b21b9982853d1da07475d4433bff73ff4cfad2200d0b27669a60be1619be7dbf27c62d2a0537f12f67e8dddc752b8d33e47e234ff01f64c9e66fbe5325a7eb56c522bd1b2c07bd12665b441"
            hex"431f735c9f34944d973cb3c2038572c6b89b52cb7f07ccd211c4bd4101950b31c13ea32e9d799bc0b8bdf7e7809734428a8520147af22759f13f28689170be3b9c94ea6d92c7216d08a37ff209c9efb2"
            hex"0fbc89ad9653b51a3082814c81276ca46831ea19b285387055464fde5ef4198c641988d3b4ff4fecdb1a1ade49dd5d335734654f1a9d0213792b0b87d6f29845ff6e29b6b7495e584dafad54d88f07b6"
            hex"81ed957048f75621d3071448bf09efe5c3d807dd40444a29137711d1b9dad53c9f4a45bac8bbba71934786b85105ba8146db5a3de020ab4c6f9fc7b3caf7ab3ca1e1d39710e7e7feb1061b75ce55c70e"
            hex"9ba4eb35ec6899da13b0f9edd6429c8a756f2a7ca516cb74fda0de6f39c435553ac991d0ad16dc81ff270b1a35bded0f51b7d094e73faaba95361b112735b5d8539346f897cc1d77d7ce32b13c752ffc"
            hex"ac26e0dbe9e4ff330319ba7209bedd94b21dc1aaae6f8da7343f74c34b423847d1b3389b6bd3fbca72ad5121510738278706a2479ac6e05856e5b95ccff62fd1eb5660fc314bb03c017486dc5d98f12e"
            hex"aa59e4ae2e206c734e803a5559cccd40d7509e7eef0e9a431ff1665947f2637dbfcf44ae1f7c6fe7791e1fcd99ee6f7cb9b340af10c64c19574f2e09b01b508eb60eee7c9d851ac22dfc63268f57cc2a"
            hex"7fb634d547e3cf2aebd69906607fc6a918689a3c78a7967ad897dc550680cbc8a1b1565c48e575b40a280314ffcc6b092db4ac4d20eb76a1ba9d9da875af93d69e253034e09ea48ba0e09b2a590381c3"
            hex"0aa9325a5d766f3f435b121a9996405fc87d7d01ab59736377ef65502e9a359d49c886570f072cc17712fd30d7f55ca7d2c2be4de45dd13df7d5665e8367e3b4fa1b2f7ae5bcda8c104b4329057ad877"
            hex"1339255d070731bf5d44ee7b566eb9bb30c91a76468235835b1931130d84fafe78e8755472a009ad46ccc89333855d32b2b59722e4ba1fee8a92ed9af31cdf62fe0cd8d8aaf4311bb806ac728afa6a5b"
            hex"3309be1686fb3248c4de4cf9b970f24bce523987615474d7b6415a5e3a87051c746ef3533dbaee5c4341f795f31f559f9df4c5e058258ca938117fd8535c734f23100bf255d52602e22b3d141063c928"
            hex"df06da6fdda47edd3f70a3afc092b2ed8bedae30b4b91e0f5b0ffa406ebe1229c0559a997fbab1bf0fc8af2bf60120228017a42bc02e0ef324abc152538884de31acba37f288b1467ccf20b4b6887111"
            hex"c377db5823fb7cf2ad6228a098ed6021b429f3cc1af5db4973bf82782d6f9b02e6cebcb69151ea9cd152db654558e7c9b6e97d96cc8caa6e5a44412edb7171aeef9b46df21581b026a754bfd0d86fb16"
            hex"45a897f9087471957aab2df9d81b51c45bfc7504d7a59300bafd5825e3fd0c1ce9c0a55076f5125217364b2e8dc4ae692200788e3b826b4162d11c5006220a1c8c58058b6b7bdd0f420448202782fbcd"
            hex"a975890700acf50dae7957012a3d59c1f4844195802d06d0976aa47a28805d85822579a5181678d2647fbaf3317882cccc7a509b6a62d8bf217fa40cba8661f67f52cc3c4a265266229509a267d8258a"
            hex"5abdcb23db0b17b5b72592d73198c0841e220703f3c488f3524008df9e1235fa5e0081a71ce094a0a6446851957e0097893099befef62a1921f40a65b6929720df439f33173dd28e30f7d417ebbed75d"
            hex"3b9550be338935cadc45af6e3dea366d590259f69aa906c7ddc105ce7c78c2507a26e556d5147c8b4b50f92c94b793cc43cefbff48baa5ac0740b2d4da21edf57e1adb402468cf483c0d835077c95ece"
            hex"28120174c795b7fe0d60f4536efa4443aaafc38064e2b197a1aebfa95add8ba3b93b750bf3dd10bafe6650384b895434e2a6e7be88ca50750fff6f4d7e6f57cf9b214014d8ad5d1e80f813018f2871eb"
            hex"de82f4a96af7e7da52f24002b8eb22b34aa569d460c79102721a0fa7efbbee346bbd52cb9799013c92bdaf302433ebbc806d7705026f79ccec4affc80a0e3a1d20df207aebd558702cc92fea6acb952d"
            hex"dfae3c9b73ba1cf2e8f04d9f8e73671e323f5f3790792bc0582a0e201df256f9495f04c7314b64ed5b6389f63265965a87a8479155954be7e1df7057e168adc4701f1e49ff97600d05f6bf5d40c552af"
            hex"1faa6015422add36d0e87dd99378cd736d7a84e2a67a22f2be1250df4ddc2b782d9cea6ffeeb90db81316d2dbc932c7f7f0bbdb5fa8e7f7d79a970423f0cd0b442dd9efe646ae2fa9f25548d5377a1cc"
            hex"a69f7638fa592e20aee449789191075f8c60106a4fd25133149fb5dbc7cc97c0e4e3b3bafc1226a6f8a1619a1dad4275662d810427980e3a0e130250ddc31e83e82f01b4bdb151771a40645c94fd8b03"
            hex"666c385a34c229612a7d4bd80bb002340f6c3ce8c78f83545e77f08796c04e7263d8584a4bb7bf3a47e1e5222af757202977d0774959f609d0f3257fc153e536c8223c03ed8b705c4167af1f9811c611"
            hex"e1d277e0d300ddebe5e29863fe44639a62e980d5e257c4d4934b15799214273368233e217d5793b8b9a9d40a0382d03365bab25d1dbd64428681e2e863ec53f82957dc7d35b027db88ec71fecda875c4"
            hex"f59d6383872b68cf1d0d5cf0aa32edf01e153c879418d18df5c44e9ab0514dbb08c045c097f6bd963a48e5871e6325b3109ce020092a1332326a3a4c33e34fa6be23872d062ded0c8c06cb79a02d8a2a"
            hex"1084774c944c2f00ff65e1b8170a41a83b871614090e0a30f90573ccf10c89a966d4f52b766d731273f96d01ca129d4ac089332c8e0142472edc6e3e78253e0acdb45b0e89097b272453aecc679a756a"
            hex"80c43b3f5bd44b2ca446d7e709b8ad7ae63a20e240714f40816e1e951bab3b756ac77ae57c273cd7b622ca6ab68f8fa982bf87bd3ae9910cdf8b02bcbed1e63ffdb16111a8c3581ddd4ab3f9dad450da"
            hex"f9f5a9ae2eb5a2348b9f78d58fd57cc3471b201148f66114";
        bytes memory record = abi.encodePacked(key, new bytes(68), AMOUNT);
        bytes memory request = abi.encodePacked(hex"07", record, signature);

        vm.chainId(31338);
        assertCall(request, 1 ether, false);
        vm.chainId(31337);
        vm.recordLogs();
        assertCall(request, 1 ether, true);
        assertReceipt(abi.encodePacked(hex"07", record));
    }

    function deploy(bytes memory initcode, uint256 value) internal returns (address deployed) {
        assembly {
            deployed := create(value, add(initcode, 32), mload(initcode))
        }
    }

    function assertCall(bytes memory data, uint256 value, bool expected) internal {
        (bool ok, bytes memory result) = deposit.call{value: value}(data);
        assertEq(ok, expected);
        assertEq(result.length, 0);
    }

    function assertReceipt(bytes memory expected) internal view {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 receipts;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != deposit) continue;
            assertEq(logs[i].topics.length, 0);
            assertEq(logs[i].data, expected);
            ++receipts;
        }
        assertEq(receipts, 1);
    }

    function amountLE(uint64 amount) internal pure returns (bytes8 result) {
        uint64 reversed;
        for (uint256 i; i < 8; ++i) {
            reversed = (reversed << 8) | (amount & 0xff);
            amount >>= 8;
        }
        return bytes8(reversed);
    }

    function admitKey(bytes32 domain, bytes memory config) internal {
        vm.prank(SYSTEM);
        registry.setAuthority(address(this), true);
        registry.setValue(keccak256(abi.encodePacked(domain, pubkey)), commitment(domain, 1, config));
    }

    function capacity(bytes memory request) internal view returns (uint256) {
        (bool ok, bytes memory result) = deposit.staticcall(request);
        assertTrue(ok);
        return abi.decode(result, (uint256));
    }
}
