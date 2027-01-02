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
        useVendoredVerifier();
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

    function testDirectBuilderDepositWithVendoredVerifier() public {
        useVendoredVerifier();
        vm.deal(address(this), 2 ether);

        // Vendored evm/xmss.py, seed bytes 0 through 31, leaf 0x04030202.
        bytes memory key = hex"174c8616e631dcffc682511f1407d848d15bffbe52b24524a1f0ccec4ccbf77365f4f0b1f6107368";
        bytes memory signature = hex"04030202fe6aa91459c407b6a54cb155f9fb0874cf1af72c7db2fb31467c33c44f366650ea2327c0ee543a20ecc6243b65e7c907f1f6ded983b63f724f084fb2f261b55d8d7c3db509c05ed69b8181df"
            hex"2ed7df73a790a416f065effbc7410ac33cdf3a545ef0f59f719db4cd968bc83aba699519079d0a3f335f1ba5b5298b3519a3bf0711a8a3f3b38e2fa10ea6c8f7c03e8acf5b62956a12baf27a88af8163"
            hex"556a0d0efbb89497045093cfe6f84284558da46b04c5c1e9dcbfd280e4b9e54f96f8e3e7498b26dd5949dcb99d13ef5cc85f7ad865ec215e47f7b02492a02adf60fcbdcd0d0570ea19d3f57ec1dc589e"
            hex"b1f274a0f4c652ce2a270da02bebd068a54bad5c1b2c8d84b1e41a5fad5eae7a2b0bbc62cb19e54e9a4e4892dc7d2609ebbaa3b1b0fea5e01ace2d4fc36b1ce19596822999663fa709350c30f43fe923"
            hex"866bfb8c4e43c5e0474b8d8623ba00ebc2bb6a13320b06ad6ee53e0f002597f6c3ae1a47a8eb4c4e7501ec7e038d8e7d7d1861dba8711d4737119296125c03b0081bba5abdaf082c62513ab66843e0b2"
            hex"d7fdf3dea14b5a8f51115f0fd14ffdc0fe17187b925abfabe1fee67107c7a17335f3fa67c8e72b738e9dfd6915eadd3b8a46e4a698cf4e96a35641942bf45f45c2ca9bd5f08e38bc2c61d0ce7c9a5e80"
            hex"90faa36725323f80301f49fe4e7067ebe1dc34b45eb0d9b38a79946e87d84acd48ad64cddf896e7ac504fab1255e1ad775161283cd72c16cbe593924ef665960abcf4e26f24160e330f43cc63bc1ae38"
            hex"affb51a6e704a2521ba9d7655fbf8ae67426b3001a2ac4f8a4efcbf6fbf8a778890709552ec149636919f87de4593c85c6cbaacfba1fb4f93c41bc74adcef9d806f62660780b7fb6c24d4ceafc38b46e"
            hex"1c3efc395acfd4b31eb8d2f5dac9124a71096f39d9faf3ecfd59e0af7f142fa0e3b833c0102f41941560c39f4fa1d640a06050d1f2e07046d3ce3544ca6c9e32a0bcd5c06aceb2c6566eaf6b03dc63f1"
            hex"ca44ebca05a65991ab52be6b718531caa0529976a6dd948f901acb2a3a7b756ae009af94204489759e9de498c65eeaf3988b3bb427a5af7dd5b3530482d49e5d2f1cba5bde58badaafeedf0f0e02fffd"
            hex"23742df30755b2e51fd5a2e07f014f95b259fff8d36fe302ee9025f466357215dbfd495c29d37eb7c130f2e20b4b60d316fe4291dfaaceda2a7dc758d04e45a117fd5f25e0af9f379f44a0fcb6341d2e"
            hex"585c1c9b1f646541b376d3b19fb7792d0a62d6420de9f3979153cb990d0df5ee9cf58c4f6a7cc91ab0d9ef26061c545b8b5cc6c45e386624d9822d13720a6b7cbb8a4a6c8bddf9dacdff82635fac09a4"
            hex"37fd7d727946d71d309e7c64163364b7520d9bedab515007612392cc7932e8b877b9da5d0a09dd8c19b947a22a1789d19bafa05467c52bca64362f9665f8a0ceddad735239160ef622491f1600b6ea5a"
            hex"3f8f5025dde7174f01500efcd202b6b7b21d37e16ac5eba4d73bd457117eeb168e5c78d61f1cef55d991541ca56ad0dabdfbb7a123c813d1c512695043ad83dbe8b784619335399a140221444d40d51e"
            hex"778e3978ec3cb7a257b0a9b89accc388313228c8bebe8159725128c03339921d9939bfd59150af4828ebfb6cada0b3c9fe08d0c3891f158d0852f60e0252816e871144258e3dcab6a8364cc4cd72a027"
            hex"880f99f285012573bbcacc820288f589596632e183083ea7e37531e10edc6f053f216196ed08a7ba4f0164ce01531411d72e66581ea81ebff268d807640a3160bc94798cd6d7631ecbb52f2d8cc98b9a"
            hex"93c114a6d8c269f4ed0bc1ee4f809ece35dd9b29c788c9aa415930d0b72d04ba132da87cbf1d69514df9372014da2396a5ccfd84a25d933019e8353c1f9fdb7b15cbade5cc2fefc8f161e889cd5cb19b"
            hex"b066341e705fd725e4b2b54dc58d92ed8e5b1c1ac8e083127c495ad68806027f6361c3c41d38cc85f395f099c7b9d99088c71eda5a589992f264d0c5d7792b0f9d98049ebf2d63ad090343d9023afc03"
            hex"3cae4da6232d3c7567d1a741997eb2d3a43d511a69084677dfd37d956ae2dbdac01c0b721fe56996cea4df07fb321ba25852a4a969c72f212a0918d3068a90618e21d0b5aecb389b10fa15ad7ca999aa"
            hex"c48d08586514d5a7c8fb6344668aeabc061c49bd228cbc51c5cc79cb47e6463911c9434c52ec864e7f3ad85266953c671e38b4bcd7bec96ea6d7a45f55499c2fb66267a219ad18c3f59d540e9e031edb"
            hex"b5583e9c2cb47af031a1371d46e15b8a1c663162c1c7afeee50f2b633412bd0d197d86ff3373636de835b4bd3cbfe7f1f94d115d1e5f2f6e4ade8fda6a0937b17df3eb8be13317adcb7f3acfe6776991"
            hex"e6251be67c0271a9c900efc3183fe0bcd4e1e1bf28d7b77a55e02c901076846b6b65219a99ae6acd7f4778262eebbe36a20cc9be183b6cdbd7837894eaf2186bf9ff8621bcea112de3c7d64f5f64bcb1"
            hex"3c9a6512bf327db553534f9a9a78e832b7eda45ad71c8a68f3d5cce99daf1bb72ae6e96cdb0e19199946924aa9ef1c583d03ce211a77c5d7ae02fdb5cedb4c7ae2eebf55ca17ea7bd66bf04430d758b5"
            hex"28c3959d818e6a3aff2155d33cf7303d28c3a703f7fdf4203462ad09e6dc2f97348d810892efacdfe414e06ab2589f35faeeb47fee8cf0417680f1b5a96112827a19d18c401927e3d656393802d483df"
            hex"a5092a6b85109ef12ba84e41b33e750d938414eacafe117e14d7c84cb4613c3612d3e6ee38054351ac2fe230e4b93dc41ab4fcb74282b54b2b1cca58c512d69733d07b72f86f7c2c314bc01327808686"
            hex"cf4ea480acf16dcb5a87b25ab48b1ff3ebf8ec1762f8d9f96936958b21452daec7c02812f2052532cd0b2766398e3fe5109ff2387f11382c6d431aedb7337e4374e138e8f286c6b531cb1a30f94f399e"
            hex"3ad41edfe5116c8c77c035c78d5cdfe1637136afb0f379efba70fa8ffd45700c6d3ba088126977f695a425a91316e6f27ffba49e45f17061b6321f467b87f8f41384cf8f40d036f32019bf842c117f2b"
            hex"e6029a0c9cebf99e2c6245fcd0173727a3bc081d18cb7de4efe30da0d976a0dc31e62513a20b12484c453f6f5b08b6a2d6c84f74f58a4450c808c0a53a16e988fe99f8a4afeb4dba50ce4178a01bad53"
            hex"75f8a9275bc727535201f381aaf33fdb1963e86ac7b520d4";
        bytes memory configuration = abi.encodePacked(key, address(0x1234));
        bytes memory record = abi.encodePacked(configuration, AMOUNT);

        bytes8 twoEther = amountLE(2_000_000_000);
        assertCall(abi.encodePacked(hex"08", configuration, twoEther, signature), 2 ether, false);
        vm.recordLogs();
        assertCall(abi.encodePacked(hex"08", record, signature), 1 ether, true);
        assertReceipt(abi.encodePacked(hex"08", record));
    }

    function testValidatorPreregistrationWithVendoredVerifier() public {
        useVendoredVerifier();

        // Vendored evm/xmss.py, seed bytes 0 through 31, leaf 0x04030203.
        bytes memory key = hex"2f0efe9b7adff2c5354d776f0139c48e38909606959d5dfd880cc41b1223a520b979265a81def5c4";
        bytes memory signature = hex"040302039213cbdfc68ca8aac61380ef1cc274b70bd77952664ef80f946622b63d88ecb3bbc724f5052633c94f62eaa2ca2e0edd45679d66393f972e34e66438b5b8860e6b906e7c7182e97ada7b612d"
            hex"1e824e4b92c542ce6fcde08a8e4a0cecad9f3c46ceffb9274b0d431d1045f77bb2114f4881210c7ac30a3d5eeb7d4c45f744340257551e0c5beeb85f060b77c0f86d8506b66190a6929eec21d2b418c0"
            hex"3e58d2f8df1f2fe55ad61625bcb89d42fa1159cd8afbef1a7069dc018af731e347a0940840a85875b02125937f76b736b0aeb55f2bcfaea4c1fe080109db3a7ed2a76323b6881f3bb640df709a493a50"
            hex"67fef28b36c5e295b38305ea34701f0d3dcb9592f544c0daceaaedec0da7015c6b2ad29def36a1881ebd8dab585039fb9dad18438374118d544e709dcdf2bbde7603123219a65b5cd5b76c2a94281378"
            hex"697ec6fb913bfceaed190ad528d26a7ab0930b34de50c0beb7123fbc4f3a79bae6cda4308a91a90a597eca808afbd794575e39efc5c21cee03f0f0527356d841931e231657fafa0e5eb130983960c850"
            hex"0c33ee5d09b21f393000528dbf6b112a8f38f35cc2c15efaeefe18096d675f2edcf0cd661ab004a7cccc790f00f71ee606893c119c7c7a0a42e000f1c640c9fa1627665db50fec15836fef23c560df37"
            hex"6bbc2db324a6819dcbf863a6d601f4fb1a0d3eda527f5ecb564f8311f611a9121541d6ebec7801d2fbfdb3b8e567d28df1fdedf615aaa714f7fd99b2b3062ec0992f7b7aee0b4ad28977761bd2fc3700"
            hex"40df52913c3293cc1a54ff1b21197b0e48194b63c3c1b57dfbc3b85d794f3d381301dda63e44ba03b1e52c06758b12fbde7bcec5c94d9c6108755574fbd2634e057ac0ec83644728c2b657108214a3bd"
            hex"559319e3576b6c795d10d814bb71752ccab79cea9895129f93e3faac1b0d20d0bc6e86c2c672191f307e4ab4d561735d8539513f7fcf8a18969d79d6d651dcbe022ef21997714b45e39051aa02e05821"
            hex"2e22c19ff115ec6edb194af50099b340b1fc4f2886a469c202b7e17b7c7bc621e14efa12fa237939f97492302747b31aadb6d986e6b47fe6f04d5f4dcc048aa3a7b9da9f4027c0c8c20977994a006a61"
            hex"62e324e9beb811ee1e91c7bf3780635d2f69291a43844bb3fabb4929048fcc168f4fb69c99f1327e941094148e0fb9ff0a39f6d2cd45a339f3e5622d61fdeb60759d68c116a5ac2a07b7b86db25ef98c"
            hex"d27b64d3db47d06bd37ccf939d7d432fe5fb4ba29203a9d0e5ae894ed8e4dd1bdad8339760621f6462333832555be8da699bdb8ec4ddaa53d5a8ac22d5280a3e35599af54a9dcd736305310bd64bc975"
            hex"1b72d360061671bfdde85c3c8f43841e07b60127367905f451e9f2b6a31d3cf3809d2dbebd62644295677e37629eb0e19b90ccb50f224a2e84e31afb8d356edb4c6590932202bf43e8accaaa43a1925a"
            hex"a86834dcdbbf8c26523d4c1eb5d7a738971ee0ff9f62bd5bbd9c716679ceff0311f7406a4739e379f722a776003f4096f3d611e05e047c6b8610a34634818a89b72e86188a67cada608fc5140a9e467d"
            hex"2e96db3ffca1e438f9996cafe9ca935d5f73f9f445f31aabc0da3770387ade4ae29cded8882086eb7cf5f13189bd274aaa1d88ff312bc4f4c24ea4e507a36fc7fc5398b0eb24c726cb3ac5ea41ae1130"
            hex"210e737815e7450f37cec986b673b5e1e69521168af002e1383fffead51104d404fc07de01a745d16691ab3f4b8f71260a547959f92674f3196472afcb245c80919bdb715c338db071fca7a210fc2982"
            hex"5d5d62e9b04497519ca345afd3fee18a37c26b8a12892d4c1602f58b9afb409397c7a373b48b5042cdaefdee27e98875488b0a0ee8db0f56628f44056c40d7abf4e338ad810a091ce006532c10dee646"
            hex"2572f6eb6f0efe8f509a876dc0f9c91adf28cc24916b84756086706a25c98c89338bf4c74ba303a5a8e121b96127d4141f37576952a14536743e65f56f395a0ac137d4fb4d5b565d99f2962140074f88"
            hex"a1d8ded8cabc648fc61b37b58f9d6a1679f235795a1634bcefada064a9afa74e674a40d49cf828d825295c9165a09776a0fc195776b2512660d894b76a115bc046d5925dadada62fdc9cb7ddf7a8c927"
            hex"f5b92bbde3a609dd530528c04bea9118baba5547185d55185663ba218d63b6bdbabce1bf8c24ff1df01ad761ce9dcd90a215b1aa6b16a9b568eebc9502855a0ee0f9fbf0d710b46adea69c8c24610941"
            hex"38b40e326d02c5f3e4ce6cbe829432ed567b21414a3528265d89d07641e11eb82f4fa66ddf30604808d32f50741c3a9185ac9e43d61224bd871f2521c14cb3b44daf1bae97a753e530c7960a5bbc12cb"
            hex"9333e7f1152fc36cf513b4f246f692c031274827a9c2afc11275e00ce60237eaeb297a2e2b874a83d40225b6a5de7edfa8bafbded395ba64a229fab79378395b231a4e09b9187228ed354f66f600abe7"
            hex"ef2f6ff2cb096152a0997565bef2fdaa23d448ef05c65c92d44fe169a62593e87ab660b7c73c3d602f10e5dbf876ac6b01165207fe1c3fbdafbee5767491d2fdcface96e44fa04d479b0ad73647f503d"
            hex"d28e2dd36c80303598a74e3769f2f17b6c5699bdc160e9e1aae2024fda51ad8ed148c4c8892b6dd7b431ced3ec010f6c433ee296e79a63e1a79e629295e30aaf9767b4fab744f9de269a7e0b6c9e3145"
            hex"89210496bcad346d75c8a8fa8618589d16be51e79d69dfc1d071daf605c3d3be5e1bf7433ba7bc756e2ae370a58028cce875b65a5f66dc4a622cd75e82b455fbcca74acb8143275ffc67d93c7a748c3e"
            hex"5363656d099b7c04e7acdb6d1be6db4b9a4fdae91028a7fdcc00c4375ea8b8554f226df0c05ea4c0e2b8233ff3b4896cfef19eced73300a675b81a8432d9bfe7055913e4b53864bc5b02aba90ed6af0b"
            hex"576e3a24daf0367fbfe24e35cc41ea128ea433b1fbc954a696fa18eae04f7b5794a6606ea7b8f08797b5a34f483f270c7aea840ac946284758f36d7dde72afd2279a778a2e05ec670eeb95c6a338688e"
            hex"607d666ed0f978c2524cb38f4ed3c6b52db4c3074aba6e16f06b577282370e5de137fcbd43f29638421e7e2b97f45492d867184058e46941915dae96cf50ec084a11b8f972c301dae7a61c151df21f2e"
            hex"af0e181aa049ae9197af9ed414fc5dc70709a0129e56d505";
        bytes memory configuration = abi.encodePacked(key, new bytes(68));
        bytes memory request = abi.encodePacked(hex"0b", configuration, signature);
        bytes32 registryKey = keccak256(abi.encodePacked(VALIDATOR_KEY_DOMAIN, key));

        vm.recordLogs();
        assertCall(request, 0, true);
        assertReceipt(abi.encodePacked(hex"0b", configuration));
        assertEq(registry.getValue(registryKey), commitment(VALIDATOR_KEY_DOMAIN, 2, configuration));

        vm.chainId(31338);
        assertCall(request, 0, false);
        vm.chainId(31337);
        vm.recordLogs();
        assertCall(request, 0, true);
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function useVendoredVerifier() internal {
        vm.chainId(31337);
        vm.etch(VERIFIER, vm.parseBytes(vm.readFile("bytecode/lean-xmss/leanxmss.hex")));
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
