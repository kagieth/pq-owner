// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {PQOwner} from "../src/PQOwner.sol";
import {LeanSphincs} from "@lean-sphincs/LeanSphincs.sol";
import {ILeanSphincs} from "@lean-sphincs/ILeanSphincs.sol";
import {Safe} from "@safe/Safe.sol";
import {SafeProxyFactory} from "@safe/proxies/SafeProxyFactory.sol";
import {CompatibilityFallbackHandler} from "@safe/handler/CompatibilityFallbackHandler.sol";
import {MultiSendCallOnly} from "@safe/libraries/MultiSendCallOnly.sol";
import {Enum} from "@safe/common/Enum.sol";

contract PQOwnerTest is Test {
    bytes4 internal constant MAGIC_HASH = 0x1626ba7e;
    bytes4 internal constant MAGIC_DATA = 0x20c13b0b;
    bytes4 internal constant INVALID = 0xffffffff;
    uint256 internal constant SIG_BYTES = 6772;

    string internal constant SEED_1 = "0x0101010101010101010101010101010101010101010101010101010101010101";
    string internal constant SEED_2 = "0x0202020202020202020202020202020202020202020202020202020202020202";

    address internal verifier;
    bytes internal pk1;
    bytes internal pk2;
    PQOwner internal owner;
    PQOwner internal owner2;

    Safe internal singleton;
    SafeProxyFactory internal factory;
    MultiSendCallOnly internal multiSend;
    Safe internal safe;

    address internal caller = makeAddr("safe");
    address internal recipient = makeAddr("recipient");
    address internal recipient2 = makeAddr("recipient2");
    bytes32 internal testHash = keccak256("PQOwner test hash");
    bytes internal testData =
        hex"1901aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677";

    function setUp() public {
        bytes memory initcode = vm.parseBytes(vm.readFile("lib/lean-sphincs/evm/bytecode/leansphincs_initcode.hex"));
        address addr;
        assembly {
            addr := create(0, add(initcode, 32), mload(initcode))
        }
        require(addr != address(0), "verifier deployment failed");
        verifier = addr;

        pk1 = _ffi(SEED_1, "pubkey", "");
        pk2 = _ffi(SEED_2, "pubkey", "");
        owner = new PQOwner(verifier, pk1);
        owner2 = new PQOwner(verifier, pk2);

        singleton = new Safe();
        factory = new SafeProxyFactory();
        multiSend = new MultiSendCallOnly();

        address[] memory owners = new address[](1);
        owners[0] = address(owner);
        safe = _deploySafe(owners, 1, 0);
        vm.deal(address(safe), 10 ether);
    }

    function _ffi(string memory seed, string memory cmd, string memory arg) internal returns (bytes memory) {
        string[] memory args = new string[](bytes(arg).length == 0 ? 4 : 5);
        args[0] = "python3";
        args[1] = "tools/pq_signer.py";
        args[2] = cmd;
        args[3] = seed;
        if (bytes(arg).length != 0) args[4] = arg;
        return vm.ffi(args);
    }

    function _sign(string memory seed, bytes memory message) internal returns (bytes memory sig) {
        assertEq(message.length, 40);
        sig = _ffi(seed, "sign", vm.toString(message));
        assertEq(sig.length, SIG_BYTES);
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[i] ^= 0x01;
    }

    function _slice(bytes memory b, uint256 n) internal pure returns (bytes memory c) {
        c = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            c[i] = b[i];
        }
    }

    function _ivsHash(PQOwner o, address from, bytes32 h, bytes memory sig) internal returns (bytes4) {
        vm.prank(from);
        return o.isValidSignature(h, sig);
    }

    function _ivsData(PQOwner o, address from, bytes memory d, bytes memory sig) internal returns (bytes4) {
        vm.prank(from);
        return o.isValidSignature(d, sig);
    }

    function _flipOffsets() internal pure returns (uint256[8] memory) {
        return [uint256(0), 19, 20, 1000, 3759, 3760, 5000, SIG_BYTES - 1];
    }

    function _expectedMessage(PQOwner o, bytes memory key, bytes32 tag, address from, bytes memory input)
        internal
        view
        returns (bytes memory)
    {
        bytes memory body = abi.encodePacked(tag, block.chainid, address(o), from, key, input);
        return abi.encodePacked(
            keccak256(abi.encodePacked(uint8(0), body)), bytes8(keccak256(abi.encodePacked(uint8(1), body)))
        );
    }

    function _deploySafe(address[] memory owners, uint256 threshold, uint256 saltNonce) internal returns (Safe) {
        bytes memory init = abi.encodeCall(
            Safe.setup, (owners, threshold, address(0), "", address(0), address(0), 0, payable(address(0)))
        );
        return Safe(payable(address(factory.createProxyWithNonce(address(singleton), init, saltNonce))));
    }

    function _txData(Safe s, address to, uint256 value, bytes memory data, Enum.Operation op)
        internal
        view
        returns (bytes memory)
    {
        uint256 nonce = s.nonce();
        return s.encodeTransactionData(to, value, data, op, 0, 0, 0, address(0), payable(address(0)), nonce);
    }

    function _safeContractSig(address signer, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes32(uint256(uint160(signer))), uint256(65), uint8(0), sig.length, sig);
    }

    function _safeTwoContractSigs(address a, bytes memory sigA, address b, bytes memory sigB)
        internal
        pure
        returns (bytes memory)
    {
        if (a > b) (a, sigA, b, sigB) = (b, sigB, a, sigA);
        uint256 offsetA = 130;
        uint256 offsetB = 130 + 32 + sigA.length;
        return abi.encodePacked(
            bytes32(uint256(uint160(a))),
            offsetA,
            uint8(0),
            bytes32(uint256(uint160(b))),
            offsetB,
            uint8(0),
            sigA.length,
            sigA,
            sigB.length,
            sigB
        );
    }

    function _safeV1Sig(address approver) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes32(uint256(uint160(approver))), bytes32(0), uint8(1));
    }

    function test_publicKeyAndPinning() public view {
        assertEq(owner.publicKey(), pk1);
        assertEq(address(owner.verifier()), verifier);
        assertEq(verifier.codehash, LeanSphincs.RUNTIME_CODEHASH);
    }

    function test_constructorRejectsInvalidInputs() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                LeanSphincs.InvalidVerifierCodehash.selector, address(0), bytes32(0), LeanSphincs.RUNTIME_CODEHASH
            )
        );
        new PQOwner(address(0), pk1);

        address wrong = address(new DummyContract());
        vm.expectRevert(
            abi.encodeWithSelector(
                LeanSphincs.InvalidVerifierCodehash.selector, wrong, wrong.codehash, LeanSphincs.RUNTIME_CODEHASH
            )
        );
        new PQOwner(wrong, pk1);

        vm.expectRevert(PQOwner.InvalidPublicKey.selector);
        new PQOwner(verifier, _slice(pk1, 39));
        vm.expectRevert(PQOwner.InvalidPublicKey.selector);
        new PQOwner(verifier, bytes.concat(pk1, hex"00"));
        vm.expectRevert(PQOwner.InvalidPublicKey.selector);
        new PQOwner(verifier, "");
        vm.expectRevert(PQOwner.InvalidPublicKey.selector);
        new PQOwner(verifier, new bytes(40));

        bytes memory zeroP = new bytes(40);
        zeroP[39] = 0x01;
        vm.expectRevert(PQOwner.InvalidPublicKey.selector);
        new PQOwner(verifier, zeroP);

        bytes memory zeroPBoundary = new bytes(40);
        zeroPBoundary[20] = 0x01;
        vm.expectRevert(PQOwner.InvalidPublicKey.selector);
        new PQOwner(verifier, zeroPBoundary);

        bytes memory zeroRoot = new bytes(40);
        zeroRoot[19] = 0x01;
        vm.expectRevert(PQOwner.InvalidPublicKey.selector);
        new PQOwner(verifier, zeroRoot);

        bytes memory minimalValid = new bytes(40);
        minimalValid[19] = 0x01;
        minimalValid[39] = 0x01;
        assertEq(new PQOwner(verifier, minimalValid).publicKey(), minimalValid);

        bytes memory boundaryValid = new bytes(40);
        boundaryValid[0] = 0x01;
        boundaryValid[20] = 0x01;
        assertEq(new PQOwner(verifier, boundaryValid).publicKey(), boundaryValid);
    }

    function test_rejectsEtherAndUnknownSelectors() public {
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(owner).call{value: 1}("");
        assertFalse(ok);
        (ok,) = address(owner).call{value: 1}(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", testHash, ""));
        assertFalse(ok);
        (ok,) = address(owner).call(hex"deadbeef");
        assertFalse(ok);
        (ok,) = address(owner).call(abi.encodeWithSelector(bytes4(0x01ffc9a5), MAGIC_HASH));
        assertFalse(ok);
        assertEq(address(owner).balance, 0);
    }

    function test_zeroStorageAccessAndNoForbiddenOpcodes() public {
        bytes memory sig = _sign(SEED_1, owner.messageForHash(caller, testHash));
        vm.record();
        assertEq(_ivsHash(owner, caller, testHash, sig), MAGIC_HASH);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(owner));
        assertEq(reads.length, 0);
        assertEq(writes.length, 0);

        bytes memory code = address(owner).code;
        uint256 metaLen = (uint256(uint8(code[code.length - 2])) << 8) | uint256(uint8(code[code.length - 1]));
        uint256 codeEnd = code.length - metaLen - 2;
        uint256 pc = 0;
        while (pc < codeEnd) {
            uint8 op = uint8(code[pc]);
            assertTrue(op != 0x55, "SSTORE forbidden");
            assertTrue(op != 0xf4, "DELEGATECALL forbidden");
            assertTrue(op != 0xf2, "CALLCODE forbidden");
            assertTrue(op != 0xff, "SELFDESTRUCT forbidden");
            pc += (op >= 0x60 && op <= 0x7f) ? 1 + (op - 0x5f) : 1;
        }
    }

    function test_create2AddressIsDeterministic() public {
        bytes32 salt = keccak256("kagi-pq-owner-v1");
        bytes memory initcode = abi.encodePacked(type(PQOwner).creationCode, abi.encode(verifier, pk1));
        address predicted = vm.computeCreate2Address(salt, keccak256(initcode), address(this));
        assertEq(address(new PQOwner{salt: salt}(verifier, pk1)), predicted);
    }

    function test_fuzzSigningMessages(address from, bytes32 h, bytes memory d, uint64 chain) public {
        vm.chainId(chain);
        assertEq(
            owner.messageForHash(from, h), _expectedMessage(owner, pk1, owner.TAG_HASH(), from, abi.encodePacked(h))
        );
        assertEq(owner.messageForData(from, d), _expectedMessage(owner, pk1, owner.TAG_DATA(), from, d));
        assertTrue(owner.TAG_HASH() != owner.TAG_DATA());
        assertTrue(
            keccak256(owner.messageForHash(from, h)) != keccak256(owner.messageForData(from, abi.encodePacked(h)))
        );
    }

    function test_everyPublicKeyByteBoundAtSameAddress() public {
        bytes memory key = new bytes(40);
        key[0] = 0x80;
        key[20] = 0x80;
        for (uint256 i = 0; i < 40; i++) {
            key[i] = bytes1(uint8(key[i]) ^ 0x01);
            PQOwner variant = new PQOwner(verifier, key);
            vm.etch(address(owner), address(variant).code);
            assertEq(
                owner.messageForHash(caller, testHash),
                _expectedMessage(owner, key, owner.TAG_HASH(), caller, abi.encodePacked(testHash))
            );
            assertEq(
                owner.messageForData(caller, testData), _expectedMessage(owner, key, owner.TAG_DATA(), caller, testData)
            );
            key[i] = bytes1(uint8(key[i]) ^ 0x01);
        }
    }

    function test_bytes32Overload_realSignature_andNegatives() public {
        bytes memory sig = _sign(SEED_1, owner.messageForHash(caller, testHash));
        assertEq(_ivsHash(owner, caller, testHash, sig), MAGIC_HASH);

        uint256[8] memory offs = _flipOffsets();
        for (uint256 i = 0; i < offs.length; i++) {
            assertEq(_ivsHash(owner, caller, testHash, _flip(sig, offs[i])), INVALID);
        }
        assertEq(_ivsHash(owner, caller, testHash ^ bytes32(uint256(1)), sig), INVALID);
        assertEq(_ivsHash(owner, caller, testHash, ""), INVALID);
        assertEq(_ivsHash(owner, caller, testHash, new bytes(SIG_BYTES)), INVALID);
        assertEq(_ivsHash(owner, caller, testHash, bytes.concat(sig, hex"00")), INVALID);
        assertEq(_ivsHash(owner, caller, testHash, _slice(sig, SIG_BYTES - 1)), INVALID);
        assertEq(_ivsHash(owner, makeAddr("otherSafe"), testHash, sig), INVALID);
        assertEq(_ivsData(owner, caller, abi.encodePacked(testHash), sig), INVALID);

        PQOwner twin = new PQOwner(verifier, pk1);
        assertEq(_ivsHash(twin, caller, testHash, sig), INVALID);

        vm.chainId(block.chainid + 1);
        assertEq(_ivsHash(owner, caller, testHash, sig), INVALID);
    }

    function test_bytesOverload_realSignature_andNegatives() public {
        bytes memory sig = _sign(SEED_1, owner.messageForData(caller, testData));
        assertEq(_ivsData(owner, caller, testData, sig), MAGIC_DATA);

        uint256[8] memory offs = _flipOffsets();
        for (uint256 i = 0; i < offs.length; i++) {
            assertEq(_ivsData(owner, caller, testData, _flip(sig, offs[i])), INVALID);
        }
        assertEq(_ivsData(owner, caller, _flip(testData, 0), sig), INVALID);
        assertEq(_ivsData(owner, caller, _flip(testData, testData.length - 1), sig), INVALID);
        assertEq(_ivsData(owner, caller, bytes.concat(testData, hex"00"), sig), INVALID);
        assertEq(_ivsData(owner, caller, testData, ""), INVALID);
        assertEq(_ivsData(owner, caller, testData, new bytes(SIG_BYTES)), INVALID);
        assertEq(_ivsData(owner, caller, testData, bytes.concat(sig, hex"00")), INVALID);
        assertEq(_ivsData(owner, caller, testData, _slice(sig, SIG_BYTES - 1)), INVALID);
        assertEq(_ivsData(owner, makeAddr("otherSafe"), testData, sig), INVALID);

        PQOwner twin = new PQOwner(verifier, pk1);
        assertEq(_ivsData(twin, caller, testData, sig), INVALID);

        vm.chainId(block.chainid + 1);
        assertEq(_ivsData(owner, caller, testData, sig), INVALID);
    }

    function test_crossInterfaceReplay_bytesIntoBytes32() public {
        bytes memory d = abi.encodePacked(testHash);
        bytes memory sig = _sign(SEED_1, owner.messageForData(caller, d));
        assertEq(_ivsData(owner, caller, d, sig), MAGIC_DATA);
        assertEq(_ivsHash(owner, caller, testHash, sig), INVALID);
    }

    function test_randomGarbageSignature_neverReverts() public view {
        bytes memory junk = new bytes(SIG_BYTES);
        for (uint256 i = 0; i < SIG_BYTES; i += 32) {
            bytes32 w = keccak256(abi.encode(i));
            for (uint256 j = 0; j < 32 && i + j < SIG_BYTES; j++) {
                junk[i + j] = w[j];
            }
        }
        assertEq(owner.isValidSignature(testHash, junk), INVALID);
        assertEq(owner.isValidSignature(testData, junk), INVALID);
        assertEq(owner.isValidSignature(testHash, new bytes(100_000)), INVALID);
    }

    function test_lowGasPropagatesOOG_noGasGriefing() public {
        bytes memory sig = _sign(SEED_1, owner.messageForHash(address(this), testHash));
        assertEq(owner.isValidSignature(testHash, sig), MAGIC_HASH);

        (bool ok, bytes memory ret) =
            address(owner).staticcall{gas: 30_000}(abi.encodeWithSelector(MAGIC_HASH, testHash, sig));
        assertFalse(ok);
        assertEq(ret.length, 0);

        (ok, ret) = address(owner).staticcall{gas: 82_000}(abi.encodeWithSelector(MAGIC_HASH, testHash, sig));
        assertFalse(ok);
        assertEq(ret.length, 0);

        (ok, ret) = address(owner).staticcall{gas: 120_000}(abi.encodeWithSelector(MAGIC_HASH, testHash, sig));
        assertTrue(ok);
        assertEq(abi.decode(ret, (bytes4)), MAGIC_HASH);
    }

    function test_safe141_compatibilityFallbackHandler_eip1271() public {
        CompatibilityFallbackHandler cfh = new CompatibilityFallbackHandler();
        address[] memory owners = new address[](1);
        owners[0] = address(owner);
        bytes memory init =
            abi.encodeCall(Safe.setup, (owners, 1, address(0), "", address(cfh), address(0), 0, payable(address(0))));
        Safe cfhSafe = Safe(payable(address(factory.createProxyWithNonce(address(singleton), init, 99))));

        bytes memory safeMsgPreimage = cfh.encodeMessageDataForSafe(cfhSafe, abi.encode(testHash));
        bytes memory validSig =
            _safeContractSig(address(owner), _sign(SEED_1, owner.messageForData(address(cfhSafe), safeMsgPreimage)));

        bytes4 res = CompatibilityFallbackHandler(address(cfhSafe)).isValidSignature(testHash, validSig);
        assertEq(res, MAGIC_HASH);

        bytes memory wrongTagSig =
            _safeContractSig(address(owner), _sign(SEED_1, owner.messageForHash(address(cfhSafe), testHash)));
        vm.expectRevert(bytes("GS024"));
        CompatibilityFallbackHandler(address(cfhSafe)).isValidSignature(testHash, wrongTagSig);
    }

    function test_safe150_bytes32Path_andCrossVersionIsolation() public {
        Safe150Stub safe150 = new Safe150Stub();
        bytes memory txBytes = _txData(safe, recipient, 1 ether, "", Enum.Operation.Call);
        bytes32 txHash = keccak256(txBytes);

        bytes memory sig150 = _sign(SEED_1, owner.messageForHash(address(safe150), txHash));
        assertEq(safe150.checkOwner(owner, txHash, sig150), MAGIC_HASH);

        bytes memory sig141 = _sign(SEED_1, owner.messageForData(address(safe150), txBytes));
        assertEq(safe150.checkOwner(owner, txHash, sig141), INVALID);
    }

    function test_safe141_execTransaction_andReplayRejection() public {
        assertEq(safe.VERSION(), "1.4.1");
        bytes memory txBytes = _txData(safe, recipient, 1 ether, "", Enum.Operation.Call);
        bytes memory sig = _sign(SEED_1, owner.messageForData(address(safe), txBytes));
        bytes memory sigs = _safeContractSig(address(owner), sig);

        vm.expectRevert(bytes("GS024"));
        safe.execTransaction(
            recipient,
            1 ether,
            "",
            Enum.Operation.Call,
            0,
            0,
            0,
            address(0),
            payable(address(0)),
            _safeContractSig(address(owner), _flip(sig, 4321))
        );
        vm.expectRevert(bytes("GS024"));
        safe.execTransaction(
            recipient, 2 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), sigs
        );

        assertTrue(
            safe.execTransaction(
                recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), sigs
            )
        );
        assertEq(recipient.balance, 1 ether);
        assertEq(safe.nonce(), 1);

        vm.expectRevert(bytes("GS024"));
        safe.execTransaction(
            recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), sigs
        );
    }

    function test_innerSafe_v1_multiSafeBatch() public {
        address[] memory innerOwners = new address[](2);
        innerOwners[0] = address(owner);
        innerOwners[1] = address(owner2);
        Safe innerSafe = _deploySafe(innerOwners, 2, 100);

        address[] memory outerOwners = new address[](1);
        outerOwners[0] = address(innerSafe);
        Safe treasurySafe = _deploySafe(outerOwners, 1, 101);
        Safe opsSafe = _deploySafe(outerOwners, 1, 102);
        vm.deal(address(treasurySafe), 5 ether);
        vm.deal(address(opsSafe), 5 ether);

        bytes memory v1Sig = _safeV1Sig(address(innerSafe));
        bytes memory callTreasury = abi.encodeCall(
            Safe.execTransaction,
            (recipient, 2 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), v1Sig)
        );
        bytes memory callOps = abi.encodeCall(
            Safe.execTransaction,
            (recipient2, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), v1Sig)
        );

        bytes memory packedBatch = abi.encodePacked(
            uint8(0),
            address(treasurySafe),
            uint256(0),
            callTreasury.length,
            callTreasury,
            uint8(0),
            address(opsSafe),
            uint256(0),
            callOps.length,
            callOps
        );
        bytes memory multiSendCalldata = abi.encodeCall(MultiSendCallOnly.multiSend, (packedBatch));

        bytes memory innerTxBytes =
            _txData(innerSafe, address(multiSend), 0, multiSendCalldata, Enum.Operation.DelegateCall);
        bytes memory sig1 = _sign(SEED_1, owner.messageForData(address(innerSafe), innerTxBytes));
        bytes memory sig2 = _sign(SEED_2, owner2.messageForData(address(innerSafe), innerTxBytes));
        bytes memory innerSigs = _safeTwoContractSigs(address(owner), sig1, address(owner2), sig2);

        assertTrue(
            innerSafe.execTransaction(
                address(multiSend),
                0,
                multiSendCalldata,
                Enum.Operation.DelegateCall,
                0,
                0,
                0,
                address(0),
                payable(address(0)),
                innerSigs
            )
        );
        console2.log("InnerSafe 2-of-2 PQ MultiSend across 2 OuterSafes frame gas:", vm.snapshotGasLastCall("pq"));
        assertEq(recipient.balance, 2 ether);
        assertEq(recipient2.balance, 1 ether);
        assertEq(innerSafe.nonce(), 1);
        assertEq(treasurySafe.nonce(), 1);
        assertEq(opsSafe.nonce(), 1);
    }

    function test_metrics() public {
        uint256 g = gasleft();
        PQOwner o = new PQOwner(verifier, pk1);
        console2.log("deploy gas (CREATE frame):", g - gasleft());
        console2.log("runtime bytecode (bytes):", address(o).code.length);

        bytes memory sigH = _sign(SEED_1, o.messageForHash(caller, testHash));
        bytes memory sigD = _sign(SEED_1, o.messageForData(caller, testData));
        bytes memory m = o.messageForHash(caller, testHash);
        ILeanSphincs v = o.verifier();

        assertTrue(v.verify(pk1, m, sigH));
        console2.log("bare EF verify frame gas:", vm.snapshotGasLastCall("pq"));
        vm.prank(caller);
        assertEq(o.isValidSignature(testHash, sigH), MAGIC_HASH);
        console2.log("isValidSignature(bytes32,bytes) frame gas:", vm.snapshotGasLastCall("pq"));
        vm.prank(caller);
        assertEq(o.isValidSignature(testData, sigD), MAGIC_DATA);
        console2.log("isValidSignature(bytes,bytes) frame gas:", vm.snapshotGasLastCall("pq"));
    }
}

contract DummyContract {}

contract Safe150Stub {
    function checkOwner(PQOwner owner, bytes32 dataHash, bytes calldata sig) external view returns (bytes4) {
        return owner.isValidSignature(dataHash, sig);
    }
}
