// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ILeanSphincs} from "@lean-sphincs/ILeanSphincs.sol";
import {LeanSphincs} from "@lean-sphincs/LeanSphincs.sol";
import {IPQOwner} from "./IPQOwner.sol";

contract PQOwner is IPQOwner {
    bytes4 internal constant MAGIC_HASH = 0x1626ba7e;
    bytes4 internal constant MAGIC_DATA = 0x20c13b0b;
    bytes4 internal constant INVALID = 0xffffffff;

    bytes32 public constant TAG_HASH = keccak256("PQOwner.v1.isValidSignature(bytes32,bytes)");
    bytes32 public constant TAG_DATA = keccak256("PQOwner.v1.isValidSignature(bytes,bytes)");

    ILeanSphincs public immutable verifier;
    bytes32 internal immutable pkHead;
    bytes8 internal immutable pkTail;

    error InvalidPublicKey();

    constructor(address verifier_, bytes memory pk) {
        verifier = LeanSphincs.requireValidVerifier(verifier_);
        if (pk.length != LeanSphincs.PUBLIC_KEY_BYTES) revert InvalidPublicKey();
        bytes32 head;
        bytes32 tail;
        assembly ("memory-safe") {
            head := mload(add(pk, 0x20))
            tail := mload(add(pk, 0x40))
        }
        pkHead = head;
        pkTail = bytes8(tail);
        if (bytes20(head) == 0 || (bytes12(head << 160) == 0 && pkTail == 0)) revert InvalidPublicKey();
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _verify(TAG_HASH, abi.encodePacked(hash), signature) ? MAGIC_HASH : INVALID;
    }

    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        return _verify(TAG_DATA, data, signature) ? MAGIC_DATA : INVALID;
    }

    function messageForHash(address caller, bytes32 hash) external view returns (bytes memory) {
        return _message(TAG_HASH, caller, abi.encodePacked(hash));
    }

    function messageForData(address caller, bytes calldata data) external view returns (bytes memory) {
        return _message(TAG_DATA, caller, data);
    }

    function publicKey() public view returns (bytes memory) {
        return abi.encodePacked(pkHead, pkTail);
    }

    function _verify(bytes32 tag, bytes memory input, bytes calldata signature) internal view returns (bool) {
        if (signature.length != LeanSphincs.SIGNATURE_BYTES) return false;
        return verifier.verify(publicKey(), _message(tag, msg.sender, input), signature);
    }

    function _message(bytes32 tag, address caller, bytes memory input) internal view returns (bytes memory) {
        bytes memory p = abi.encodePacked(uint8(0), tag, block.chainid, address(this), caller, pkHead, pkTail, input);
        bytes32 h0 = keccak256(p);
        assembly ("memory-safe") {
            mstore8(add(p, 0x20), 1)
        }
        return abi.encodePacked(h0, bytes8(keccak256(p)));
    }
}
