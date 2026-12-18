// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IPQOwner {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue);
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4 magicValue);
}
