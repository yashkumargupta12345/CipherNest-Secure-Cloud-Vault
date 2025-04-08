// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract KeyStorage {
    mapping(bytes32 => string) private keys;
    mapping(bytes32 => address) private owners; // Track file ownership

    event KeyStored(bytes32 indexed fileIdHash, string encryptedKey);

    // Store the encrypted key
    function storeKey(string memory fileId, string memory encryptedKey) public {
        bytes32 fileIdHash = keccak256(abi.encodePacked(fileId));
        require(owners[fileIdHash] == address(0), "File ID already exists");

        keys[fileIdHash] = encryptedKey;
        owners[fileIdHash] = msg.sender;

        emit KeyStored(fileIdHash, encryptedKey);
    }

    // Retrieve the encrypted key
    function getKey(string memory fileId) public view returns (string memory) {
        bytes32 fileIdHash = keccak256(abi.encodePacked(fileId));
        require(owners[fileIdHash] != address(0), "File ID does not exist");
        require(owners[fileIdHash] == msg.sender, "Unauthorized access");

        return keys[fileIdHash];
    }

    // Retrieve the owner of a file ID
    function getOwner(string memory fileId) public view returns (address) {
        bytes32 fileIdHash = keccak256(abi.encodePacked(fileId));
        return owners[fileIdHash];
    }

    // Admin-only function to reset keys (for testing or recovery)
    function resetKey(string memory fileId) public {
        bytes32 fileIdHash = keccak256(abi.encodePacked(fileId));
        require(owners[fileIdHash] == msg.sender, "Only the owner can reset this key");

        keys[fileIdHash] = "";
    }
}
