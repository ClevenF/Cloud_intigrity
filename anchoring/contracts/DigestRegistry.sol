// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Per-version digest registry (BA)
/// @notice The integrity mechanism of the base paper (Ahmed, Zubair & Tawfik,
/// Sci. Rep. 16:16697, 2026), whose FileRegistry contract stores one SHA-256
/// digest and a status per file, generalised to one entry per version, as in
/// the BA emulation in experiments/anchored.py. It keeps only what integrity
/// verification needs (no CID, keywords or access control), so its gas cost is
/// a lower bound for that design.
contract DigestRegistry {
    struct Entry {
        bytes32 digest;
        uint64 registeredAt;
        bool deleted;
    }

    address public immutable owner;
    mapping(bytes32 => mapping(uint32 => Entry)) private entries;

    event VersionRegistered(bytes32 indexed fileId, uint32 version, bytes32 digest);
    event VersionDeleted(bytes32 indexed fileId, uint32 version);

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    /// Register the SHA-256 digest of a new version; an entry is never overwritten.
    function register(bytes32 fileId, uint32 version, bytes32 digest) external onlyOwner {
        Entry storage e = entries[fileId][version];
        require(e.registeredAt == 0, "already registered");
        e.digest = digest;
        e.registeredAt = uint64(block.timestamp);
        emit VersionRegistered(fileId, version, digest);
    }

    /// Record an authorised deletion of a registered version.
    function markDeleted(bytes32 fileId, uint32 version) external onlyOwner {
        Entry storage e = entries[fileId][version];
        require(e.registeredAt != 0 && !e.deleted, "not deletable");
        e.deleted = true;
        emit VersionDeleted(fileId, version);
    }

    function get(bytes32 fileId, uint32 version)
        external
        view
        returns (bytes32 digest, uint64 registeredAt, bool deleted)
    {
        Entry storage e = entries[fileId][version];
        return (e.digest, e.registeredAt, e.deleted);
    }
}
