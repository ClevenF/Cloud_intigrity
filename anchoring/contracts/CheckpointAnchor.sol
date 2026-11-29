// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Append-only store of audit-log checkpoints (V3A)
/// @notice A checkpoint says "the audit log had `seq` records and record `seq`
/// had hash `head`" (app/checkpoints.py). On chain, the contract's ordering
/// and the sender check replace the checkpoint number, the link to the
/// previous checkpoint and the checkpoint MAC: checkpoints can only be
/// appended, with strictly increasing `seq`, and never altered or removed.
/// One checkpoint covers every record before it, so it can be written once
/// per I records rather than once per file or version.
contract CheckpointAnchor {
    struct Checkpoint {
        bytes32 head;
        uint64 seq;
        uint64 anchoredAt;
    }

    address public immutable owner;
    Checkpoint[] private checkpoints;

    event Anchored(uint256 indexed index, uint64 seq, bytes32 head);

    constructor() {
        owner = msg.sender;
    }

    function anchor(uint64 seq, bytes32 head) external {
        require(msg.sender == owner, "not owner");
        uint256 n = checkpoints.length;
        require(n == 0 || seq > checkpoints[n - 1].seq, "seq must increase");
        checkpoints.push(Checkpoint(head, seq, uint64(block.timestamp)));
        emit Anchored(n, seq, head);
    }

    function count() external view returns (uint256) {
        return checkpoints.length;
    }

    function at(uint256 index) external view returns (bytes32 head, uint64 seq, uint64 anchoredAt) {
        Checkpoint storage c = checkpoints[index];
        return (c.head, c.seq, c.anchoredAt);
    }
}
