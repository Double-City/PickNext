// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Drop-in compile-time alternative to main-v2/ClaimHash.sol. It is NOT
/// signature-compatible: both parties must use this same EVM-native profile.
library ClaimHashV2 {
    uint256 internal constant Q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 private constant RADIX = (type(uint256).max % Q) + 1; // 2^256 mod Q
    bytes32 private constant CLAIM_TAG = keccak256("FDE/EVM/v1/claim");
    bytes32 private constant SCHNORR_TAG = keccak256("FDE/EVM/v1/schnorr");

    /// Serialize a uint64 little-endian, matching the off-chain fixed-width ABI.
    function le64(uint64 n) private pure returns (bytes8) {
        n = ((n & 0xff00ff00ff00ff00) >> 8) | ((n & 0x00ff00ff00ff00ff) << 8);
        n = ((n & 0xffff0000ffff0000) >> 16) | ((n & 0x0000ffff0000ffff) << 16);
        return bytes8((n << 32) | (n >> 32));
    }

    /// Expand the domain-separated seed with two one-byte counters.
    /// Interpret hi || lo as a 512-bit big-endian integer; reduce without overflow.
    function expandToScalar(bytes32 seed) private pure returns (uint256) {
        uint256 hi = uint256(keccak256(abi.encodePacked(seed, hex"00")));
        uint256 lo = uint256(keccak256(abi.encodePacked(seed, hex"01")));
        return addmod(mulmod(hi, RADIX, Q), lo, Q);
    }

    /// M = H_claim(cid32 || LE64(b_B) || LE64(b_S) || B48).
    /// Return the canonical 32-byte little-endian scalar encoding used by the signer.
    function claimDigest(bytes32 cid, uint64 buyerAmount, uint64 sellerAmount, bytes memory point48)
        internal pure returns (bytes32)
    {
        assert(point48.length == 48);
        bytes32 seed = keccak256(abi.encodePacked(CLAIM_TAG, cid, le64(buyerAmount), le64(sellerAmount), point48));
        uint256 m = expandToScalar(seed);
        return bytes32(abi.encodePacked(le64(uint64(m)), le64(uint64(m >> 64)),
                                        le64(uint64(m >> 128)), le64(uint64(m >> 192))));
    }

    /// e = H_schnorr(pk48 || R48 || M32), for the unchanged equation s*g = R + e*pk.
    function challenge(bytes memory pk48, bytes memory r48, bytes32 msg_)
        internal pure returns (uint256)
    {
        assert(pk48.length == 48 && r48.length == 48);
        return expandToScalar(keccak256(abi.encodePacked(SCHNORR_TAG, pk48, r48, msg_)));
    }
}
