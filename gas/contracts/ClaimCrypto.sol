// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ClaimHashV2} from "./ClaimHash.sol";

/// Ethereum/Prague verifier for main.tex's (state, signature, mask) closing claim.
/// Points in the ABI use EIP-2537 affine coordinates: x and y are each
/// 64 bytes, padded on the left and big-endian (128 zero bytes = infinity).
/// Scalars in the ABI are ordinary uint256 values, strictly below Fr::MODULUS.
library ClaimCryptoV2 {
    // floor(p/2), as two big-endian 256-bit limbs. Used for IETF/arkworks
    // G1 compressed-point sign, y > -y <=> y > floor(p/2), for canonical y.
    uint256 private constant HALF_HI = 0x0d0088f51cbff34d258dd3db21a5d66b;
    uint256 private constant HALF_LO = 0xb23ba5c279c2895fb39869507b587b120f55ffff58a9ffffdcff7fffffffd555;

    /// Bounded gas protects the caller's remaining gas on malformed point
    /// errors. Return length matters: a missing precompile can return success
    /// with empty output. The only supported calls contain 1 or 2 MSM terms.
    function msm(bytes memory input) private view returns (bool ok,bytes memory result) {
        result=new bytes(128);
        assembly ("memory-safe") {
            ok := staticcall(35000,0x0c,add(input,32),mload(input),add(result,32),128)
            ok := and(ok,eq(returndatasize(),128))
        }
    }

    /// Bytewise equality for fixed 128-byte affine encodings; no extra hashing
    /// assumption in the verification equations.
    function equalPoint(bytes memory a,bytes memory b) private pure returns(bool ok) {
        if(a.length!=128 || b.length!=128) return false;
        assembly ("memory-safe") {
            ok := iszero(or(or(xor(mload(add(a,32)),mload(add(b,32))),xor(mload(add(a,64)),mload(add(b,64)))),
                or(xor(mload(add(a,96)),mload(add(b,96))),xor(mload(add(a,128)),mload(add(b,128))))))
        }
    }

    /// Validate a public generator/base or buyer key once, during opening.
    /// Unlike G1ADD, G1MSM validates subgroup membership. Reject the identity
    /// as a buyer public key even though it is a mathematically valid point.
    function validKey(bytes memory p) internal view returns(bool) {
        if(p.length!=128 || equalPoint(p,new bytes(128))) return false;
        (bool ok,bytes memory out)=msm(abi.encodePacked(p,uint256(1)));
        return ok && equalPoint(p,out);
    }

    /// Convert *validated* G1 coordinates to the Rust compressed 48-byte
    /// big-endian x-coordinate with compression, infinity and y-sign flags.
    function compress(bytes memory p) private pure returns(bytes memory out) {
        out=new bytes(48);
        uint256 hi; uint256 lo;
        assembly ("memory-safe") {
            mcopy(add(out,32),add(p,48),48)
            hi := mload(add(p,96))
            lo := mload(add(p,128))
        }
        if(equalPoint(p,new bytes(128))) { out[0]=0xc0; return out; }
        uint8 flag=hi>HALF_HI || (hi==HALF_HI && lo>HALF_LO) ? 0xa0 : 0x80;
        out[0] |= bytes1(flag);
    }

    /// main.tex ValidClaim, cryptographic part: reconstruct B using only the
    /// released mask, hash the channel and both balances, then verify s*g=R+e*pk.
    /// The caller checks the balance sum; pk, g and h were validated on open/deployment.
    /// A zero mask (or a zero nonce commitment R) has a canonical infinity encoding.
    function verify(bytes memory g,bytes memory h,bytes memory pk,bytes32 cid,
        uint64 buyerAmount,uint64 sellerAmount,uint256 mask,bytes memory R,uint256 s)
        internal view returns(bool)
    {
        if(R.length!=128 || mask>=ClaimHashV2.Q || s>=ClaimHashV2.Q) return false;
        (bool maskOK,bytes memory B)=msm(abi.encodePacked(h,mask));
        if(!maskOK) return false;
        bytes32 M=ClaimHashV2.claimDigest(cid,buyerAmount,sellerAmount,compress(B));
        // The following MSM also checks that R is a canonical subgroup point.
        uint256 e=ClaimHashV2.challenge(compress(pk),compress(R),M);
        (bool sigOK,bytes memory rhs)=msm(abi.encodePacked(R,uint256(1),pk,e));
        if(!sigOK) return false;
        (bool lhsOK,bytes memory lhs)=msm(abi.encodePacked(g,s));
        return lhsOK && equalPoint(lhs,rhs);
    }
}
