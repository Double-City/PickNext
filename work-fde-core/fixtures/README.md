# Existing public-powers test fixture (NOT a trusted ceremony)

`srs-prefix.hex` contains 65 compressed BLS12-381 G1 monomial powers and
two compressed G2 powers, copied from the pre-existing file
`project/fde-plus/fde-plus/powers.bin`. No setup was run to create this fixture.

Original SHA-256:
`a4114fb485993c937f718aec9693a931b26b0c8e41484af53bead322ae9206d0`.
Hex fixture SHA-256:
`4b6d7d7e10943cb7660a91875aaa8ffbe3d71ed1bc255a67d5d48dd214960895`.

Original layout is two Arkworks compressed vectors, each prefixed by an
8-byte little-endian length. The first vector has 2049 entries. G1 bytes
were read at offset 8, length 3120; G2 bytes at offset
`8 + 2049*48 + 8 = 98368`, length 192. The first text line is G1; the second G2.
No private scalar/trapdoor is included. The importer validates all included
points and adjacent-power pairing equations. These checks do not establish
that the original generator destroyed its trapdoor. This is exclusively a
correctness fixture; it is not suitable for real payments or security claims.

The fixture permits degree <=64. Following sigconf.tex's powers-through-n
convention, the current importer supports datasets of at most 64 values
(the honest data polynomial has degree < n).
No network, external repository, or parameter-generation step is required to
run the correctness suite. Only the sufficient CRS projection is stored:
G1 monomials and the two G2 elements actually used by opening verification.
The manuscript additionally publishes unused higher G2 powers; this executable
does not claim byte-identical CRS encodings to that expanded representation.
Arkworks hiding powers are not present or used;
the protocol's masked opening is constructed explicitly in `batch_proof.rs`.
