// Package crypto provides SHA3 and BLAKE3 hash wrappers used by Kwantro consensus, state, and addressing.
package crypto

import (
	"github.com/zeebo/blake3"
	"golang.org/x/crypto/sha3"
)

// BLAKE3Sum256 returns the 32-byte BLAKE3 digest of data.
func BLAKE3Sum256(data []byte) [32]byte {
	return blake3.Sum256(data)
}

// BLAKE3Hash returns a freshly allocated 32-byte BLAKE3 digest.
func BLAKE3Hash(data []byte) []byte {
	sum := BLAKE3Sum256(data)
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// SHA3Sum256 returns the 32-byte SHA3-256 digest of data.
func SHA3Sum256(data []byte) [32]byte {
	return sha3.Sum256(data)
}

// SHA3Hash256 returns a freshly allocated 32-byte SHA3-256 digest.
func SHA3Hash256(data []byte) []byte {
	sum := SHA3Sum256(data)
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// SHA3Sum512 returns the 64-byte SHA3-512 digest of data.
func SHA3Sum512(data []byte) [64]byte {
	return sha3.Sum512(data)
}

// SHA3Hash512 returns a freshly allocated 64-byte SHA3-512 digest.
func SHA3Hash512(data []byte) []byte {
	sum := SHA3Sum512(data)
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// AddressFromDilithiumPublicKey derives a 20-byte Kwantro address as BLAKE3(public-key)[0:20].
func AddressFromDilithiumPublicKey(publicKey []byte) [AddressLength]byte {
	sum := BLAKE3Sum256(publicKey)
	var address [AddressLength]byte
	copy(address[:], sum[:AddressLength])
	return address
}
