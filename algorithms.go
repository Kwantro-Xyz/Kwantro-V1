// Package crypto defines Kwantro's post-quantum algorithm identifiers and key serialization format.
package crypto

import "fmt"

const (
	AlgorithmDilithium3 byte = 0x01
	AlgorithmKyber768   byte = 0x02

	AddressLength = 20
)

var (
	ErrEmptySerializedKey = fmt.Errorf("serialized key is empty")
	ErrUnknownAlgorithm   = fmt.Errorf("unknown post-quantum algorithm identifier")
	ErrInvalidKeyLength   = fmt.Errorf("invalid post-quantum key length")
	ErrInvalidSignature   = fmt.Errorf("invalid Dilithium3 signature")
)

func serializeKey(algorithm byte, key []byte) []byte {
	out := make([]byte, 1+len(key))
	out[0] = algorithm
	copy(out[1:], key)
	return out
}

func deserializeKey(serialized []byte, expected byte) ([]byte, error) {
	if len(serialized) == 0 {
		return nil, ErrEmptySerializedKey
	}
	if serialized[0] != expected {
		return nil, fmt.Errorf("%w: got 0x%02x, want 0x%02x", ErrUnknownAlgorithm, serialized[0], expected)
	}
	key := make([]byte, len(serialized)-1)
	copy(key, serialized[1:])
	return key, nil
}

// SerializeDilithium3Key returns [0x01][raw-key-bytes].
func SerializeDilithium3Key(key []byte) []byte {
	return serializeKey(AlgorithmDilithium3, key)
}

// DeserializeDilithium3Key validates and strips the Dilithium3 algorithm prefix.
func DeserializeDilithium3Key(serialized []byte) ([]byte, error) {
	return deserializeKey(serialized, AlgorithmDilithium3)
}

// SerializeKyber768Key returns [0x02][raw-key-bytes].
func SerializeKyber768Key(key []byte) []byte {
	return serializeKey(AlgorithmKyber768, key)
}

// DeserializeKyber768Key validates and strips the Kyber768 algorithm prefix.
func DeserializeKyber768Key(serialized []byte) ([]byte, error) {
	return deserializeKey(serialized, AlgorithmKyber768)
}
