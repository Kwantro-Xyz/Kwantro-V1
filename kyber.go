// Package crypto wraps ML-KEM-768 key generation, encapsulation, and decapsulation for Kwantro transport secrets.
package crypto

import (
	"fmt"

	"filippo.io/mlkem768"
)

const (
	Kyber768PublicKeySize  = mlkem768.EncapsulationKeySize
	Kyber768PrivateKeySize = mlkem768.SeedSize
	Kyber768CiphertextSize = mlkem768.CiphertextSize
	Kyber768SharedKeySize  = mlkem768.SharedKeySize
)

type Kyber768KeyPair struct {
	PublicKey  []byte
	PrivateKey []byte
}

// GenerateKyber768KeyPair creates an ML-KEM-768 decapsulation key and its public encapsulation key.
func GenerateKyber768KeyPair() (Kyber768KeyPair, error) {
	privateKey, err := mlkem768.GenerateKey()
	if err != nil {
		return Kyber768KeyPair{}, err
	}
	return Kyber768KeyPair{
		PublicKey:  cloneBytes(privateKey.EncapsulationKey()),
		PrivateKey: cloneBytes(privateKey.Bytes()),
	}, nil
}

// EncapsulateKyber768 creates a ciphertext and shared secret for a raw ML-KEM-768 public key.
func EncapsulateKyber768(publicKey []byte) (ciphertext, sharedSecret []byte, err error) {
	if len(publicKey) != Kyber768PublicKeySize {
		return nil, nil, fmt.Errorf("%w: Kyber768 public key is %d bytes, want %d", ErrInvalidKeyLength, len(publicKey), Kyber768PublicKeySize)
	}
	return mlkem768.Encapsulate(publicKey)
}

// DecapsulateKyber768 recovers a shared secret from a raw ML-KEM-768 private key seed and ciphertext.
func DecapsulateKyber768(privateKey, ciphertext []byte) ([]byte, error) {
	if len(privateKey) != Kyber768PrivateKeySize {
		return nil, fmt.Errorf("%w: Kyber768 private key is %d bytes, want %d", ErrInvalidKeyLength, len(privateKey), Kyber768PrivateKeySize)
	}
	if len(ciphertext) != Kyber768CiphertextSize {
		return nil, fmt.Errorf("%w: Kyber768 ciphertext is %d bytes, want %d", ErrInvalidKeyLength, len(ciphertext), Kyber768CiphertextSize)
	}
	decapsulationKey, err := mlkem768.NewKeyFromSeed(privateKey)
	if err != nil {
		return nil, err
	}
	return mlkem768.Decapsulate(decapsulationKey, ciphertext)
}
