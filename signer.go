// Package crypto defines Kwantro signer abstractions for validator keys, account keys, and future HSM backends.
package crypto

import "fmt"

type SignerInterface interface {
	Sign(msg []byte) ([]byte, error)
	PublicKey() []byte
}

type InMemoryDilithiumSigner struct {
	publicKey  []byte
	privateKey []byte
}

// NewInMemoryDilithiumSigner validates raw Dilithium3 key material and returns a signer.
func NewInMemoryDilithiumSigner(publicKey, privateKey []byte) (*InMemoryDilithiumSigner, error) {
	if _, err := parseDilithium3PublicKey(publicKey); err != nil {
		return nil, err
	}
	if _, err := parseDilithium3PrivateKey(privateKey); err != nil {
		return nil, err
	}
	probe := []byte("kwantro-dilithium-key-pair-validation")
	signature, err := SignDilithium3(privateKey, probe)
	if err != nil {
		return nil, err
	}
	if !VerifyDilithium3(publicKey, probe, signature) {
		return nil, fmt.Errorf("Dilithium3 public and private keys do not form a pair")
	}
	return &InMemoryDilithiumSigner{
		publicKey:  cloneBytes(publicKey),
		privateKey: cloneBytes(privateKey),
	}, nil
}

// NewGeneratedDilithiumSigner creates a signer with fresh Dilithium3 key material.
func NewGeneratedDilithiumSigner() (*InMemoryDilithiumSigner, error) {
	keyPair, err := GenerateDilithium3KeyPair()
	if err != nil {
		return nil, err
	}
	return NewInMemoryDilithiumSigner(keyPair.PublicKey, keyPair.PrivateKey)
}

func (s *InMemoryDilithiumSigner) Sign(msg []byte) ([]byte, error) {
	return SignDilithium3(s.privateKey, msg)
}

func (s *InMemoryDilithiumSigner) PublicKey() []byte {
	return cloneBytes(s.publicKey)
}
