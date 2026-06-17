// Package crypto wraps ML-DSA-65 signing for Kwantro validators, accounts, and transactions.
package crypto

import (
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	Dilithium3PublicKeySize  = mldsa65.PublicKeySize
	Dilithium3PrivateKeySize = mldsa65.PrivateKeySize
	Dilithium3SignatureSize  = mldsa65.SignatureSize
)

type Dilithium3KeyPair struct {
	PublicKey  []byte
	PrivateKey []byte
}

// GenerateDilithium3KeyPair creates a Dilithium3 key pair using the system CSPRNG.
func GenerateDilithium3KeyPair() (Dilithium3KeyPair, error) {
	publicKey, privateKey, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return Dilithium3KeyPair{}, err
	}
	return Dilithium3KeyPair{
		PublicKey:  cloneBytes(publicKey.Bytes()),
		PrivateKey: cloneBytes(privateKey.Bytes()),
	}, nil
}

// SignDilithium3 signs msg with a raw Dilithium3 private key.
func SignDilithium3(privateKey, msg []byte) ([]byte, error) {
	sk, err := parseDilithium3PrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	signature := make([]byte, Dilithium3SignatureSize)
	mldsa65.SignTo(sk, msg, signature)
	return signature, nil
}

// VerifyDilithium3 checks a Dilithium3 signature against a raw public key and message.
func VerifyDilithium3(publicKey, msg, signature []byte) bool {
	if len(signature) != Dilithium3SignatureSize {
		return false
	}
	pk, err := parseDilithium3PublicKey(publicKey)
	if err != nil {
		return false
	}
	return mldsa65.Verify(pk, msg, signature)
}

func parseDilithium3PublicKey(raw []byte) (*mldsa65.PublicKey, error) {
	if len(raw) != Dilithium3PublicKeySize {
		return nil, fmt.Errorf("%w: Dilithium3 public key is %d bytes, want %d", ErrInvalidKeyLength, len(raw), Dilithium3PublicKeySize)
	}
	var publicKey mldsa65.PublicKey
	if err := publicKey.UnmarshalBinary(raw); err != nil {
		return nil, err
	}
	return &publicKey, nil
}

func parseDilithium3PrivateKey(raw []byte) (*mldsa65.PrivateKey, error) {
	if len(raw) != Dilithium3PrivateKeySize {
		return nil, fmt.Errorf("%w: Dilithium3 private key is %d bytes, want %d", ErrInvalidKeyLength, len(raw), Dilithium3PrivateKeySize)
	}
	var privateKey mldsa65.PrivateKey
	if err := privateKey.UnmarshalBinary(raw); err != nil {
		return nil, err
	}
	return &privateKey, nil
}
