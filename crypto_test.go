// Package crypto tests Kwantro's post-quantum cryptographic wrappers and serialization rules.
package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestDilithium3SignVerifyRoundTrip(t *testing.T) {
	keyPair, err := GenerateDilithium3KeyPair()
	if err != nil {
		t.Fatalf("GenerateDilithium3KeyPair() error = %v", err)
	}
	message := []byte("kwantro phase one transaction envelope")
	signature, err := SignDilithium3(keyPair.PrivateKey, message)
	if err != nil {
		t.Fatalf("SignDilithium3() error = %v", err)
	}
	if !VerifyDilithium3(keyPair.PublicKey, message, signature) {
		t.Fatal("VerifyDilithium3() rejected a valid signature")
	}
	tampered := append([]byte(nil), message...)
	tampered[0] ^= 0x80
	if VerifyDilithium3(keyPair.PublicKey, tampered, signature) {
		t.Fatal("VerifyDilithium3() accepted a signature over a tampered message")
	}
}

func TestKyber768EncapsulateDecapsulateRoundTrip(t *testing.T) {
	keyPair, err := GenerateKyber768KeyPair()
	if err != nil {
		t.Fatalf("GenerateKyber768KeyPair() error = %v", err)
	}
	ciphertext, senderSecret, err := EncapsulateKyber768(keyPair.PublicKey)
	if err != nil {
		t.Fatalf("EncapsulateKyber768() error = %v", err)
	}
	receiverSecret, err := DecapsulateKyber768(keyPair.PrivateKey, ciphertext)
	if err != nil {
		t.Fatalf("DecapsulateKyber768() error = %v", err)
	}
	if !bytes.Equal(senderSecret, receiverSecret) {
		t.Fatalf("shared secrets differ: sender=%s receiver=%s", hex.EncodeToString(senderSecret), hex.EncodeToString(receiverSecret))
	}
}

func TestKeySerialization(t *testing.T) {
	dilithium, err := GenerateDilithium3KeyPair()
	if err != nil {
		t.Fatalf("GenerateDilithium3KeyPair() error = %v", err)
	}
	serializedDilithium := SerializeDilithium3Key(dilithium.PublicKey)
	decodedDilithium, err := DeserializeDilithium3Key(serializedDilithium)
	if err != nil {
		t.Fatalf("DeserializeDilithium3Key() error = %v", err)
	}
	if !bytes.Equal(decodedDilithium, dilithium.PublicKey) {
		t.Fatal("Dilithium3 serialization did not preserve public key bytes")
	}
	if _, err := DeserializeKyber768Key(serializedDilithium); err == nil {
		t.Fatal("DeserializeKyber768Key() accepted a Dilithium3 prefix")
	}

	kyber, err := GenerateKyber768KeyPair()
	if err != nil {
		t.Fatalf("GenerateKyber768KeyPair() error = %v", err)
	}
	serializedKyber := SerializeKyber768Key(kyber.PublicKey)
	decodedKyber, err := DeserializeKyber768Key(serializedKyber)
	if err != nil {
		t.Fatalf("DeserializeKyber768Key() error = %v", err)
	}
	if !bytes.Equal(decodedKyber, kyber.PublicKey) {
		t.Fatal("Kyber768 serialization did not preserve public key bytes")
	}
}

func TestAddressDerivation(t *testing.T) {
	keyPair, err := GenerateDilithium3KeyPair()
	if err != nil {
		t.Fatalf("GenerateDilithium3KeyPair() error = %v", err)
	}
	address := AddressFromDilithiumPublicKey(keyPair.PublicKey)
	if len(address) != AddressLength {
		t.Fatalf("address length = %d, want %d", len(address), AddressLength)
	}
	sum := BLAKE3Sum256(keyPair.PublicKey)
	if !bytes.Equal(address[:], sum[:AddressLength]) {
		t.Fatal("address is not BLAKE3(public-key)[0:20]")
	}
}

func TestInMemoryDilithiumSigner(t *testing.T) {
	signer, err := NewGeneratedDilithiumSigner()
	if err != nil {
		t.Fatalf("NewGeneratedDilithiumSigner() error = %v", err)
	}
	message := []byte("validator vote")
	signature, err := signer.Sign(message)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if !VerifyDilithium3(signer.PublicKey(), message, signature) {
		t.Fatal("signer produced an invalid signature")
	}
}

func BenchmarkDilithium3Verify(b *testing.B) {
	keyPair, err := GenerateDilithium3KeyPair()
	if err != nil {
		b.Fatalf("GenerateDilithium3KeyPair() error = %v", err)
	}
	message := bytes.Repeat([]byte{0xA5}, 512)
	signature, err := SignDilithium3(keyPair.PrivateKey, message)
	if err != nil {
		b.Fatalf("SignDilithium3() error = %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !VerifyDilithium3(keyPair.PublicKey, message, signature) {
			b.Fatal("valid signature rejected")
		}
	}
}
