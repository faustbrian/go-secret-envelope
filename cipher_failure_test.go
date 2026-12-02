package secretenvelope

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"testing"
)

const fipsOnlyEnvelopeEnv = "SECRETENVELOPE_FIPS_ONLY_ENVELOPE"

func cipherFailureFixture(t *testing.T) (*recordingProvider, EncryptRequest) {
	t.Helper()
	encryptionContext, err := NewContext(map[string]string{"service": "location"})
	if err != nil {
		t.Fatal(err)
	}
	provider := &recordingProvider{
		plaintextKey: bytes.Repeat([]byte{0x42}, DataKeySize),
		encryptedKey: []byte("wrapped"),
		resolvedKey:  "alias/location-contracts",
	}
	return provider, EncryptRequest{
		Plaintext:    []byte("secret"),
		KeyReference: "alias/location-contracts",
		Context:      encryptionContext,
	}
}

func requireCipherUnavailable(t *testing.T, operation string, err error) {
	t.Helper()
	if !errors.Is(err, errCipherUnavailable) || err.Error() != "secret envelope "+operation+" failed" {
		t.Fatalf("%s error = %v, want sanitized cipher failure", operation, err)
	}
}

func TestServiceReturnsErrorWhenCipherCannotBeBuilt(t *testing.T) {
	t.Parallel()

	provider, request := cipherFailureFixture(t)
	service, err := NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := service.Encrypt(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	service.cipherFailure = errors.New("gcm unavailable")
	_, err = service.Encrypt(context.Background(), request)
	requireCipherUnavailable(t, "encrypt", err)
	if len(provider.generatedPlaintextKey) != DataKeySize || !allZero(provider.generatedPlaintextKey) {
		t.Fatal("failed Encrypt did not zeroize the generated plaintext data key")
	}
	_, err = service.Decrypt(context.Background(), DecryptRequest{Envelope: envelope, Context: request.Context})
	requireCipherUnavailable(t, "decrypt", err)
	if len(provider.decryptedPlaintextKey) != DataKeySize || !allZero(provider.decryptedPlaintextKey) {
		t.Fatal("failed Decrypt did not zeroize the decrypted plaintext data key")
	}
}

// TestServiceReturnsErrorUnderFIPSOnlyMode proves the real failure: since Go
// 1.24, GODEBUG=fips140=only makes cipher.NewGCM reject caller-supplied nonces.
func TestServiceReturnsErrorUnderFIPSOnlyMode(t *testing.T) {
	if encoded := os.Getenv(fipsOnlyEnvelopeEnv); encoded != "" {
		provider, request := cipherFailureFixture(t)
		service, err := NewService(provider)
		if err != nil {
			t.Fatal(err)
		}
		_, err = service.Encrypt(context.Background(), request)
		requireCipherUnavailable(t, "encrypt", err)
		raw, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := ParseEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		_, err = service.Decrypt(context.Background(), DecryptRequest{Envelope: envelope, Context: request.Context})
		requireCipherUnavailable(t, "decrypt", err)
		return
	}

	provider, request := cipherFailureFixture(t)
	service, err := NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := service.Encrypt(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := envelope.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestServiceReturnsErrorUnderFIPSOnlyMode$", "-test.count=1")
	command.Env = append(os.Environ(), "GODEBUG=fips140=only", fipsOnlyEnvelopeEnv+"="+hex.EncodeToString(encoded))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("FIPS 140-only helper failed: %v\n%s", err, output)
	}
}
