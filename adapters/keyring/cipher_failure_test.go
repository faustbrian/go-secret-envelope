package keyring

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"testing"

	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
)

const fipsOnlyWrappedKeyEnv = "KEYRING_FIPS_ONLY_WRAPPED_KEY"

func cipherFailureProvider(t *testing.T) (*Provider, secretenvelope.Context) {
	t.Helper()
	provider, err := New(map[string][]byte{"location-metadata-v1": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	encryptionContext, err := secretenvelope.NewContext(map[string]string{"purpose": "vendor-metadata"})
	if err != nil {
		t.Fatal(err)
	}
	return provider, encryptionContext
}

func TestProviderReturnsErrorWhenCipherCannotBeBuilt(t *testing.T) {
	t.Parallel()

	provider, encryptionContext := cipherFailureProvider(t)
	dataKey, err := provider.GenerateDataKey(context.Background(), "location-metadata-v1", encryptionContext)
	if err != nil {
		t.Fatal(err)
	}
	provider.cipherFailure = errors.New("gcm unavailable")
	if _, err := provider.GenerateDataKey(context.Background(), "location-metadata-v1", encryptionContext); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("GenerateDataKey() error = %v, want ErrInvalidKeyring", err)
	}
	if _, err := provider.DecryptDataKey(context.Background(), "location-metadata-v1", dataKey.EncryptedDataKey(), encryptionContext); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("DecryptDataKey() error = %v, want ErrInvalidKeyring", err)
	}
}

// TestProviderReturnsErrorUnderFIPSOnlyMode proves the real failure: since Go
// 1.24, GODEBUG=fips140=only makes cipher.NewGCM reject caller-supplied nonces.
func TestProviderReturnsErrorUnderFIPSOnlyMode(t *testing.T) {
	if encoded := os.Getenv(fipsOnlyWrappedKeyEnv); encoded != "" {
		provider, encryptionContext := cipherFailureProvider(t)
		if _, err := provider.GenerateDataKey(context.Background(), "location-metadata-v1", encryptionContext); !errors.Is(err, ErrInvalidKeyring) {
			t.Fatalf("GenerateDataKey() error = %v, want ErrInvalidKeyring", err)
		}
		wrapped, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := provider.DecryptDataKey(context.Background(), "location-metadata-v1", wrapped, encryptionContext); !errors.Is(err, ErrInvalidKeyring) {
			t.Fatalf("DecryptDataKey() error = %v, want ErrInvalidKeyring", err)
		}
		return
	}

	provider, encryptionContext := cipherFailureProvider(t)
	dataKey, err := provider.GenerateDataKey(context.Background(), "location-metadata-v1", encryptionContext)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProviderReturnsErrorUnderFIPSOnlyMode$", "-test.count=1")
	command.Env = append(os.Environ(), "GODEBUG=fips140=only", fipsOnlyWrappedKeyEnv+"="+hex.EncodeToString(dataKey.EncryptedDataKey()))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("FIPS 140-only helper failed: %v\n%s", err, output)
	}
}
