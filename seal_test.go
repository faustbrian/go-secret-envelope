package secretenvelope

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func sealTestService(t *testing.T) (*Service, *recordingProvider) {
	t.Helper()
	provider := &recordingProvider{
		plaintextKey: bytes.Repeat([]byte{0x42}, DataKeySize),
		encryptedKey: []byte("wrapped-data-key"),
		resolvedKey:  "column-v1",
	}
	service, err := NewService(provider)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return service, provider
}

func columnBinding(t *testing.T, row string) Context {
	t.Helper()
	binding, err := NewContext(map[string]string{
		"table": "customers", "column": "api_token", "row": row,
	})
	if err != nil {
		t.Fatalf("NewContext() error = %v", err)
	}
	return binding
}

func TestSealAndOpenRoundTripAColumnValue(t *testing.T) {
	t.Parallel()

	service, provider := sealTestService(t)
	binding := columnBinding(t, "42")
	plaintext := []byte("sk_live_secret")

	sealed, err := service.Seal(context.Background(), "column-v1", binding, plaintext)
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	if bytes.Contains(sealed, plaintext) {
		t.Fatal("sealed bytes contain the plaintext")
	}
	if !allZero(provider.generatedPlaintextKey) {
		t.Fatal("Seal left the generated data key in memory")
	}
	parsed, err := ParseEnvelope(sealed)
	if err != nil || parsed.KeyReference() != "column-v1" {
		t.Fatalf("Seal() output is not a SEV1 envelope: reference %q, error %v", parsed.KeyReference(), err)
	}

	opened, err := service.Open(context.Background(), binding, sealed)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("Open() = %q, want %q", opened, plaintext)
	}
	if !allZero(provider.decryptedPlaintextKey) {
		t.Fatal("Open left the decrypted data key in memory")
	}
}

// The recording provider ignores the binding when unwrapping, so this proves
// the payload's own GCM authentication rejects a value moved to another row.
func TestOpenRejectsADifferentBinding(t *testing.T) {
	t.Parallel()

	service, _ := sealTestService(t)
	sealed, err := service.Seal(context.Background(), "column-v1", columnBinding(t, "42"), []byte("secret"))
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	for name, binding := range map[string]Context{
		"other row":    columnBinding(t, "43"),
		"other column": mustContext(t, map[string]string{"table": "customers", "column": "webhook_secret", "row": "42"}),
		"extra entry":  mustContext(t, map[string]string{"table": "customers", "column": "api_token", "row": "42", "tenant": "a"}),
	} {
		opened, err := service.Open(context.Background(), binding, sealed)
		if !errors.Is(err, ErrAuthentication) || opened != nil {
			t.Errorf("%s: Open() = %q, %v, want nil and ErrAuthentication", name, opened, err)
		}
	}
}

func TestOpenRejectsTamperedAndMalformedEncodings(t *testing.T) {
	t.Parallel()

	service, _ := sealTestService(t)
	binding := columnBinding(t, "42")
	sealed, err := service.Seal(context.Background(), "column-v1", binding, []byte("secret"))
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0x01

	tests := []struct {
		name    string
		encoded []byte
		want    error
	}{
		{"tampered tag", tampered, ErrAuthentication},
		{"truncated", sealed[:len(sealed)-1], ErrInvalidEnvelope},
		{"empty", nil, ErrInvalidEnvelope},
		{"wrong magic", append([]byte("XEV1"), sealed[4:]...), ErrInvalidEnvelope},
	}
	for _, test := range tests {
		opened, err := service.Open(context.Background(), binding, test.encoded)
		if !errors.Is(err, test.want) || opened != nil {
			t.Errorf("%s: Open() = %q, %v, want nil and %v", test.name, opened, err, test.want)
		}
	}
}

func TestSealAndOpenRejectInvalidRequests(t *testing.T) {
	t.Parallel()

	service, _ := sealTestService(t)
	binding := columnBinding(t, "42")
	sealed, err := service.Seal(context.Background(), "column-v1", binding, []byte("secret"))
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	var nilService *Service
	var nilContext context.Context

	sealCases := []struct {
		name      string
		service   *Service
		ctx       context.Context
		reference string
		binding   Context
		plaintext []byte
		want      error
	}{
		{"nil service", nilService, context.Background(), "column-v1", binding, []byte("x"), ErrServiceRequired},
		{"nil context", service, nilContext, "column-v1", binding, []byte("x"), ErrInvalidRequest},
		{"empty plaintext", service, context.Background(), "column-v1", binding, nil, ErrInvalidRequest},
		{"empty reference", service, context.Background(), "", binding, []byte("x"), ErrInvalidRequest},
		{"zero binding", service, context.Background(), "column-v1", Context{}, []byte("x"), ErrInvalidRequest},
	}
	for _, test := range sealCases {
		encoded, err := test.service.Seal(test.ctx, test.reference, test.binding, test.plaintext)
		if !errors.Is(err, test.want) || encoded != nil {
			t.Errorf("Seal(%s) = %v, %v, want nil and %v", test.name, encoded, err, test.want)
		}
	}

	openCases := []struct {
		name    string
		service *Service
		ctx     context.Context
		binding Context
		encoded []byte
		want    error
	}{
		{"nil service", nilService, context.Background(), binding, sealed, ErrServiceRequired},
		{"nil context", service, nilContext, binding, sealed, ErrInvalidRequest},
		{"zero binding", service, context.Background(), Context{}, sealed, ErrInvalidRequest},
		{"zero binding before parsing", service, context.Background(), Context{}, []byte("garbage"), ErrInvalidRequest},
	}
	for _, test := range openCases {
		opened, err := test.service.Open(test.ctx, test.binding, test.encoded)
		if !errors.Is(err, test.want) || opened != nil {
			t.Errorf("Open(%s) = %q, %v, want nil and %v", test.name, opened, err, test.want)
		}
	}
}

func TestSealAndOpenKeepProviderErrorsSecretSafe(t *testing.T) {
	t.Parallel()

	working, _ := sealTestService(t)
	binding := columnBinding(t, "42")
	sealed, err := working.Seal(context.Background(), "column-v1", binding, []byte("secret"))
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	service, err := NewService(failingProvider{err: errors.New("token=provider-secret")})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if _, err := service.Seal(context.Background(), "column-v1", binding, []byte("x")); !errors.Is(err, ErrKeyProvider) ||
		err.Error() != "secret envelope encrypt failed" {
		t.Errorf("Seal(provider failure) error = %v", err)
	}
	if _, err := service.Open(context.Background(), binding, sealed); !errors.Is(err, ErrKeyProvider) ||
		err.Error() != "secret envelope decrypt failed" {
		t.Errorf("Open(provider failure) error = %v", err)
	}
}

func mustContext(t *testing.T, values map[string]string) Context {
	t.Helper()
	binding, err := NewContext(values)
	if err != nil {
		t.Fatalf("NewContext() error = %v", err)
	}
	return binding
}
