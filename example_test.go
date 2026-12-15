package secretenvelope_test

import (
	"context"
	"crypto/rand"
	"fmt"

	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func Example() {
	wrappingKey := make([]byte, secretenvelope.DataKeySize)
	if _, err := rand.Read(wrappingKey); err != nil {
		panic(err)
	}
	provider, err := keyring.New(map[string][]byte{"customer-v1": wrappingKey})
	clear(wrappingKey)
	if err != nil {
		panic(err)
	}

	service, err := secretenvelope.NewService(provider)
	if err != nil {
		panic(err)
	}
	binding, err := secretenvelope.NewContext(map[string]string{
		"service": "example",
		"record":  "customer-42",
		"field":   "api-token",
	})
	if err != nil {
		panic(err)
	}

	envelope, err := service.Encrypt(context.Background(), secretenvelope.EncryptRequest{
		Plaintext:    []byte("secret"),
		KeyReference: "customer-v1",
		Context:      binding,
	})
	if err != nil {
		panic(err)
	}
	encoded, err := envelope.MarshalBinary()
	if err != nil {
		panic(err)
	}
	parsed, err := secretenvelope.ParseEnvelope(encoded)
	if err != nil {
		panic(err)
	}
	plaintext, err := service.Decrypt(context.Background(), secretenvelope.DecryptRequest{
		Envelope: parsed,
		Context:  binding,
	})
	if err != nil {
		panic(err)
	}

	fmt.Println(string(plaintext))
	// Output: secret
}

func ExampleService_Seal() {
	wrappingKey := make([]byte, secretenvelope.DataKeySize)
	if _, err := rand.Read(wrappingKey); err != nil {
		panic(err)
	}
	provider, err := keyring.New(map[string][]byte{"columns-v1": wrappingKey})
	clear(wrappingKey)
	if err != nil {
		panic(err)
	}
	service, err := secretenvelope.NewService(provider)
	if err != nil {
		panic(err)
	}
	rowBinding := func(rowID string) secretenvelope.Context {
		binding, err := secretenvelope.NewContext(map[string]string{
			"table": "customers", "column": "api_token", "row": rowID,
		})
		if err != nil {
			panic(err)
		}
		return binding
	}

	sealed, err := service.Seal(context.Background(), "columns-v1", rowBinding("42"), []byte("sk_live_secret"))
	if err != nil {
		panic(err)
	}
	plaintext, err := service.Open(context.Background(), rowBinding("42"), sealed)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))

	_, err = service.Open(context.Background(), rowBinding("43"), sealed)
	fmt.Println(err != nil)
	// Output:
	// sk_live_secret
	// true
}
