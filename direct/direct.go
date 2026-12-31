// Package direct protects records with an externally managed AES-256 key,
// a detached 96-bit nonce and a ciphertext ending in a 128-bit GCM tag.
// It does not wrap keys, parse SEV1 or fall back to another record format.
// Callers select the key and supply the exact authenticated ownership bytes.
package direct

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"
	"reflect"
)

// Errors do not include key material, authenticated data or record contents.
var (
	ErrConfiguration = errors.New("direct: invalid key, plaintext limit or randomness source")
	ErrBinding       = errors.New("direct: missing ownership binding")
	ErrSize          = errors.New("direct: plaintext exceeds configured limit")
	ErrInvalidRecord = errors.New("direct: invalid or unauthenticated record")
	ErrRandomness    = errors.New("direct: nonce generation failed")
)

// Cipher holds a single expanded key. Open is safe concurrently with all
// operations. Concurrent Seal calls require a concurrency-safe random source.
type Cipher struct {
	aead      cipher.AEAD
	maximum   int
	readNonce func([]byte) error
}

// String hides the key schedule and the random source.
func (Cipher) String() string { return "direct.Cipher{redacted}" }

// GoString redacts diagnostic Go syntax too.
func (c Cipher) GoString() string { return c.String() }

// New binds a 32-byte key to a positive plaintext byte limit and a borrowed
// cryptographic random source (use crypto/rand.Reader). Key bytes may be
// cleared after construction. Rotate before 2^32 seals per key across all
// writers. Never reuse this key for a different protocol.
func New(key []byte, maximum int, random io.Reader) (*Cipher, error) {
	if len(key) != 32 || maximum <= 0 || uint64(maximum) > (1<<36)-32 || maximum > int(^uint(0)>>1)-16 || missing(random) {
		return nil, ErrConfiguration
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrConfiguration
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrConfiguration
	}
	// Do not expose a caller's reader state through diagnostic formatting of
	// an enclosing value, which can bypass String and GoString.
	readNonce := func(nonce []byte) error {
		_, err := io.ReadFull(random, nonce)
		return err
	}
	return &Cipher{aead: aead, maximum: maximum, readNonce: readNonce}, nil
}

func missing(reader io.Reader) bool {
	if reader == nil {
		return true
	}
	value := reflect.ValueOf(reader)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return value.IsNil()
	case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Array, reflect.String,
		reflect.Struct, reflect.UnsafePointer:
		fallthrough
	default:
		return false
	}
}

// Formatting a wrapper with %#v can expose even unexported fields. Keep
// only a matcher so diagnostics cannot walk into the reader error.
type nonceError struct{ matches func(error) bool }

func (nonceError) Error() string      { return ErrRandomness.Error() }
func (e nonceError) GoString() string { return e.Error() }

func (e nonceError) Is(target error) bool {
	return target == ErrRandomness || e.matches(target)
}

// Seal reads one fresh nonce and returns independent caller-owned slices.
// Nonempty binding is authenticated verbatim, not stored; include every trusted
// ownership field in it. Empty bindings return ErrBinding. Only complete records are returned. Randomness
// failures match ErrRandomness and the underlying error via errors.Is.
func (c *Cipher) Seal(plaintext, binding []byte) (nonce, ciphertext []byte, err error) {
	if c == nil || c.aead == nil {
		return nil, nil, ErrConfiguration
	}
	if len(binding) == 0 {
		return nil, nil, ErrBinding
	}
	if len(plaintext) > c.maximum {
		return nil, nil, ErrSize
	}
	nonce = make([]byte, c.aead.NonceSize())
	if err = c.readNonce(nonce); err != nil {
		clear(nonce)
		cause := err
		return nil, nil, &nonceError{matches: func(target error) bool { return errors.Is(cause, target) }}
	}
	return nonce, c.aead.Seal(nil, nonce, plaintext, binding), nil
}

// Open returns newly allocated plaintext only after authenticating the
// complete record against the supplied nonempty binding. Wrong keys, malformed sizes
// and binding mismatches all return ErrInvalidRecord without plaintext.
func (c *Cipher) Open(nonce, ciphertext, binding []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, ErrConfiguration
	}
	if len(binding) == 0 || len(nonce) != c.aead.NonceSize() || len(ciphertext) < c.aead.Overhead() || len(ciphertext)-c.aead.Overhead() > c.maximum {
		return nil, ErrInvalidRecord
	}
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, binding)
	if err != nil {
		clear(plaintext)
		return nil, ErrInvalidRecord
	}
	return plaintext, nil
}
