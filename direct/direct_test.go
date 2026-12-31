package direct_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/faustbrian/go-secret-envelope/v2/direct"
)

func TestDetachedCompatibility(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	binding := []byte("\x00\x00\x00\x03one\x00two")
	for _, payload := range [][]byte{nil, []byte("12345678")} {
		nonce := make([]byte, 12)
		rand.Read(nonce)
		legacy := prior.Seal(nil, nonce, payload, binding)
		reader, err := direct.New(key, 8, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		got, err := reader.Open(nonce, legacy, binding)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatal("historical record failed")
		}
		out, sealed, err := reader.Seal(payload, binding)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := prior.Open(nil, out, sealed, binding)
		if err != nil || !bytes.Equal(decoded, payload) {
			t.Fatal("previous reader failed")
		}
		for _, bad := range []struct{ n, c, a []byte }{
			{out[:11], sealed, binding}, {append(bytes.Clone(out), 0), sealed, binding},
			{out, sealed[:15], binding}, {out, sealed, []byte("another")},
			{out, append(bytes.Clone(sealed), 0), binding},
		} {
			if p, e := reader.Open(bad.n, bad.c, bad.a); p != nil || !errors.Is(e, direct.ErrInvalidRecord) {
				t.Fatal("accepted invalid record")
			}
		}
	}
}

type markedReader string

func (markedReader) Read(p []byte) (int, error) { return rand.Read(p) }

type diagnostic string

func (d diagnostic) Error() string { return string(d) }

type failingReader struct {
	err   error
	reads int
}

func (r *failingReader) Read([]byte) (int, error) { r.reads++; return 0, r.err }

func TestNoPartialOutput(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	var absent *failingReader
	for _, input := range []io.Reader{nil, absent} {
		if _, err := direct.New(key, 1, input); err == nil {
			t.Fatal("missing randomness")
		}
	}
	cause := diagnostic("private diagnostic")
	source := &failingReader{err: cause}
	c, err := direct.New(key, 1, source)
	if err != nil {
		t.Fatal(err)
	}
	n, b, err := c.Seal(nil, []byte("binding"))
	if n != nil || b != nil || !errors.Is(err, direct.ErrRandomness) || !errors.Is(err, cause) || fmt.Sprintf("%#v", err) != direct.ErrRandomness.Error() || err.Error() != direct.ErrRandomness.Error() {
		t.Fatal("entropy failure not isolated")
	}
	for _, wrapped := range []error{fmt.Errorf("read nonce: %w", err), errors.Join(err)} {
		if bytes.Contains([]byte(fmt.Sprintf("%#v", wrapped)), []byte(cause)) {
			t.Fatal("wrapped error disclosed reader state")
		}
	}
	if n, b, err = c.Seal([]byte("ab"), []byte("binding")); n != nil || b != nil || !errors.Is(err, direct.ErrSize) || source.reads != 1 {
		t.Fatal("limit not enforced before read")
	}
}

func TestConcurrentOwnership(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	c, err := direct.New(key, 1, markedReader("private diagnostic"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := direct.New(key, 1, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	for _, v := range []any{c, *c} {
		if fmt.Sprintf("%#v", v) != "direct.Cipher{redacted}" || fmt.Sprint(v) != "direct.Cipher{redacted}" {
			t.Fatal("cipher not redacted")
		}
	}
	if bytes.Contains([]byte(fmt.Sprintf("%#v", struct{ cipher direct.Cipher }{*c})), []byte("private diagnostic")) {
		t.Fatal("embedded cipher exposed reader state")
	}
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			a := []byte("owner")
			n, b, e := c.Seal([]byte{7}, a)
			if e != nil {
				t.Error(e)
				return
			}
			p, e := other.Open(n, b, a)
			if e != nil || !bytes.Equal(p, []byte{7}) {
				t.Error("round trip failed")
			}
			b[0] ^= 1
			if p, e := c.Open(n, b, a); p != nil || !errors.Is(e, direct.ErrInvalidRecord) {
				t.Error("altered record accepted")
			}
		})
	}
	group.Wait()
}

func TestConfigurationAndAuthentication(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	for _, size := range []int{0, 16, 24, 31, 33} {
		if _, err := direct.New(make([]byte, size), 8, rand.Reader); !errors.Is(err, direct.ErrConfiguration) {
			t.Fatal("invalid key size")
		}
	}
	for _, limit := range []int{-1, 0, int(^uint(0) >> 1)} {
		if _, err := direct.New(key, limit, rand.Reader); !errors.Is(err, direct.ErrConfiguration) {
			t.Fatal("invalid maximum")
		}
	}
	c, err := direct.New(key, 9, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binding := []byte("owner")
	n, b, err := c.Seal([]byte("123456789"), binding)
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{8, 9} {
		candidate := bytes.Clone(key)
		if limit == 9 {
			candidate[0] ^= 1
		}
		reader, e := direct.New(candidate, limit, rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		if p, e := reader.Open(n, b, binding); p != nil || !errors.Is(e, direct.ErrInvalidRecord) {
			t.Fatal("wrong key or oversized record")
		}
	}
	var empty direct.Cipher
	for _, zero := range []*direct.Cipher{nil, &empty} {
		if _, _, e := zero.Seal(nil, binding); !errors.Is(e, direct.ErrConfiguration) {
			t.Fatal("invalid writer")
		}
		if _, e := zero.Open(n, b, binding); !errors.Is(e, direct.ErrConfiguration) {
			t.Fatal("invalid reader")
		}
	}
}

func TestBindingRequired(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	c, err := direct.New(key, 1, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]byte{nil, {}} {
		if n, b, e := c.Seal(nil, a); n != nil || b != nil || !errors.Is(e, direct.ErrBinding) {
			t.Fatal("missing owner")
		}
	}
}

func TestInterruptedNonceRead(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	c, err := direct.New(key, 1, bytes.NewReader(make([]byte, 11)))
	if err != nil {
		t.Fatal(err)
	}
	if n, b, e := c.Seal(nil, []byte("owner")); n != nil || b != nil || !errors.Is(e, io.ErrUnexpectedEOF) || !errors.Is(e, direct.ErrRandomness) {
		t.Fatal("published incomplete record")
	}
}

// Exercise the storage boundary with arbitrary detached fields. A malformed
// record never returns a partial value, even on a short nonce or missing tag.
func FuzzOpen(f *testing.F) {
	key := make([]byte, 32)
	rand.Read(key)
	c, err := direct.New(key, 1024, rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add(make([]byte, 12), make([]byte, 16), []byte("owner"))
	f.Fuzz(func(t *testing.T, nonce, record, binding []byte) {
		plaintext, e := c.Open(nonce, record, binding)
		if e != nil {
			if plaintext != nil || !errors.Is(e, direct.ErrInvalidRecord) {
				t.Fatal("unexpected output on failure")
			}
			return
		}
		if len(plaintext) > 1024 || len(binding) == 0 || len(nonce) != 12 || len(record) != len(plaintext)+16 {
			t.Fatal("invalid record admitted")
		}
	})
}
