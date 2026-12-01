package crypto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRandomBytes(t *testing.T) {
	a, b := RandomBytes(32), RandomBytes(32)
	if len(a) != 32 || len(b) != 32 {
		t.Fatalf("lengths %d, %d; want 32", len(a), len(b))
	}
	if bytes.Equal(a, b) {
		t.Fatal("two random values are equal")
	}
}

func TestRandomDigits(t *testing.T) {
	if got := RandomDigits(8); len(got) != 8 {
		t.Fatalf("RandomDigits(8) = %q", got)
	}

	// Every digit should appear about equally often. With 200,000 digits each
	// is expected 20,000 times (standard deviation ~134), so ±5% is ~7 sigma.
	const n = 200_000
	var counts [10]int
	for _, c := range RandomDigits(n) {
		if c < '0' || c > '9' {
			t.Fatalf("non-digit %q", c)
		}
		counts[c-'0']++
	}
	for d, c := range counts {
		if c < n/10*95/100 || c > n/10*105/100 {
			t.Errorf("digit %d appeared %d times, want about %d: %v", d, c, n/10, counts)
		}
	}
}

func TestPasswordHashing(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash %q does not use the planned Argon2id parameters", hash)
	}
	if strings.Contains(hash, "correct horse") {
		t.Fatal("hash contains the password")
	}

	for pw, want := range map[string]bool{
		"correct horse battery staple":  true,
		"correct horse battery staple ": false,
		"Correct horse battery staple":  false,
		"":                              false,
	} {
		if ok, err := VerifyPassword(pw, hash); err != nil || ok != want {
			t.Errorf("VerifyPassword(%q) = %v, %v; want %v", pw, ok, err, want)
		}
	}

	again, _ := HashPassword("correct horse battery staple")
	if again == hash {
		t.Fatal("same password hashed twice gives the same hash: salt is not random")
	}
	if _, err := VerifyPassword("x", "not-a-phc-hash"); err == nil {
		t.Fatal("malformed hash should return an error")
	}
}

func TestPINHashingUsesPepper(t *testing.T) {
	pepper := bytes.Repeat([]byte{1}, 32)
	hash, err := HashPIN(pepper, "482915")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyPIN(pepper, "482915", hash); err != nil || !ok {
		t.Fatalf("correct PIN rejected: %v, %v", ok, err)
	}
	if ok, _ := VerifyPIN(pepper, "482916", hash); ok {
		t.Fatal("wrong PIN accepted")
	}
	if ok, _ := VerifyPIN(bytes.Repeat([]byte{2}, 32), "482915", hash); ok {
		t.Fatal("PIN verified without the right pepper: the database alone would be enough")
	}
	// The stored hash must not be a plain Argon2id hash of the PIN itself.
	if ok, _ := VerifyPassword("482915", hash); ok {
		t.Fatal("PIN hash is not peppered")
	}
}

func TestMACAndEqual(t *testing.T) {
	k1, k2 := []byte("key-one"), []byte("key-two")
	msg := []byte("challenge-id:123456")

	if !Equal(MAC(k1, msg), MAC(k1, msg)) {
		t.Fatal("MAC is not deterministic")
	}
	if Equal(MAC(k1, msg), MAC(k2, msg)) {
		t.Fatal("MAC does not depend on the key")
	}
	if Equal(MAC(k1, msg), MAC(k1, []byte("challenge-id:123457"))) {
		t.Fatal("MAC does not depend on the message")
	}
	if len(MAC(k1, msg)) != 32 {
		t.Fatal("HMAC-SHA256 should be 32 bytes")
	}
	if Equal([]byte("abc"), []byte("abcd")) {
		t.Fatal("different lengths compared equal")
	}
}

func newTestCipher(t *testing.T, fill byte) *Cipher {
	t.Helper()
	c, err := NewCipher(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCipherRoundTrip(t *testing.T) {
	c := newTestCipher(t, 7)
	secret := []byte("JBSWY3DPEHPK3PXP")

	ct := c.Encrypt(secret, "totp_credentials", "user-1")
	if !bytes.HasPrefix(ct, []byte("v1:")) {
		t.Fatalf("missing key version prefix: %q", ct[:3])
	}
	if bytes.Contains(ct, secret) {
		t.Fatal("ciphertext contains the plaintext")
	}
	got, err := c.Decrypt(ct, "totp_credentials", "user-1")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip = %q, %v", got, err)
	}

	if bytes.Equal(ct, c.Encrypt(secret, "totp_credentials", "user-1")) {
		t.Fatal("two encryptions are identical: nonce is not random")
	}
	if got, err := c.Decrypt(c.Encrypt(nil, "t", "id"), "t", "id"); err != nil || len(got) != 0 {
		t.Fatalf("empty plaintext round trip = %q, %v", got, err)
	}
}

func TestCipherRejectsTamperingAndMovedCiphertexts(t *testing.T) {
	c := newTestCipher(t, 7)
	ct := c.Encrypt([]byte("kyc document bytes"), "kyc_documents", "doc-1")

	// Flip one bit at every position after the prefix: nonce, ciphertext and tag.
	for i := len("v1:"); i < len(ct); i++ {
		bad := bytes.Clone(ct)
		bad[i] ^= 0x01
		if _, err := c.Decrypt(bad, "kyc_documents", "doc-1"); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("tampered byte %d was accepted (err %v)", i, err)
		}
	}

	cases := []struct {
		name       string
		ciphertext []byte
		recordType string
		recordID   string
		key        byte
		want       error
	}{
		{"other row", ct, "kyc_documents", "doc-2", 7, ErrDecrypt},
		{"other record type", ct, "totp_credentials", "doc-1", 7, ErrDecrypt},
		{"shifted boundary", c.Encrypt([]byte("x"), "ab", "c"), "a", "bc", 7, ErrDecrypt},
		{"wrong key", ct, "kyc_documents", "doc-1", 8, ErrDecrypt},
		{"truncated", ct[:len(ct)-1], "kyc_documents", "doc-1", 7, ErrDecrypt},
		{"only the prefix", []byte("v1:"), "kyc_documents", "doc-1", 7, ErrDecrypt},
		{"unknown version", append([]byte("v2:"), ct[3:]...), "kyc_documents", "doc-1", 7, ErrUnknownKeyVersion},
		{"no prefix", ct[3:], "kyc_documents", "doc-1", 7, ErrUnknownKeyVersion},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newTestCipher(t, tc.key).Decrypt(tc.ciphertext, tc.recordType, tc.recordID); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNewCipherRequires32ByteKey(t *testing.T) {
	for _, n := range []int{0, 16, 24, 31, 33} {
		if _, err := NewCipher(make([]byte, n)); !errors.Is(err, ErrKeySize) {
			t.Errorf("key of %d bytes: got %v, want ErrKeySize", n, err)
		}
	}
}
