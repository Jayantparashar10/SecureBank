// Package crypto holds every cryptographic primitive the service uses:
// secure randomness, password and PIN hashing, HMAC and authenticated
// encryption. Feature code calls these instead of the standard library
// directly, so the parameters live in one place.
package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/alexedwards/argon2id"
)

// ---- Secure randomness (crypto/rand only; math/rand is never used) ----

// RandomBytes returns n bytes from the OS's secure random source.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error; it crashes on failure
	return b
}

// RandomDigits returns n uniformly random ASCII digits, for codes and IDs.
// Bytes 250–255 are discarded so every digit is equally likely (no modulo bias).
func RandomDigits(n int) string {
	out := make([]byte, 0, n)
	var b [1]byte
	for len(out) < n {
		_, _ = rand.Read(b[:])
		if b[0] < 250 {
			out = append(out, '0'+b[0]%10)
		}
	}
	return string(out)
}

// ---- Passwords and PINs (Argon2id) ----

// argonParams are OWASP's minimum for Argon2id: 19 MiB, 2 iterations, 1 lane.
var argonParams = &argon2id.Params{Memory: 19 * 1024, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// HashPassword returns an Argon2id hash in PHC string format with a random salt.
func HashPassword(password string) (string, error) {
	return argon2id.CreateHash(password, argonParams)
}

// VerifyPassword reports whether password matches hash, comparing in constant time.
func VerifyPassword(password, hash string) (bool, error) {
	return argon2id.ComparePasswordAndHash(password, hash)
}

// HashPIN hashes a 6-digit PIN. A PIN has only a million values, so it is
// first keyed with the server-side pepper: a stolen database alone is not
// enough to brute-force PINs offline.
func HashPIN(pepper []byte, pin string) (string, error) {
	return argon2id.CreateHash(pepperPIN(pepper, pin), argonParams)
}

// VerifyPIN reports whether pin matches hash under the given pepper.
func VerifyPIN(pepper []byte, pin, hash string) (bool, error) {
	return argon2id.ComparePasswordAndHash(pepperPIN(pepper, pin), hash)
}

func pepperPIN(pepper []byte, pin string) string {
	return hex.EncodeToString(MAC(pepper, []byte(pin)))
}

// ---- HMAC ----

// MAC returns HMAC-SHA256(key, msg). Used to store OTPs, recovery codes and
// tokens so the database never holds them in plain text.
func MAC(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg) // hash.Hash.Write never returns an error
	return m.Sum(nil)
}

// Equal compares two secrets in constant time.
func Equal(a, b []byte) bool {
	return hmac.Equal(a, b)
}

// ---- Authenticated encryption (AES-256-GCM) ----

// keyVersion prefixes every ciphertext so keys can be rotated later.
const keyVersion = "v1:"

var (
	ErrKeySize           = errors.New("encryption key must be 32 bytes")
	ErrUnknownKeyVersion = errors.New("ciphertext has an unknown key version")
	ErrDecrypt           = errors.New("ciphertext could not be decrypted")
)

// Cipher encrypts with AES-256-GCM using a fresh random 12-byte nonce per
// message. Random nonces are safe for far more messages than this app stores
// under one key (the limit is about 2^32).
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher returns a Cipher for a 32-byte key (DATA_ENCRYPTION_KEY).
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != 32 {
		return nil, ErrKeySize
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// Encrypt returns "v1:" + nonce + ciphertext + tag. The record type and ID are
// bound in as associated data, so a ciphertext copied to another row (or
// another kind of record) fails to decrypt.
func (c *Cipher) Encrypt(plaintext []byte, recordType, recordID string) []byte {
	nonce := RandomBytes(c.aead.NonceSize())
	out := append([]byte(keyVersion), nonce...)
	return c.aead.Seal(out, nonce, plaintext, associatedData(recordType, recordID))
}

// Decrypt reverses Encrypt. It fails if any byte was changed, or if the record
// type or ID differ from the ones used to encrypt.
func (c *Cipher) Decrypt(ciphertext []byte, recordType, recordID string) ([]byte, error) {
	body, ok := bytes.CutPrefix(ciphertext, []byte(keyVersion))
	if !ok {
		return nil, ErrUnknownKeyVersion
	}
	if len(body) < c.aead.NonceSize()+c.aead.Overhead() {
		return nil, ErrDecrypt
	}
	nonce, sealed := body[:c.aead.NonceSize()], body[c.aead.NonceSize():]
	plaintext, err := c.aead.Open(nil, nonce, sealed, associatedData(recordType, recordID))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// associatedData joins type and ID with a length prefix, so ("ab", "c") and
// ("a", "bc") can never produce the same bytes.
func associatedData(recordType, recordID string) []byte {
	return fmt.Appendf(nil, "%d:%s%s", len(recordType), recordType, recordID)
}
