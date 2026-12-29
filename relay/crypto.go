package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func newID() string {
	return hex.EncodeToString(randomBytes(8))
}

func newJoinSecret() string {
	return hex.EncodeToString(randomBytes(16))
}

func newToken() string {
	return base64.RawURLEncoding.EncodeToString(randomBytes(32))
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// matches compares a presented secret with a stored SHA-256 hex digest in constant time.
func matches(secret, digest string) bool {
	if len(digest) != 64 {
		return false
	}
	expected, err := hex.DecodeString(digest)
	if err != nil || len(expected) != sha256.Size {
		return false
	}
	actual := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare(actual[:], expected) == 1
}
