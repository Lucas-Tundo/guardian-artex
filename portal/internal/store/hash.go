// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package store

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

func sha256String(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// HashSecret hashes a token with the server pepper.
func HashSecret(pepper, token string) string {
	sum := sha256.Sum256([]byte(pepper + "\n" + token))
	return hex.EncodeToString(sum[:])
}

// MatchHash compares two hex digests without leaking the length of the raw token.
func MatchHash(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
