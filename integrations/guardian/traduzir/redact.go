// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package traduzir

import "regexp"

var redactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)\s*:\s*).+$`), "${1}[OCULTO]"},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]{8,}`), "$1 [OCULTO]"},
	{regexp.MustCompile(`\beyJ[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]*`), "[JWT OCULTO]"},
	{regexp.MustCompile(`(?i)("?(?:password|passwd|senha|secret|token|api_?key|access_?key|client_?secret|service_?role)"?\s*[:=]\s*"?)[^"\s&,;]{3,}`), "${1}[OCULTO]"},
	{regexp.MustCompile(`\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b|\bsk-[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}\b`), "[CHAVE OCULTA]"},
	{regexp.MustCompile(`\b[A-Fa-f0-9]{40,}\b`), "[HEX OCULTO]"},
	{regexp.MustCompile(`[A-Za-z0-9+/_-]{48,}={0,2}`), "[VALOR OCULTO]"},
}

// Redact hides credentials and long opaque values in free text.
func Redact(s string) string {
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}
