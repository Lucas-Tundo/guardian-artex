// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestProvaDNS(t *testing.T) {
	v := &Verifier{
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			if name == "_guardian.loja.exemplo.invalid" {
				return []string{"guardian-verify=abc123"}, nil
			}
			return nil, context.Canceled
		},
		Fetch: func(context.Context, string) (string, error) {
			t.Fatal("não deveria buscar o arquivo")
			return "", nil
		},
	}
	got, err := v.Prove(context.Background(), "loja.exemplo.invalid", "abc123")
	if err != nil || got != "dns-txt" {
		t.Fatalf("%s %v", got, err)
	}
}

func TestBuscaRecusaIPPrivado(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	v := New()
	v.LookupIP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := v.Fetch(context.Background(), srv.URL); err == nil || hit {
		t.Fatalf("err=%v hit=%v", err, hit)
	}
}
