// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package ssrf

import (
	"net/netip"
	"testing"
)

func TestParseSiteURL(t *testing.T) {
	ok, err := ParseSiteURL("https://www.minhaloja.com.br/painel")
	if err != nil || ok != "www.minhaloja.com.br" {
		t.Fatalf("url boa: %q %v", ok, err)
	}
	if host, err := ParseSiteURL("minhaloja.com.br"); err != nil || host != "minhaloja.com.br" {
		t.Fatalf("sem esquema: %q %v", host, err)
	}
	bad := []string{
		"http://127.0.0.1/",
		"http://localhost/",
		"http://10.1.2.3/",
		"http://192.168.0.5/admin",
		"http://169.254.169.254/",
		"http://[::1]/",
		"http://user:senha@loja.com.br/",
		"ftp://loja.com.br/",
		"http://metadata.google.internal/",
		"http://impressora.local/",
		"http://revisao-estatica.invalid/",
		"http://2130706433/",
	}
	for _, raw := range bad {
		if _, err := ParseSiteURL(raw); err == nil {
			t.Errorf("aceitou %s", raw)
		}
	}
}

func TestIsPublic(t *testing.T) {
	if !IsPublic(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("8.8.8.8")
	}
	if !IsPublic(netip.MustParseAddr("2001:4860:4860::8888")) {
		t.Fatal("ipv6 publico")
	}
	blocked := []string{
		"127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.1.1",
		"100.64.0.1", "0.0.0.0", "255.255.255.255", "192.0.2.1", "198.51.100.1",
		"203.0.113.1", "224.0.0.1", "::1", "fc00::1", "fe80::1",
	}
	for _, s := range blocked {
		if IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("publico demais: %s", s)
		}
	}
	if err := IPsAllowed([]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}); err == nil {
		t.Fatal("mistura publico+privado deveria falhar")
	}
}
