// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package ssrf rejects targets that are not a public website. The portal
// fetches a verification file on the customer's domain; that fetch must not
// be aimed at the machine itself, a private network, or a link-local address.
package ssrf

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// ErrPrivate is the friendly refusal shown to the customer.
var ErrPrivate = fmt.Errorf("informe o endereço público do seu site, com https://")

var blockedSuffixes = []string{
	".local", ".localhost", ".internal", ".localdomain", ".lan", ".home",
	".arpa", ".intranet", ".corp", ".localnet",
}

var blockedHosts = map[string]bool{
	"localhost":                true,
	"localhost.localdomain":    true,
	"metadata.google.internal": true,
	"metadata.google":          true,
}

var blockedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// IsPublic reports whether ip is a globally routable unicast address.
func IsPublic(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range blockedNets {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// IPsAllowed rejects a DNS answer that contains anything non-public.
// One private address in the set is enough: a name that points both at a
// public host and at an internal one is not safe to fetch.
func IPsAllowed(ips []netip.Addr) error {
	if len(ips) == 0 {
		return fmt.Errorf("não encontrei esse endereço")
	}
	for _, ip := range ips {
		if !IsPublic(ip) {
			return ErrPrivate
		}
	}
	return nil
}

// ParseSiteURL accepts a public http(s) website address and returns the
// bare hostname (ASCII, no port). IP literals are refused: the check is
// bound to a domain the customer can prove they control.
func ParseSiteURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("escreva o endereço do site")
	}
	if len(raw) > 300 {
		return "", fmt.Errorf("esse endereço é longo demais")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("não entendi esse endereço")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("use um endereço que comece com https://")
	}
	if u.User != nil {
		return "", fmt.Errorf("tire o usuário e a senha do endereço")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", fmt.Errorf("não entendi esse endereço")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !IsPublic(ip) {
			return "", ErrPrivate
		}
		return "", fmt.Errorf("use o nome do site, não o número de IP")
	}
	if strings.Contains(host, " ") || strings.Contains(host, "\\") {
		return "", fmt.Errorf("não entendi esse endereço")
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil || ascii == "" {
		return "", fmt.Errorf("não entendi esse endereço")
	}
	ascii = strings.ToLower(ascii)
	if blockedHosts[ascii] || badSuffix(ascii) || allDigits(ascii) || strings.HasPrefix(ascii, "0x") {
		return "", ErrPrivate
	}
	if ascii == "revisao-estatica.invalid" {
		return "", fmt.Errorf("use o endereço de verdade do seu site")
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("não entendi esse endereço")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", fmt.Errorf("não entendi esse endereço")
			}
		}
	}
	if !strings.Contains(ascii, ".") || len(ascii) > 253 {
		return "", fmt.Errorf("escreva o endereço completo, como https://www.sualoja.com.br")
	}
	return ascii, nil
}

func badSuffix(host string) bool {
	for _, s := range blockedSuffixes {
		if host == s[1:] || strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

func allDigits(host string) bool {
	if host == "" {
		return false
	}
	for _, r := range host {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
