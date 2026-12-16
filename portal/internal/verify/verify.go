// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package verify checks that the buyer controls the domain they asked to
// test, either by a DNS TXT record or by a file on that exact site.
// The file fetch refuses private, loopback and link-local addresses.
package verify

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Autumn-27/artex/portal/internal/ssrf"
	"golang.org/x/net/publicsuffix"
)

const prefix = "guardian-verify="

// Verifier looks up TXT records and, if needed, fetches the well-known file.
type Verifier struct {
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	LookupIP  func(ctx context.Context, host string) ([]netip.Addr, error)
	Fetch     func(ctx context.Context, rawURL string) (string, error)
}

// New uses the system resolver and a client that pins the dialed address.
func New() *Verifier {
	r := net.DefaultResolver
	v := &Verifier{}
	v.LookupTXT = func(ctx context.Context, name string) ([]string, error) {
		return r.LookupTXT(ctx, name)
	}
	v.LookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return r.LookupNetIP(ctx, "ip", host)
	}
	v.Fetch = v.safeFetch
	return v
}

// Prove returns the method that matched: "dns-txt" or "arquivo-well-known".
func (v *Verifier) Prove(ctx context.Context, host, token string) (string, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	token = strings.TrimSpace(token)
	if host == "" || token == "" {
		return "", fmt.Errorf("faltou o endereço ou o código")
	}
	names := []string{host, "_guardian." + host}
	if reg, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && reg != host {
		names = append(names, reg, "_guardian."+reg)
	}
	for _, name := range names {
		txts, err := v.LookupTXT(ctx, name)
		if err != nil {
			continue
		}
		if recordsMatch(txts, token) {
			return "dns-txt", nil
		}
	}
	body, err := v.Fetch(ctx, "https://"+host+"/.well-known/guardian-verify.txt")
	if err != nil {
		return "", fmt.Errorf("ainda não encontrei o código no DNS nem no arquivo do site")
	}
	if bodyMatch(body, token) {
		return "arquivo-well-known", nil
	}
	return "", fmt.Errorf("o arquivo está no ar, mas o código dentro dele não confere")
}

func recordsMatch(txts []string, token string) bool {
	for _, t := range txts {
		if bodyMatch(t, token) {
			return true
		}
	}
	return false
}

func bodyMatch(body, token string) bool {
	for _, line := range strings.Split(body, "\n") {
		line = strings.Trim(strings.TrimSpace(line), `"'`)
		if line == token || line == prefix+token || strings.Contains(line, prefix+token) {
			return true
		}
	}
	return false
}

func (v *Verifier) safeFetch(ctx context.Context, rawURL string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy: nil, // never honor HTTP_PROXY for this fetch
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := v.LookupIP(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("não encontrei esse endereço")
			}
			if err := ssrf.IPsAllowed(ips); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          1,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "guardIAn-verificacao")
	req.Header.Set("Accept", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", fmt.Errorf("o arquivo não pode redirecionar")
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("o arquivo não respondeu")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	return string(b), nil
}
