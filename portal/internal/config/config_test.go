// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package config

import "testing"

func TestProducaoRecusaAtalhos(t *testing.T) {
	c := Config{Env: "production", Secret: "1234567890123456", Mock: true, WebhookToken: "t", PublicURL: "https://g.example"}
	if err := c.Validate(); err == nil {
		t.Fatal("mock em producao")
	}
	c.Mock = false
	c.DevMailbox = true
	if err := c.Validate(); err == nil {
		t.Fatal("correio local em producao")
	}
	c.DevMailbox = false
	c.SkipVerify = true
	if err := c.Validate(); err == nil {
		t.Fatal("pular prova em producao")
	}
}
