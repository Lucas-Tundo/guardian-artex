// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package config reads the portal's environment. Secrets stay here, on the
// server; nothing in this package is sent to the browser.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the process configuration.
type Config struct {
	Env            string
	Bind           string
	DB             string
	Secret         string
	AdminToken     string
	WebhookToken   string
	ProductIDs     []string
	PublicURL      string
	ArtexURL       string
	ArtexUser      string
	ArtexPassword  string
	ArtexToken     string
	QuotaChecks    int
	QuotaWindow    time.Duration
	Mock           bool
	DevMailbox     bool
	SkipVerify     bool
	CookieSecure   string // auto, 1, 0
	CookieSameSite string // lax, strict, none
	TrustProxy     bool
	FrameAncestors string
	SMTPHost       string
	SMTPPort       string
	SMTPUser       string
	SMTPPassword   string
	SMTPFrom       string
}

// FromEnv loads configuration. Production refuses the local-only switches.
func FromEnv() (Config, error) {
	c := Config{
		Env:            getenv("GUARDIAN_ENV", "development"),
		Bind:           getenv("GUARDIAN_BIND", "127.0.0.1:8790"),
		DB:             getenv("GUARDIAN_DB", "portal.db"),
		Secret:         os.Getenv("GUARDIAN_SECRET"),
		AdminToken:     os.Getenv("GUARDIAN_ADMIN_TOKEN"),
		WebhookToken:   os.Getenv("KIWIFY_WEBHOOK_TOKEN"),
		PublicURL:      strings.TrimRight(os.Getenv("GUARDIAN_PUBLIC_URL"), "/"),
		ArtexURL:       getenv("ARTEX_URL", "http://127.0.0.1:8787"),
		ArtexUser:      getenv("ARTEX_USER", "ARTEX"),
		ArtexPassword:  os.Getenv("ARTEX_PASSWORD"),
		ArtexToken:     os.Getenv("ARTEX_TOKEN"),
		CookieSecure:   getenv("GUARDIAN_COOKIE_SECURE", "auto"),
		CookieSameSite: getenv("GUARDIAN_COOKIE_SAMESITE", "lax"),
		TrustProxy:     os.Getenv("GUARDIAN_TRUST_PROXY") == "1",
		FrameAncestors: getenv("GUARDIAN_FRAME_ANCESTORS", "'self' https://*.kiwify.com.br https://*.kiwify.com"),
		SMTPHost:       os.Getenv("SMTP_HOST"),
		SMTPPort:       getenv("SMTP_PORT", "587"),
		SMTPUser:       os.Getenv("SMTP_USER"),
		SMTPPassword:   os.Getenv("SMTP_PASSWORD"),
		SMTPFrom:       os.Getenv("SMTP_FROM"),
		Mock:           os.Getenv("GUARDIAN_MOCK") == "1",
		DevMailbox:     os.Getenv("GUARDIAN_DEV_MAILBOX") == "1",
		SkipVerify:     os.Getenv("GUARDIAN_DEV_SKIP_VERIFY") == "1",
	}
	if c.Secret == "" {
		c.Secret = os.Getenv("ARTEX_SECRET_KEY")
	}
	n, err := strconv.Atoi(getenv("GUARDIAN_QUOTA_CHECKS", "1"))
	if err != nil || n < 0 || n > 1000 {
		return Config{}, fmt.Errorf("GUARDIAN_QUOTA_CHECKS invalido")
	}
	c.QuotaChecks = n
	days, err := strconv.Atoi(getenv("GUARDIAN_QUOTA_WINDOW_DAYS", "30"))
	if err != nil || days < 1 || days > 366 {
		return Config{}, fmt.Errorf("GUARDIAN_QUOTA_WINDOW_DAYS invalido")
	}
	c.QuotaWindow = time.Duration(days) * 24 * time.Hour
	if ids := strings.TrimSpace(os.Getenv("KIWIFY_PRODUCT_IDS")); ids != "" {
		for _, id := range strings.Split(ids, ",") {
			id = strings.TrimSpace(id)
			if id != "" {
				c.ProductIDs = append(c.ProductIDs, id)
			}
		}
	}
	switch c.CookieSameSite {
	case "lax", "strict", "none":
	default:
		return Config{}, fmt.Errorf("GUARDIAN_COOKIE_SAMESITE deve ser lax, strict ou none")
	}
	if c.CookieSameSite == "none" && c.CookieSecure == "0" {
		return Config{}, fmt.Errorf("SameSite=None exige cookie Secure")
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Validate applies the production safety rules.
func (c Config) Validate() error {
	if len(c.Secret) < 16 {
		return fmt.Errorf("defina GUARDIAN_SECRET com pelo menos 16 caracteres")
	}
	if c.Env == "production" {
		switch {
		case c.Mock:
			return fmt.Errorf("GUARDIAN_MOCK nao pode ficar ligado em producao")
		case c.DevMailbox:
			return fmt.Errorf("GUARDIAN_DEV_MAILBOX nao pode ficar ligado em producao")
		case c.SkipVerify:
			return fmt.Errorf("GUARDIAN_DEV_SKIP_VERIFY nao pode ficar ligado em producao")
		case c.WebhookToken == "":
			return fmt.Errorf("defina KIWIFY_WEBHOOK_TOKEN em producao")
		case c.PublicURL == "":
			return fmt.Errorf("defina GUARDIAN_PUBLIC_URL em producao (https://…)")
		}
	}
	return nil
}

// WindowDays is the quota window length in days, for the UI.
func (c Config) WindowDays() int {
	d := int(c.QuotaWindow / (24 * time.Hour))
	if d < 1 {
		return 1
	}
	return d
}

func getenv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}
