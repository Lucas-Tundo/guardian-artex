// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package mail sends the login code. When SMTP is not configured the portal
// can keep the code in a local mailbox for development; that mailbox is
// refused in production.
package mail

import (
	"fmt"
	"net/smtp"
	"strings"

	"github.com/Autumn-27/artex/portal/internal/config"
)

// Message is one login e-mail.
type Message struct {
	To      string
	Subject string
	Body    string
}

// Send delivers via SMTP when it is configured.
func Send(cfg config.Config, m Message) error {
	if cfg.SMTPHost == "" {
		return fmt.Errorf("smtp ausente")
	}
	from := cfg.SMTPFrom
	if from == "" {
		from = cfg.SMTPUser
	}
	addr := cfg.SMTPHost + ":" + cfg.SMTPPort
	var auth smtp.Auth
	if cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPHost)
	}
	body := strings.ReplaceAll(m.Body, "\n", "\r\n")
	msg := []byte("From: " + from + "\r\n" +
		"To: " + m.To + "\r\n" +
		"Subject: " + m.Subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"\r\n" + body + "\r\n")
	return smtp.SendMail(addr, auth, from, []string{m.To}, msg)
}
