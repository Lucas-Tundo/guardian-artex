// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package mail sends the login code. When SMTP is not configured the portal
// can keep the code in a local mailbox for development; that mailbox is
// refused in production.
package mail

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/mail"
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
// SMTP_FROM may be "Nome <email>". The envelope (MAIL FROM) is only the
// address; the header keeps the display name, encoded per RFC 2047 when
// it is not ASCII. Port 465 speaks TLS from the first byte; other ports
// use the usual connection, which upgrades with STARTTLS when offered.
func Send(cfg config.Config, m Message) error {
	if strings.TrimSpace(cfg.SMTPHost) == "" {
		return fmt.Errorf("smtp ausente")
	}
	envelope, header, err := fromAddress(cfg.SMTPFrom, cfg.SMTPUser)
	if err != nil {
		return err
	}
	to := strings.TrimSpace(m.To)
	if to == "" || strings.ContainsAny(to, "\r\n") || strings.ContainsAny(m.Subject, "\r\n") {
		return fmt.Errorf("destinatário inválido")
	}
	port := cfg.SMTPPort
	if port == "" {
		port = "587"
	}
	raw := message(header, to, m.Subject, m.Body)
	addr := net.JoinHostPort(cfg.SMTPHost, port)
	var auth smtp.Auth
	if cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPHost)
	}
	if port == "465" {
		return sendImplicitTLS(cfg.SMTPHost, addr, auth, envelope, to, raw)
	}
	return smtp.SendMail(addr, auth, envelope, []string{to}, raw)
}

// dialImplicit opens an SMTPS connection. Tests replace it to point at a
// local TLS listener without binding port 465.
var dialImplicit = func(host, addr string) (net.Conn, error) {
	return tls.Dial("tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
}

// fromAddress splits a mailbox into the bare address (envelope) and the
// header value. fallback is used when raw is empty, typically SMTP_USER.
func fromAddress(raw, fallback string) (envelope, header string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = strings.TrimSpace(fallback)
	}
	if raw == "" {
		return "", "", fmt.Errorf("remetente SMTP ausente")
	}
	addr, err := mail.ParseAddress(raw)
	if err != nil || addr.Address == "" {
		return "", "", fmt.Errorf("remetente SMTP inválido")
	}
	return addr.Address, addr.String(), nil
}

func message(from, to, subject, body string) []byte {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\n", "\r\n")
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\r\n") {
		b.WriteString("\r\n")
	}
	return []byte(b.String())
}

func sendImplicitTLS(host, addr string, auth smtp.Auth, envelope, to string, raw []byte) error {
	conn, err := dialImplicit(host, addr)
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(envelope); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
