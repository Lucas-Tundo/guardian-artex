// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package mail

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/portal/internal/config"
)

func TestFromAddressSeparaNomeDoEnvelope(t *testing.T) {
	env, header, err := fromAddress("guardIAn <acesso@growthlifeclub.com.br>", "")
	if err != nil {
		t.Fatal(err)
	}
	if env != "acesso@growthlifeclub.com.br" {
		t.Fatalf("envelope %q", env)
	}
	if !strings.Contains(header, "guardIAn") || !strings.Contains(header, "<acesso@growthlifeclub.com.br>") {
		t.Fatalf("cabeçalho %q", header)
	}
	if strings.Contains(env, "guardIAn") || strings.Contains(env, "<") {
		t.Fatalf("envelope com nome: %q", env)
	}

	env, header, err = fromAddress("Verificação <acesso@growthlifeclub.com.br>", "")
	if err != nil {
		t.Fatal(err)
	}
	if env != "acesso@growthlifeclub.com.br" {
		t.Fatalf("envelope %q", env)
	}
	if !strings.Contains(header, "=?utf-8?") {
		t.Fatalf("nome com acento sem RFC 2047: %q", header)
	}

	env, header, err = fromAddress("", "acesso@growthlifeclub.com.br")
	if err != nil || env != "acesso@growthlifeclub.com.br" || !strings.Contains(header, env) {
		t.Fatalf("fallback %q %q %v", env, header, err)
	}
	if _, _, err := fromAddress("guardIAn <nao-e-email>", ""); err == nil {
		t.Fatal("aceitou remetente inválido")
	}
}

func TestSendUsaEnderecoPuroNoEnvelope(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go serveSMTP(ln, got)

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	err = Send(config.Config{
		SMTPHost: "127.0.0.1",
		SMTPPort: port,
		SMTPFrom: "guardIAn <acesso@growthlifeclub.com.br>",
	}, Message{To: "ana@loja.test", Subject: "codigo", Body: "seu código é 123456\n"})
	if err != nil {
		t.Fatal(err)
	}
	data := <-got
	if !strings.Contains(data, "MAIL FROM:<acesso@growthlifeclub.com.br>") {
		t.Fatalf("MAIL FROM:\n%s", data)
	}
	if strings.Contains(data, "MAIL FROM:<guardIAn") {
		t.Fatalf("nome no envelope:\n%s", data)
	}
	if !strings.Contains(data, "guardIAn") || !strings.Contains(data, "<acesso@growthlifeclub.com.br>") {
		t.Fatalf("From:\n%s", data)
	}
}

func TestSendPorta465UsaTLS(t *testing.T) {
	cert := selfSigned(t, "127.0.0.1")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go serveSMTP(ln, got)

	orig := dialImplicit
	t.Cleanup(func() { dialImplicit = orig })
	dialImplicit = func(host, addr string) (net.Conn, error) {
		if !strings.HasSuffix(addr, ":465") {
			t.Errorf("porta 465 discou %s", addr)
		}
		return tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: host})
	}
	err = Send(config.Config{
		SMTPHost:     "127.0.0.1",
		SMTPPort:     "465",
		SMTPUser:     "resend",
		SMTPPassword: "segredo-do-smtp",
		SMTPFrom:     "guardIAn <acesso@growthlifeclub.com.br>",
	}, Message{To: "ana@loja.test", Subject: "codigo", Body: "oi"})
	if err != nil {
		t.Fatal(err)
	}
	data := <-got
	if !strings.Contains(data, "MAIL FROM:<acesso@growthlifeclub.com.br>") || !strings.Contains(data, "AUTH") {
		t.Fatalf("tls:\n%s", data)
	}
	if strings.Contains(data, "segredo-do-smtp") {
		t.Fatal("senha em claro na transcrição")
	}
}

func serveSMTP(ln net.Listener, got chan<- string) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	var transcript strings.Builder
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	write := func(s string) {
		rw.WriteString(s)
		rw.Flush()
	}
	write("220 ready\r\n")
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			break
		}
		transcript.WriteString(line)
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
			write("250-ready\r\n250 AUTH PLAIN\r\n")
		case strings.HasPrefix(up, "AUTH"):
			write("235 ok\r\n")
		case strings.HasPrefix(up, "MAIL FROM"), strings.HasPrefix(up, "RCPT TO"):
			write("250 ok\r\n")
		case strings.HasPrefix(up, "DATA"):
			write("354 go\r\n")
			for {
				l, err := rw.ReadString('\n')
				if err != nil {
					got <- transcript.String()
					return
				}
				transcript.WriteString(l)
				if l == ".\r\n" {
					break
				}
			}
			write("250 queued\r\n")
		case strings.HasPrefix(up, "QUIT"):
			write("221 bye\r\n")
			got <- transcript.String()
			return
		default:
			write("250 ok\r\n")
		}
	}
	got <- transcript.String()
}

func selfSigned(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP(host)},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
