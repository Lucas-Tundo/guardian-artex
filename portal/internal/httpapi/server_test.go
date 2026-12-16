// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/portal/internal/config"
	"github.com/Autumn-27/artex/portal/internal/engine"
	"github.com/Autumn-27/artex/portal/internal/mockartex"
	"github.com/Autumn-27/artex/portal/internal/store"
	"github.com/Autumn-27/artex/portal/internal/verify"
)

func TestFluxoCompleto(t *testing.T) {
	st, srv, mock := newPortal(t, false)
	defer mock.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	c := client(t)

	post(t, c, ts.URL+"/api/webhooks/kiwify?token=hook-token-teste", map[string]any{
		"order_id": "ord-1", "order_status": "paid", "webhook_event_type": "order_approved",
		"Product":  map[string]any{"product_id": "p1"},
		"Customer": map[string]any{"full_name": "Ana Silva", "email": "ana@loja.test", "CPF": "12345678901"},
	}, http.StatusOK)

	if postStatus(t, c, ts.URL+"/api/webhooks/kiwify?token=errado", map[string]any{"order_status": "paid"}, http.StatusUnauthorized) != http.StatusUnauthorized {
		t.Fatal("token")
	}

	csrf := getCSRF(t, c, ts.URL)
	postAuth(t, c, ts.URL+"/api/auth/codigo", csrf, map[string]string{"email": "ana@loja.test"}, http.StatusOK)
	code := devCode(t, c, ts.URL, "ana@loja.test")
	res := postAuth(t, c, ts.URL+"/api/auth/entrar", csrf, map[string]string{"email": "ana@loja.test", "codigo": code}, http.StatusOK)
	csrf = res["csrf"].(string)

	// Sem o cabeçalho, a ação é recusada.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/verificacoes", strings.NewReader(`{"url":"https://loja.exemplo.invalid"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("csrf: %d", resp.StatusCode)
	}

	for _, raw := range []string{"http://127.0.0.1/", "http://10.0.0.1/", "http://localhost/admin", "http://169.254.169.254/"} {
		r := postAuth(t, c, ts.URL+"/api/verificacoes", csrf, map[string]string{"url": raw}, http.StatusBadRequest)
		if _, ok := r["erro"]; !ok {
			t.Fatalf("%s aceito: %v", raw, r)
		}
	}

	created := postAuth(t, c, ts.URL+"/api/verificacoes", csrf, map[string]string{"url": "https://app.loja.exemplo.invalid/painel"}, http.StatusCreated)
	id := created["id"].(string)
	if created["codigo_verificacao"] == "" {
		t.Fatal("sem codigo de prova")
	}
	postAuth(t, c, ts.URL+"/api/verificacoes/"+id+"/termo", csrf, map[string]any{
		"nome": "Ana Silva", "documento": "123.456.789-09", "empresa": "Loja da Ana", "aceito": true,
	}, http.StatusOK)
	// Sem prova, não começa.
	postAuth(t, c, ts.URL+"/api/verificacoes/"+id+"/comecar", csrf, map[string]any{}, http.StatusConflict)

	srv.Verify = dnsOK(created["codigo_verificacao"].(string))
	postAuth(t, c, ts.URL+"/api/verificacoes/"+id+"/provar", csrf, map[string]any{}, http.StatusOK)
	postAuth(t, c, ts.URL+"/api/verificacoes/"+id+"/comecar", csrf, map[string]any{}, http.StatusOK)

	var done map[string]any
	for i := 0; i < 6; i++ {
		done = getJSON(t, c, ts.URL+"/api/verificacoes/"+id)
		if done["status"] == "concluido" {
			break
		}
	}
	if done["status"] != "concluido" {
		t.Fatalf("status %v", done["status"])
	}
	if strings.Contains(mustJSON(done), "ARTEX") || strings.Contains(mustJSON(done), "artex") {
		t.Fatal("o nome do motor vazou para o cliente")
	}
	nota, _ := done["nota"].(float64)
	if nota != 69 {
		t.Fatalf("nota %v", done["nota"])
	}
	htmlRes, err := c.Get(ts.URL + "/api/verificacoes/" + id + "/relatorio.html")
	if err != nil {
		t.Fatal(err)
	}
	htmlBody, _ := io.ReadAll(htmlRes.Body)
	htmlRes.Body.Close()
	if !bytes.Contains(htmlBody, []byte("guard")) || bytes.Contains(htmlBody, []byte("ARTEX")) {
		t.Fatal("html")
	}
	pdfRes, err := c.Get(ts.URL + "/api/verificacoes/" + id + "/relatorio.pdf")
	if err != nil {
		t.Fatal(err)
	}
	pdfBody, _ := io.ReadAll(pdfRes.Body)
	pdfRes.Body.Close()
	if !bytes.HasPrefix(pdfBody, []byte("%PDF")) || bytes.Contains(pdfBody, []byte("ARTEX")) {
		t.Fatal("pdf")
	}
	n, err := st.AuditCount("verificacao_iniciada")
	if err != nil || n < 1 {
		t.Fatalf("auditoria %d %v", n, err)
	}

	// A cota do período acabou.
	second := postAuth(t, c, ts.URL+"/api/verificacoes", csrf, map[string]string{"codigo": "function x(){ eval(input) }"}, http.StatusCreated)
	sid := second["id"].(string)
	postAuth(t, c, ts.URL+"/api/verificacoes/"+sid+"/termo", csrf, map[string]any{"nome": "Ana Silva", "aceito": true}, http.StatusOK)
	blocked := postAuth(t, c, ts.URL+"/api/verificacoes/"+sid+"/comecar", csrf, map[string]any{}, http.StatusPaymentRequired)
	if blocked["erro"] == "" {
		t.Fatal("cota")
	}

	admin := &http.Client{}
	areq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/admin/cota", strings.NewReader(`{"email":"ana@loja.test","quantidade":1,"nota":"cortesia"}`))
	areq.Header.Set("Authorization", "Bearer admin-token-teste")
	areq.Header.Set("Content-Type", "application/json")
	ares, err := admin.Do(areq)
	if err != nil || ares.StatusCode != http.StatusOK {
		t.Fatalf("grant %v %v", ares, err)
	}
	ares.Body.Close()

	postAuth(t, c, ts.URL+"/api/verificacoes/"+sid+"/comecar", csrf, map[string]any{}, http.StatusOK)
	var codeDone map[string]any
	for i := 0; i < 6; i++ {
		codeDone = getJSON(t, c, ts.URL+"/api/verificacoes/"+sid)
		if codeDone["status"] == "concluido" {
			break
		}
	}
	if codeDone["status"] != "concluido" {
		t.Fatalf("codigo %v", codeDone["status"])
	}
	if !strings.Contains(mustJSON(codeDone), "eval") && !strings.Contains(mustJSON(codeDone), "executa texto") {
		t.Fatalf("achado de codigo ausente: %s", mustJSON(codeDone))
	}

	post(t, c, ts.URL+"/api/webhooks/kiwify?token=hook-token-teste", map[string]any{
		"order_id": "ord-1", "order_status": "refunded", "webhook_event_type": "order_refunded",
		"Customer": map[string]any{"email": "ana@loja.test"},
	}, http.StatusOK)
	me, err := c.Get(ts.URL + "/api/eu")
	if err != nil {
		t.Fatal(err)
	}
	me.Body.Close()
	if me.StatusCode != http.StatusUnauthorized {
		t.Fatalf("conta reembolsada ainda entra: %d", me.StatusCode)
	}

	demo, err := c.Get(ts.URL + "/demo")
	if err != nil {
		t.Fatal(err)
	}
	demoBody, _ := io.ReadAll(demo.Body)
	demo.Body.Close()
	if !bytes.Contains(demoBody, []byte("guard")) {
		t.Fatal("demo")
	}
	_ = context.Background()
}

func TestFalhaDeEmailNaoMudaRespostaNemVazaCodigo(t *testing.T) {
	st, srv, mock := newPortal(t, false)
	defer mock.Close()
	srv.Cfg.SMTPPassword = "segredo-smtp"
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	srv.Mail = func(_, _, body string) error {
		return fmt.Errorf("501 Bad sender address syntax %s %s", body, srv.Cfg.SMTPPassword)
	}
	if _, err := st.EnableUser("ana@loja.test", "Ana Silva", "", "admin", ""); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	c := client(t)
	csrf := getCSRF(t, c, ts.URL)
	res := postAuth(t, c, ts.URL+"/api/auth/codigo", csrf, map[string]string{"email": "ana@loja.test"}, http.StatusOK)
	if res["mensagem"] != "Se este e-mail tiver acesso, enviamos um código." {
		t.Fatalf("resposta %v", res)
	}
	code, err := st.LatestDevMail("ana@loja.test")
	if err != nil || len(code) != 6 {
		t.Fatal(err)
	}
	logged := buf.String()
	if !strings.Contains(logged, "falha ao enviar e-mail de entrada") {
		t.Fatalf("sem log: %s", logged)
	}
	if strings.Contains(logged, code) || strings.Contains(logged, "segredo-smtp") {
		t.Fatalf("vazou segredo: %s", logged)
	}
	if !strings.Contains(logged, "[oculto]") {
		t.Fatalf("não ocultou: %s", logged)
	}
}

func TestEgressForaDoTermoNaoGastaCota(t *testing.T) {
	st, srv, mock := newPortal(t, true)
	defer mock.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	c := client(t)
	_, _ = st.EnableUser("ana@loja.test", "Ana", "", "admin", "")
	csrf := getCSRF(t, c, ts.URL)
	postAuth(t, c, ts.URL+"/api/auth/codigo", csrf, map[string]string{"email": "ana@loja.test"}, http.StatusOK)
	code := devCode(t, c, ts.URL, "ana@loja.test")
	res := postAuth(t, c, ts.URL+"/api/auth/entrar", csrf, map[string]string{"email": "ana@loja.test", "codigo": code}, http.StatusOK)
	csrf = res["csrf"].(string)
	created := postAuth(t, c, ts.URL+"/api/verificacoes", csrf, map[string]string{"url": "https://app.loja.exemplo.invalid"}, http.StatusCreated)
	id := created["id"].(string)
	postAuth(t, c, ts.URL+"/api/verificacoes/"+id+"/termo", csrf, map[string]any{
		"nome": "Ana Silva", "documento": "12345678901", "aceito": true,
	}, http.StatusOK)
	srv.Verify = dnsOK(created["codigo_verificacao"].(string))
	postAuth(t, c, ts.URL+"/api/verificacoes/"+id+"/provar", csrf, map[string]any{}, http.StatusOK)
	postAuth(t, c, ts.URL+"/api/verificacoes/"+id+"/comecar", csrf, map[string]any{}, http.StatusServiceUnavailable)
	got := getJSON(t, c, ts.URL+"/api/verificacoes/"+id)
	if got["status"] != "pronto" {
		t.Fatalf("status %v", got["status"])
	}
	me := getJSON(t, c, ts.URL+"/api/eu")
	cota := me["cota"].(map[string]any)
	if cota["disponiveis"].(float64) != 1 {
		t.Fatalf("cota gasta indevidamente: %v", cota)
	}
}

func newPortal(t *testing.T, badEgress bool) (*store.Store, *Server, *mockartex.Server) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mock := mockartex.New(true, badEgress)
	mock.Password = "senha-de-teste"
	cfg := config.Config{
		Env: "test", Secret: "segredo-de-teste-bem-longo", AdminToken: "admin-token-teste",
		WebhookToken: "hook-token-teste", QuotaChecks: 1, QuotaWindow: 30 * 24 * time.Hour,
		CookieSecure: "0", CookieSameSite: "lax", FrameAncestors: "'self'", DevMailbox: true,
	}
	srv := &Server{
		Store: st, Cfg: cfg,
		Engine: &engine.Engine{URL: mock.URL, User: "ARTEX", Password: "senha-de-teste"},
		Verify: &verify.Verifier{
			LookupTXT: func(context.Context, string) ([]string, error) { return nil, context.Canceled },
			Fetch:     func(context.Context, string) (string, error) { return "", context.Canceled },
		},
		Now: time.Now,
	}
	return st, srv, mock
}

func dnsOK(token string) *verify.Verifier {
	val := strings.TrimPrefix(token, "guardian-verify=")
	return &verify.Verifier{
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			return []string{"guardian-verify=" + val + " no " + name}, nil
		},
		Fetch: func(context.Context, string) (string, error) { return "", context.Canceled },
	}
}

func client(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar}
}

func getCSRF(t *testing.T, c *http.Client, base string) string {
	t.Helper()
	res, err := c.Get(base + "/api/csrf")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out["csrf"].(string)
}

func devCode(t *testing.T, c *http.Client, base, email string) string {
	t.Helper()
	res, err := c.Get(base + "/api/dev/correio?email=" + email)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]string
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || out["codigo"] == "" {
		t.Fatalf("correio %v %v", out, err)
	}
	return out["codigo"]
}

func post(t *testing.T, c *http.Client, url string, body any, want int) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	res, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	if res.StatusCode != want {
		t.Fatalf("%s: %d %v", url, res.StatusCode, out)
	}
	return out
}

func postStatus(t *testing.T, c *http.Client, url string, body any, want int) int {
	t.Helper()
	b, _ := json.Marshal(body)
	res, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != want {
		t.Fatalf("%s: %d", url, res.StatusCode)
	}
	return res.StatusCode
}

func postAuth(t *testing.T, c *http.Client, url, csrf string, body any, want int) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	if res.StatusCode != want {
		t.Fatalf("%s: %d %v", url, res.StatusCode, out)
	}
	return out
}

func getJSON(t *testing.T, c *http.Client, url string) map[string]any {
	t.Helper()
	res, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d %v", url, res.StatusCode, out)
	}
	return out
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
