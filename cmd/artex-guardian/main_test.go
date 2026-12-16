// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/integrations/guardian/termo"
)

// fakeArtex emulates the ARTEX endpoints the bridge uses.
type fakeArtex struct {
	mu          sync.Mutex
	egressExtra string
	company     map[string]any
	task        map[string]any
	paused      bool
	createdDesc string
}

func (f *fakeArtex) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != "/api/health" && r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(401)
		return
	}
	dec := func(v any) { _ = json.NewDecoder(r.Body).Decode(v) }
	out := func(code int, v any) { w.WriteHeader(code); _ = json.NewEncoder(w).Encode(v) }
	switch r.Method + " " + r.URL.Path {
	case "GET /api/health":
		out(200, map[string]bool{"ok": true})
	case "POST /api/companies":
		f.company = map[string]any{}
		dec(&f.company)
		out(201, map[string]any{"id": 7, "created": true, "scope_added": 4})
	case "POST /api/tasks":
		f.task = map[string]any{}
		dec(&f.task)
		f.createdDesc, _ = f.task["description"].(string)
		out(201, map[string]any{"id": "42", "status": "created"})
	case "GET /api/tasks/42":
		out(200, map[string]any{"id": "42", "status": "done", "company_ids": []int{7}, "target_gate": true, "turbo": false, "description": f.createdDesc})
	case "GET /api/tasks/42/egress":
		d := []string{"api.exemplo.com.br", "app.exemplo.com.br"}
		if f.egressExtra != "" {
			d = append(d, f.egressExtra)
		}
		out(200, map[string]any{"sandbox_mode": "required", "domains": d, "cidrs": []string{"198.51.100.0/24"}})
	case "POST /api/tasks/42/control":
		f.paused = true
		out(200, map[string]any{"ok": true})
	case "GET /api/exploration/findings":
		out(200, []map[string]any{{"id": "1", "finding_id": "11", "vulnclass": "idor", "name": "IDOR", "severity": "high", "status": "confirmed", "verification_status": "verified",
			"assets": []map[string]string{{"label": "GET https://api.exemplo.com.br/x/1"}}}})
	case "GET /api/exploration/findings/11":
		out(200, map[string]any{"id": "1", "report": "## Recommendation\nValidate ownership server-side."})
	case "GET /api/report":
		w.Header().Set("Content-Type", "text/markdown")
		_, _ = w.Write([]byte("# Report\nAuthorization: Bearer secretsecretsecret"))
	default:
		w.WriteHeader(404)
	}
}

func writeTermo(t *testing.T) string {
	now := time.Now()
	x := termo.Termo{
		Formato: termo.Formato, TermoID: "GA-T", Cliente: termo.Cliente{Nome: "Cli", Responsavel: "R"},
		AssinadoPor: "R", AssinadoEm: now.Add(-time.Hour), DocumentoAssinadoSHA256: strings.Repeat("0", 64),
		Janela:       termo.Janela{Inicio: now.Add(-time.Hour), Fim: now.Add(48 * time.Hour)},
		Escopo:       termo.Escopo{Dominios: []string{"app.exemplo.com.br", "api.exemplo.com.br"}, CIDRs: []string{"198.51.100.0/24"}, AceitaSubdominios: true},
		ForaDoEscopo: []string{"e-mail"},
		Provas: []termo.Prova{
			{Alvo: "exemplo.com.br", Metodo: "dns-txt", Verificada: true, VerificadaEm: now.Add(-time.Hour)},
			{Alvo: "198.51.100.0/24", Metodo: "documento-provedor", Verificada: true, VerificadaEm: now.Add(-time.Hour)},
		},
		Restricoes: termo.Restricoes{SemNegacaoDeServico: true, SemAlteracaoDeDados: true},
	}
	b, _ := json.Marshal(x)
	p := filepath.Join(t.TempDir(), "termo.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIniciarEColetar(t *testing.T) {
	fa := &fakeArtex{}
	srv := httptest.NewServer(fa)
	defer srv.Close()
	t.Setenv("ARTEX_URL", srv.URL)
	t.Setenv("ARTEX_TOKEN", "tok")
	path := writeTermo(t)
	ctx := context.Background()

	if err := cmdIniciar(ctx, []string{"-termo", path}); err != nil {
		t.Fatal(err)
	}
	if fa.paused {
		t.Fatal("nao deveria pausar")
	}
	scope, _ := json.Marshal(fa.company["scope"])
	if !strings.Contains(string(scope), "\"kind\":\"domain\",\"value\":\"api.exemplo.com.br\"") || !strings.Contains(string(scope), "\"cidr\"") {
		t.Fatalf("scope enviado: %s", scope)
	}
	if fa.task["target_gate"] != true || fa.task["turbo"] != false {
		t.Fatalf("flags: %v", fa.task)
	}
	if ids, _ := fa.task["company_ids"].([]any); len(ids) != 1 || ids[0].(float64) != 7 {
		t.Fatalf("company_ids: %v", fa.task["company_ids"])
	}
	if !strings.Contains(fa.createdDesc, "GA-T") {
		t.Fatal("descricao sem termo")
	}

	out := filepath.Join(t.TempDir(), "pacote.json")
	if err := cmdColetar(ctx, []string{"-task", "42", "-termo", path, "-out", out}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	s := string(b)
	if !strings.Contains(s, "\"valor\": 69") || !strings.Contains(s, "Validate ownership") || strings.Contains(s, "secretsecret") {
		t.Fatalf("pacote: %s", s)
	}
}

func TestPausaQuandoEgressSaiDoTermo(t *testing.T) {
	fa := &fakeArtex{egressExtra: "evil.example.org"}
	srv := httptest.NewServer(fa)
	defer srv.Close()
	t.Setenv("ARTEX_URL", srv.URL)
	t.Setenv("ARTEX_TOKEN", "tok")
	err := cmdIniciar(context.Background(), []string{"-termo", writeTermo(t)})
	if err == nil || !strings.Contains(err.Error(), "evil.example.org") || !fa.paused {
		t.Fatalf("esperava erro + pausa, err=%v paused=%v", err, fa.paused)
	}
}

func TestColetarRecusaTermoDiferente(t *testing.T) {
	fa := &fakeArtex{createdDesc: "outra coisa"}
	srv := httptest.NewServer(fa)
	defer srv.Close()
	t.Setenv("ARTEX_URL", srv.URL)
	t.Setenv("ARTEX_TOKEN", "tok")
	if err := cmdColetar(context.Background(), []string{"-task", "42", "-termo", writeTermo(t)}); err == nil {
		t.Fatal("deveria recusar task de outro termo")
	}
}

func TestTermoInvalidoNaoChamaArtex(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer srv.Close()
	t.Setenv("ARTEX_URL", srv.URL)
	p := filepath.Join(t.TempDir(), "t.json")
	_ = os.WriteFile(p, []byte("{\"formato\":\"guardian-termo-artex/1\"}"), 0o600)
	if err := cmdIniciar(context.Background(), []string{"-termo", p}); err == nil || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}
