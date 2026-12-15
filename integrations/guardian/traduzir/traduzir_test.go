// SPDX-License-Identifier: AGPL-3.0-or-later

package traduzir

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/integrations/guardian/artex"
)

func TestNotaKit(t *testing.T) {
	cases := []struct {
		c    map[string]int
		want int
		fx   string
	}{
		{map[string]int{Alta: 1, Media: 2}, 64, "precisa de correção"},
		{map[string]int{Critica: 1, Media: 1}, 39, "risco grave"},
		{map[string]int{Critica: 3}, 0, "risco grave"},
		{map[string]int{Alta: 1}, 69, "precisa de correção"},
		{map[string]int{Baixa: 2, Informativa: 5}, 96, "sem problemas relevantes encontrados no escopo"},
		{map[string]int{}, 100, "sem problemas relevantes encontrados no escopo"},
		{map[string]int{Media: 2}, 84, "bom com ajustes"},
	}
	for _, c := range cases {
		n := CalcularNota(c.c)
		if n.Valor != c.want || n.Faixa != c.fx {
			t.Errorf("%v: got %d (%s), want %d (%s)", c.c, n.Valor, n.Faixa, c.want, c.fx)
		}
	}
}

func fixture() []artex.Finding {
	return []artex.Finding{
		{ID: "1", FindingID: "11", VulnClass: "idor", Name: "Pedidos de outros clientes por ID", Severity: "high", Status: "confirmed",
			VerificationStatus: "verified", PoELevel: 3, Summary: "Qualquer usuario logado le pedidos alheios.",
			Evidence: "GET /api/pedidos/42\nAuthorization: Bearer abcdefghijklmnop123456\n200 OK",
			Assets:   []artex.Asset{{Label: "GET https://api.exemplo.com.br/api/pedidos/42"}},
			Report:   "# Detalhe\ntexto\n## Remediation\n- Check ownership on the server for every order route.\n- Add a test with two users.\n## References\nx"},
		{ID: "2", VulnClass: "idor", Name: "Mesmo IDOR em outra rota", Severity: "medium", Status: "confirmed", VerificationStatus: "verified",
			Assets: []artex.Asset{{Label: "GET https://api.exemplo.com.br/api/pedidos/43"}}},
		{ID: "3", VulnClass: "missing-csp", Name: "CSP ausente", Severity: "medium", Status: "confirmed", VerificationStatus: "verified",
			Assets: []artex.Asset{{Label: "https://app.exemplo.com.br/"}}},
		{ID: "4", VulnClass: "sqli", Name: "Possivel SQLi", Severity: "critical", Status: "confirmed", VerificationStatus: "unverified",
			Assets: []artex.Asset{{Label: "https://app.exemplo.com.br/busca"}}},
		{ID: "5", VulnClass: "xss", Name: "XSS refletido", Severity: "high", Status: "pending"},
		{ID: "6", VulnClass: "cors", Name: "CORS", Severity: "low", Status: "false_positive"},
		{ID: "7", VulnClass: "secret", Name: "Chave em outro host", Severity: "low", Status: "confirmed", VerificationStatus: "verified",
			Evidence: "password=SuperSecreta123 token: AKIAABCDEFGHIJKLMNOP", Assets: []artex.Asset{{Label: "cdn.terceiro.com:443"}}},
	}
}

func TestTraduzir(t *testing.T) {
	covers := func(h string) bool { return strings.HasSuffix(h, "exemplo.com.br") }
	p := Traduzir(Entrada{
		Projeto: "Cliente", TermoID: "GA-1", Task: artex.Task{ID: "9", Status: "done"},
		Findings: fixture(), Covers: covers, ExigirVerificacao: true, Agora: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
	})
	// Scored: idor high (11), csp medium, secret low. Duplicate idor medium demoted.
	if p.Contagem[Alta] != 1 || p.Contagem[Media] != 1 || p.Contagem[Baixa] != 1 || p.Contagem[Critica] != 0 {
		t.Fatalf("contagem %v", p.Contagem)
	}
	if p.Nota.Valor != 69 { // 100-20-8-2=70, teto 69 por alta
		t.Fatalf("nota %d", p.Nota.Valor)
	}
	if len(p.Hipoteses) != 2 || p.Hipoteses[0].Gravidade != Informativa || p.Hipoteses[0].GravidadeOriginal != Critica {
		t.Fatalf("hipoteses %+v", p.Hipoteses)
	}
	if p.Encerrados["false_positive"] != 1 {
		t.Fatalf("encerrados %v", p.Encerrados)
	}
	top := p.Achados[0]
	if top.ArtexID != "1" || !top.ContaNaNota || len(top.ComoCorrigir) != 3 || !strings.Contains(top.ComoCorrigir[0], "ownership") {
		t.Fatalf("top %+v", top)
	}
	if strings.Contains(top.EvidenciaMinima, "abcdefghijklmnop") {
		t.Fatalf("token vazou: %s", top.EvidenciaMinima)
	}
	var dup, sec *Achado
	for i := range p.Achados {
		switch p.Achados[i].ArtexID {
		case "2":
			dup = &p.Achados[i]
		case "7":
			sec = &p.Achados[i]
		}
	}
	if dup == nil || dup.ContaNaNota {
		t.Fatalf("duplicado deveria nao contar: %+v", dup)
	}
	if sec == nil || len(sec.ForaDoEscopo) != 1 || strings.Contains(sec.EvidenciaMinima, "SuperSecreta") || strings.Contains(sec.EvidenciaMinima, "AKIA") {
		t.Fatalf("segredo/escopo: %+v", sec)
	}
	if len(p.Avisos) == 0 {
		t.Fatal("esperava aviso de ativo fora do termo")
	}
	if len(p.Resumo) != 3 || !strings.Contains(p.Resumo[0], "3 problemas") {
		t.Fatalf("resumo %v", p.Resumo)
	}
	if !strings.Contains(top.PromptParaIA, "Não altere produção") {
		t.Fatal("prompt sem trava")
	}
}

func TestSemVerificacao(t *testing.T) {
	p := Traduzir(Entrada{TermoID: "GA-1", Task: artex.Task{Status: "running"}, Findings: fixture(), ExigirVerificacao: false})
	if p.Contagem[Critica] != 1 || p.Nota.Valor > 39 {
		t.Fatalf("com verificacao desligada o critico confirmado deve contar: %v %d", p.Contagem, p.Nota.Valor)
	}
	if len(p.Avisos) == 0 || !strings.Contains(p.Avisos[0], "parcial") {
		t.Fatalf("esperava aviso de resultado parcial: %v", p.Avisos)
	}
}

func TestRedact(t *testing.T) {
	in := "Authorization: Bearer xyz.abc.def\nCookie: sid=123\neyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_part\n\"api_key\": \"live-123456\" sk-abcdefghijklmnopqrstuv ghp_abcdefghijklmnopqrstuvwxyz"
	out := Redact(in)
	if !strings.Contains(out, "Authorization: [OCULTO]") || !strings.Contains(out, "\"api_key\": \"[OCULTO]") {
		t.Errorf("rotulo perdido: %q", out)
	}
	for _, leak := range []string{"xyz.abc", "sid=123", "eyJhbGci", "live-123456", "sk-abcdef", "ghp_abc"} {
		if strings.Contains(out, leak) {
			t.Errorf("vazou %q em %q", leak, out)
		}
	}
}

func TestHostOf(t *testing.T) {
	for in, want := range map[string]string{
		"GET https://a.b.com/x?y": "a.b.com", "a.b.com:443": "a.b.com", "1.2.3.4": "1.2.3.4", "[2001:db8::1]:80": "2001:db8::1", "App.B.com.": "app.b.com",
	} {
		if got := hostOf(in); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}
