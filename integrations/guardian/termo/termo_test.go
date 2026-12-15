// SPDX-License-Identifier: AGPL-3.0-or-later

package termo

import (
	"strings"
	"testing"
	"time"
)

var agora = time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)

func valido() *Termo {
	return &Termo{
		Formato:                 Formato,
		TermoID:                 "GA-2026-0001",
		Cliente:                 Cliente{Nome: "Cliente Exemplo Ltda", Responsavel: "Fulana"},
		AssinadoPor:             "Fulana",
		AssinadoEm:              agora.Add(-48 * time.Hour),
		DocumentoAssinadoSHA256: strings.Repeat("ab", 32),
		Janela:                  Janela{Inicio: agora.Add(-time.Hour), Fim: agora.Add(72 * time.Hour)},
		Escopo: Escopo{
			Dominios:          []string{"App.Exemplo.com.br.", "api.exemplo.com.br", "app.exemplo.com.br"},
			IPs:               []string{"203.0.113.10"},
			CIDRs:             []string{"198.51.100.7/24"},
			AceitaSubdominios: true,
		},
		ForaDoEscopo: []string{"e-mail corporativo", "infra de terceiros"},
		Provas: []Prova{
			{Alvo: "exemplo.com.br", Metodo: "dns-txt", Verificada: true, VerificadaEm: agora.Add(-24 * time.Hour)},
			{Alvo: "203.0.113.10", Metodo: "documento-provedor", Verificada: true, VerificadaEm: agora.Add(-24 * time.Hour)},
			{Alvo: "198.51.100.0/24", Metodo: "documento-provedor", Verificada: true, VerificadaEm: agora.Add(-24 * time.Hour)},
		},
		Restricoes: Restricoes{SemNegacaoDeServico: true, SemAlteracaoDeDados: true},
	}
}

func TestValidoPassa(t *testing.T) {
	if errs := valido().Validate(agora); len(errs) != 0 {
		t.Fatalf("esperava termo valido, veio %v", errs)
	}
}

func TestRecusas(t *testing.T) {
	cases := map[string]func(*Termo){
		"janela vencida":       func(x *Termo) { x.Janela.Fim = agora.Add(-time.Minute) },
		"janela futura":        func(x *Termo) { x.Janela.Inicio = agora.Add(time.Hour) },
		"janela longa":         func(x *Termo) { x.Janela.Fim = x.Janela.Inicio.Add(40 * 24 * time.Hour) },
		"sem prova":            func(x *Termo) { x.Provas = x.Provas[1:] },
		"prova nao verificada": func(x *Termo) { x.Provas[0].Verificada = false },
		"curinga":              func(x *Termo) { x.Escopo.Dominios = []string{"*.exemplo.com.br"} },
		"url":                  func(x *Termo) { x.Escopo.Dominios = []string{"https://exemplo.com.br/x"} },
		"tld":                  func(x *Termo) { x.Escopo.Dominios = []string{"com.br"} },
		"cidr largo":           func(x *Termo) { x.Escopo.CIDRs = []string{"198.51.0.0/16"} },
		"ip privado":           func(x *Termo) { x.Escopo.IPs = []string{"10.0.0.5"} },
		"loopback":             func(x *Termo) { x.Escopo.IPs = []string{"127.0.0.1"} },
		"subdominios":          func(x *Termo) { x.Escopo.AceitaSubdominios = false },
		"sem fora":             func(x *Termo) { x.ForaDoEscopo = nil },
		"permite dos":          func(x *Termo) { x.Restricoes.SemNegacaoDeServico = false },
		"sem hash":             func(x *Termo) { x.DocumentoAssinadoSHA256 = "" },
		"vazio":                func(x *Termo) { x.Escopo = Escopo{AceitaSubdominios: true} },
		"formato":              func(x *Termo) { x.Formato = "outro/1" },
	}
	for name, mut := range cases {
		x := valido()
		mut(x)
		if errs := x.Validate(agora); len(errs) == 0 {
			t.Errorf("%s: esperava recusa", name)
		}
	}
}

func TestScopeInputs(t *testing.T) {
	got := valido().ScopeInputs()
	want := []string{"cidr:198.51.100.0/24", "domain:api.exemplo.com.br", "domain:app.exemplo.com.br", "ip:203.0.113.10"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i, s := range got {
		if s.Kind+":"+s.Value != want[i] {
			t.Fatalf("pos %d: got %s:%s want %s", i, s.Kind, s.Value, want[i])
		}
	}
}

func TestCovers(t *testing.T) {
	x := valido()
	for _, ok := range []string{"app.exemplo.com.br", "x.app.exemplo.com.br", "203.0.113.10", "198.51.100.200", "198.51.100.0/24", "198.51.100.0/25"} {
		if !x.Covers(ok) {
			t.Errorf("deveria cobrir %s", ok)
		}
	}
	for _, no := range []string{"exemplo.com.br", "www.exemplo.com.br", "evilapp.exemplo.com.br", "203.0.113.11", "198.51.0.0/16", "google.com"} {
		if x.Covers(no) {
			t.Errorf("nao deveria cobrir %s", no)
		}
	}
}

func TestParseRecusaCampoDesconhecido(t *testing.T) {
	if _, err := Parse([]byte("{\"formato\":\"guardian-termo-artex/1\",\"turbo\":true}")); err == nil {
		t.Fatal("campo desconhecido deveria falhar")
	}
}
