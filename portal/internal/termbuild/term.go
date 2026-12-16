// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package termbuild turns a click on "eu autorizo" into the term the bridge
// already knows how to validate. The active test term is the text the buyer
// read; a code-only reading uses a separate, narrower confirmation and a
// sentinel scope that cannot reach any real network.
package termbuild

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/integrations/guardian/termo"
	"golang.org/x/net/publicsuffix"
)

// TextoAtivo is the authorization the buyer accepts before a live test.
// The hash stored with the acceptance is the SHA-256 of these exact bytes.
const TextoAtivo = `TERMO DE AUTORIZAÇÃO — verificação guardIAn

Eu autorizo a NALU Consultoria (guardIAn) a verificar a segurança do endereço que eu informar nesta tela, e somente desse endereço (incluindo os subdomínios dele).

A verificação é automática e cuidadosa. Ela não tenta derrubar o site, não muda nem apaga dados, e não mexe em e-mail, pagamento, anúncios ou serviços de outras empresas.

Eu declaro que esse endereço é meu, ou que eu tenho autorização de quem manda nele, e que provei isso com o código que o guardIAn me mostrou.

A autorização vale por 7 dias a partir de agora. A nota que eu receber não é um certificado: é um retrato do que foi visto nesse endereço, nesse momento.

Fica de fora: e-mail, redes sociais, pagamento, anúncios, CDN e qualquer outro site.`

// TextoCodigo is the confirmation for a static reading. No site is contacted.
const TextoCodigo = `Confirmo que este código é meu (ou que tenho autorização de quem o escreveu) e peço uma leitura estática. O guardIAn não vai acessar nenhum site por causa deste envio.`

// SentinelHost is the only name a code reading is allowed to name. It is
// not a routable site; the bridge still gets a closed scope.
const SentinelHost = "revisao-estatica.invalid"

// Acceptance is what we keep about the click.
type Acceptance struct {
	Nome        string    `json:"nome"`
	Documento   string    `json:"documento"`
	Empresa     string    `json:"empresa,omitempty"`
	IP          string    `json:"ip"`
	Em          time.Time `json:"em"`
	TextoSHA    string    `json:"texto_sha256"`
	Texto       string    `json:"texto"`
	MetodoProva string    `json:"metodo_prova,omitempty"`
}

// HashText is the SHA-256 hex of the exact text the buyer was shown.
func HashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// Site builds a term limited to one verified host. checkID keeps each
// authorization as its own company, so a later check cannot widen an earlier one.
func Site(now time.Time, a Acceptance, host, metodo, checkID string) (*termo.Termo, []byte, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if _, err := termo.NormalizeHost(host); err != nil {
		return nil, nil, fmt.Errorf("endereço inválido")
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return nil, nil, fmt.Errorf("endereço inválido")
	}
	empresa := strings.TrimSpace(a.Empresa)
	if empresa == "" {
		empresa = host
	}
	t := base(now, a, TextoAtivo, empresa, checkID)
	t.Escopo = termo.Escopo{Dominios: []string{host}, AceitaSubdominios: true}
	t.Provas = []termo.Prova{{
		Alvo:         reg,
		Metodo:       metodo,
		Verificada:   true,
		VerificadaEm: now.Add(-time.Second),
		Detalhe:      "portal guardIAn conferiu " + metodo + " em " + host,
	}}
	t.Observacoes = "Aceite no portal guardIAn. Escopo travado em " + host + "."
	if errs := t.Validate(now); len(errs) > 0 {
		return nil, nil, errs[0]
	}
	raw, err := json.Marshal(t)
	return t, raw, err
}

// Codigo builds the internal term for a static reading. The scope is the
// sentinel name, never the buyer's network.
func Codigo(now time.Time, a Acceptance, checkID string) (*termo.Termo, []byte, error) {
	empresa := strings.TrimSpace(a.Empresa)
	if empresa == "" {
		empresa = strings.TrimSpace(a.Nome)
	}
	if empresa == "" {
		empresa = "leitura de código"
	}
	t := base(now, a, TextoCodigo, empresa, checkID)
	t.Escopo = termo.Escopo{Dominios: []string{SentinelHost}, AceitaSubdominios: true}
	t.Provas = []termo.Prova{{
		Alvo:         SentinelHost,
		Metodo:       "revisao-estatica",
		Verificada:   true,
		VerificadaEm: now.Add(-time.Second),
		Detalhe:      "leitura estática de código enviado pelo cliente; sem teste de rede",
	}}
	t.ForaDoEscopo = []string{
		"Qualquer acesso de rede, DNS ou site",
		"Qualquer teste de negação de serviço",
		"Alterar ou apagar dados",
	}
	t.Observacoes = "Leitura estática. Não contatar nenhum site."
	if errs := t.Validate(now); len(errs) > 0 {
		return nil, nil, errs[0]
	}
	raw, err := json.Marshal(t)
	return t, raw, err
}

func base(now time.Time, a Acceptance, texto, empresa, checkID string) *termo.Termo {
	when := now.Add(-2 * time.Second)
	nome := strings.TrimSpace(a.Nome)
	id := strings.TrimSpace(checkID)
	if id == "" {
		id = short(a.TextoSHA)
	}
	return &termo.Termo{
		Formato: termo.Formato,
		TermoID: "GA-" + id,
		Cliente: termo.Cliente{
			Nome:        empresa,
			Documento:   strings.TrimSpace(a.Documento),
			Responsavel: nome,
			Email:       "",
		},
		AssinadoPor:             nome,
		AssinadoEm:              when,
		DocumentoAssinadoSHA256: HashText(texto),
		Janela: termo.Janela{
			Inicio: when,
			Fim:    now.Add(7 * 24 * time.Hour),
		},
		ForaDoEscopo: []string{
			"E-mail, redes sociais e serviços de terceiros (pagamento, anúncios, CDN)",
			"Qualquer teste que derrube o site ou mude dados de verdade",
			"Tudo que não seja o endereço autorizado neste pedido",
		},
		Restricoes: termo.Restricoes{
			SemNegacaoDeServico:  true,
			SemAlteracaoDeDados:  true,
			SomenteContasDeTeste: true,
		},
	}
}

func short(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 8 {
		return s[:8]
	}
	if s == "" {
		return "portal"
	}
	return s
}
