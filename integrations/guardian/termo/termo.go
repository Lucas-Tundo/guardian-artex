// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package termo models the guardIAn "Termo de Autorização" as the bridge
// consumes it and turns it into ARTEX company scope rules.
//
// This is the single gate between a signed authorization and an ARTEX task:
// if Validate returns any problem, the bridge refuses to create anything.
// The rules are deliberately stricter than ARTEX's own scope parser:
//
//   - the authorization window must be open now and last at most MaxJanela;
//   - every domain must be a bare host (no scheme, path, port or wildcard);
//   - ARTEX matches a domain rule on the host AND its subdomains
//     (sandbox/policy.go: h == rule || HasSuffix(h, "."+rule)), so the term
//     must say so explicitly (aceita_subdominios=true) and there must be a
//     verified proof of control of the registrable domain (eTLD+1);
//   - IPs/CIDRs must be public unicast and a CIDR may not be wider than
//     /24 (IPv4) or /64 (IPv6), and each needs a proof entry too;
//   - at most MaxEntradas rules per term.
package termo

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/Autumn-27/artex/integrations/guardian/artex"
)

// Formato is the schema id the bridge accepts.
const Formato = "guardian-termo-artex/1"

const (
	MaxJanela   = 31 * 24 * time.Hour
	MaxEntradas = 50
)

type Cliente struct {
	Nome        string `json:"nome"`
	Documento   string `json:"documento,omitempty"` // CNPJ/CPF
	Responsavel string `json:"responsavel"`
	Email       string `json:"email,omitempty"`
}

type Janela struct {
	Inicio time.Time `json:"inicio"`
	Fim    time.Time `json:"fim"`
}

type Escopo struct {
	Dominios          []string `json:"dominios"`
	IPs               []string `json:"ips,omitempty"`
	CIDRs             []string `json:"cidrs,omitempty"`
	AceitaSubdominios bool     `json:"aceita_subdominios"`
}

// Prova is one proof of control (domain via DNS TXT / .well-known file, or
// IP/CIDR via hosting-provider document).
type Prova struct {
	Alvo         string    `json:"alvo"`   // registrable domain, IP or CIDR
	Metodo       string    `json:"metodo"` // dns-txt | arquivo-well-known | documento-provedor
	Verificada   bool      `json:"verificada"`
	VerificadaEm time.Time `json:"verificada_em"`
	Detalhe      string    `json:"detalhe,omitempty"`
}

type Restricoes struct {
	SemNegacaoDeServico  bool `json:"sem_negacao_de_servico"`
	SemAlteracaoDeDados  bool `json:"sem_alteracao_de_dados"`
	SomenteContasDeTeste bool `json:"somente_contas_de_teste"`
}

// Termo is the authorization as exported by guardIAn.
type Termo struct {
	Formato                 string     `json:"formato"`
	TermoID                 string     `json:"termo_id"`
	Cliente                 Cliente    `json:"cliente"`
	AssinadoPor             string     `json:"assinado_por"`
	AssinadoEm              time.Time  `json:"assinado_em"`
	DocumentoAssinadoSHA256 string     `json:"documento_assinado_sha256"`
	Janela                  Janela     `json:"janela"`
	Escopo                  Escopo     `json:"escopo"`
	ForaDoEscopo            []string   `json:"fora_do_escopo"`
	Provas                  []Prova    `json:"provas"`
	Restricoes              Restricoes `json:"restricoes"`
	Observacoes             string     `json:"observacoes,omitempty"`
}

// Load reads and decodes a term file, rejecting unknown fields so a typo
// never silently drops a restriction.
func Load(path string) (*Termo, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	t, err := Parse(b)
	return t, b, err
}

// Parse decodes a term.
func Parse(b []byte) (*Termo, error) {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var t Termo
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("termo JSON invalido: %w", err)
	}
	return &t, nil
}

// Fingerprint is the sha256 of the raw term file, recorded in the ARTEX task
// description so every task can be traced back to the exact authorization.
func Fingerprint(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

var (
	labelRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// NormalizeHost lowercases and validates a bare hostname.
func NormalizeHost(raw string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	switch {
	case h == "":
		return "", errors.New("dominio vazio")
	case strings.Contains(h, "*"):
		return "", fmt.Errorf("%q: curinga nao e aceito; liste os hosts autorizados", raw)
	case strings.ContainsAny(h, "/:@?# "):
		return "", fmt.Errorf("%q: use so o host (sem http://, porta ou caminho)", raw)
	case len(h) > 253:
		return "", fmt.Errorf("%q: host longo demais", raw)
	}
	if net.ParseIP(h) != nil {
		return "", fmt.Errorf("%q: IP vai em escopo.ips, nao em dominios", raw)
	}
	for _, l := range strings.Split(h, ".") {
		if !labelRE.MatchString(l) {
			return "", fmt.Errorf("%q: host invalido", raw)
		}
	}
	if suf, icann := publicsuffix.PublicSuffix(h); suf == h || !icann && !strings.Contains(h, ".") {
		return "", fmt.Errorf("%q: sufixo publico/TLD nao pode ser escopo", raw)
	}
	return h, nil
}

// Registrable returns the eTLD+1 of a host.
func Registrable(host string) (string, error) {
	return publicsuffix.EffectiveTLDPlusOne(host)
}

func publicUnicast(a netip.Addr) bool {
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() &&
		!a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsUnspecified()
}

// Validate checks the term at instant now and returns every problem found
// (empty slice = authorized).
func (t *Termo) Validate(now time.Time) []error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }

	if t.Formato != Formato {
		add("formato %q nao suportado (esperado %q)", t.Formato, Formato)
	}
	if strings.TrimSpace(t.TermoID) == "" {
		add("termo_id obrigatorio")
	}
	if strings.TrimSpace(t.Cliente.Nome) == "" || strings.TrimSpace(t.Cliente.Responsavel) == "" {
		add("cliente.nome e cliente.responsavel obrigatorios")
	}
	if strings.TrimSpace(t.AssinadoPor) == "" {
		add("assinado_por obrigatorio")
	}
	if t.AssinadoEm.IsZero() || t.AssinadoEm.After(now) {
		add("assinado_em ausente ou no futuro")
	}
	if !sha256RE.MatchString(strings.ToLower(t.DocumentoAssinadoSHA256)) {
		add("documento_assinado_sha256 deve ser o SHA-256 (hex) do PDF assinado")
	}
	j := t.Janela
	switch {
	case j.Inicio.IsZero() || j.Fim.IsZero():
		add("janela.inicio e janela.fim obrigatorios")
	case !j.Fim.After(j.Inicio):
		add("janela.fim precisa ser depois de janela.inicio")
	case j.Fim.Sub(j.Inicio) > MaxJanela:
		add("janela maior que %d dias; emita um termo novo por ciclo", int(MaxJanela.Hours()/24))
	case now.Before(j.Inicio):
		add("janela ainda nao comecou (%s)", j.Inicio.Format(time.RFC3339))
	case !now.Before(j.Fim):
		add("janela encerrada em %s", j.Fim.Format(time.RFC3339))
	}
	if len(t.ForaDoEscopo) == 0 {
		add("fora_do_escopo precisa listar ao menos um item (ex.: e-mail, terceiros, DoS)")
	}
	if !t.Restricoes.SemNegacaoDeServico || !t.Restricoes.SemAlteracaoDeDados {
		add("restricoes.sem_negacao_de_servico e sem_alteracao_de_dados precisam ser true no produto guardIAn")
	}

	total := len(t.Escopo.Dominios) + len(t.Escopo.IPs) + len(t.Escopo.CIDRs)
	if total == 0 {
		add("escopo vazio")
	}
	if total > MaxEntradas {
		add("escopo com %d entradas (max %d)", total, MaxEntradas)
	}
	if len(t.Escopo.Dominios) > 0 && !t.Escopo.AceitaSubdominios {
		add("o ARTEX trata cada dominio como host + subdominios; o termo precisa declarar escopo.aceita_subdominios=true")
	}

	proved := map[string]bool{}
	for _, p := range t.Provas {
		if p.Verificada && !p.VerificadaEm.IsZero() && !p.VerificadaEm.After(now) {
			proved[strings.ToLower(strings.TrimSpace(p.Alvo))] = true
		}
	}
	for _, d := range t.Escopo.Dominios {
		h, err := NormalizeHost(d)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		reg, err := Registrable(h)
		if err != nil {
			add("%q: nao foi possivel achar o dominio registravel: %v", d, err)
			continue
		}
		if !proved[reg] {
			add("%q: falta prova de controle verificada para %q", d, reg)
		}
	}
	for _, ip := range t.Escopo.IPs {
		a, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil {
			add("ip %q invalido", ip)
			continue
		}
		if !publicUnicast(a) {
			add("ip %q nao e publico (loopback/privado/link-local nao entram)", ip)
		}
		if !proved[a.String()] {
			add("ip %q: falta prova (documento do provedor) verificada", ip)
		}
	}
	for _, c := range t.Escopo.CIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			add("cidr %q invalido", c)
			continue
		}
		p = p.Masked()
		if (p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 64) {
			add("cidr %q largo demais (min /24 IPv4, /64 IPv6)", c)
		}
		if !publicUnicast(p.Addr()) {
			add("cidr %q nao e publico", c)
		}
		if !proved[p.String()] {
			add("cidr %q: falta prova verificada", c)
		}
	}
	return errs
}

// ScopeInputs converts a validated term into ARTEX company scope rules,
// deduplicated and sorted (stable task descriptions and audit diffs).
func (t *Termo) ScopeInputs() []artex.ScopeInput {
	seen := map[string]bool{}
	var out []artex.ScopeInput
	push := func(kind, v string) {
		k := kind + "|" + v
		if v == "" || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, artex.ScopeInput{Kind: kind, Value: v})
	}
	for _, d := range t.Escopo.Dominios {
		if h, err := NormalizeHost(d); err == nil {
			push("domain", h)
		}
	}
	for _, ip := range t.Escopo.IPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
			push("ip", a.String())
		}
	}
	for _, c := range t.Escopo.CIDRs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
			push("cidr", p.Masked().String())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// CompanyName is the deterministic ARTEX company for this term: one company
// per authorization, so scopes of different terms never mix.
func (t *Termo) CompanyName() string {
	return fmt.Sprintf("guardIAn | %s | %s", strings.TrimSpace(t.Cliente.Nome), strings.TrimSpace(t.TermoID))
}

// Covers reports whether host is inside the authorized scope using the same
// semantics ARTEX uses (exact host or subdomain of a listed host; IP inside a
// listed IP/CIDR). Used to double-check the egress ARTEX reports.
func (t *Termo) Covers(target string) bool {
	target = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target)), ".")
	if a, err := netip.ParseAddr(target); err == nil {
		for _, s := range t.ScopeInputs() {
			switch s.Kind {
			case "ip":
				if b, err := netip.ParseAddr(s.Value); err == nil && a == b {
					return true
				}
			case "cidr":
				if p, err := netip.ParsePrefix(s.Value); err == nil && p.Contains(a) {
					return true
				}
			}
		}
		return false
	}
	if p, err := netip.ParsePrefix(target); err == nil {
		for _, s := range t.ScopeInputs() {
			if s.Kind == "cidr" {
				if q, err := netip.ParsePrefix(s.Value); err == nil && q.Bits() <= p.Bits() && q.Contains(p.Masked().Addr()) {
					return true
				}
			}
			if s.Kind == "ip" && p.Bits() == p.Addr().BitLen() && s.Value == p.Addr().String() {
				return true
			}
		}
		return false
	}
	for _, s := range t.ScopeInputs() {
		if s.Kind == "domain" && (target == s.Value || strings.HasSuffix(target, "."+s.Value)) {
			return true
		}
	}
	return false
}
