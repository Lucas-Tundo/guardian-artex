// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package traduzir turns ARTEX findings into the structured package guardIAn
// uses to write the client report: notes 0-100 (same formula as the kit's
// 02-gravidade.md), problems by severity with "onde / evidência mínima /
// impacto / como corrigir / prompt para a IA", plus hypotheses that do not
// count toward the score.
//
// It only reads data ARTEX already produced. Evidence is redacted (tokens,
// cookies, passwords, keys) before it leaves the bridge.
package traduzir

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/integrations/guardian/artex"
)

// Formato is the schema id of the package handed to guardIAn.
const Formato = "guardian-artex-pacote/1"

// Gravidade keys (ASCII, stable) used by guardIAn.
const (
	Critica     = "critica"
	Alta        = "alta"
	Media       = "media"
	Baixa       = "baixa"
	Informativa = "informativa"
)

var ordem = map[string]int{Critica: 0, Alta: 1, Media: 2, Baixa: 3, Informativa: 4}

var rotulo = map[string]string{Critica: "Crítica", Alta: "Alta", Media: "Média", Baixa: "Baixa", Informativa: "Informativa"}

var desconto = map[string]int{Critica: 40, Alta: 20, Media: 8, Baixa: 2, Informativa: 0}

// MapSeverity maps ARTEX critical|high|medium|low 1:1 to guardIAn.
func MapSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return Critica
	case "high":
		return Alta
	case "medium":
		return Media
	case "low":
		return Baixa
	}
	return Informativa
}

type Confianca struct {
	NivelProva      int    `json:"nivel_prova"` // ARTEX poe_level 0-4
	Verificacao     string `json:"verificacao"` // ARTEX verification_status
	Justificativa   string `json:"justificativa,omitempty"`
	Contraevidencia string `json:"contraevidencia,omitempty"`
}

// Achado is one problem in guardIAn language.
type Achado struct {
	ArtexID           string    `json:"artex_id"`
	ArtexFindingID    string    `json:"artex_finding_id,omitempty"`
	Titulo            string    `json:"titulo"`
	Gravidade         string    `json:"gravidade"`
	GravidadeRotulo   string    `json:"gravidade_rotulo"`
	GravidadeOriginal string    `json:"gravidade_original"`
	Classe            string    `json:"classe"`
	Status            string    `json:"status_artex"`
	Onde              []string  `json:"onde"`
	ForaDoEscopo      []string  `json:"fora_do_escopo,omitempty"` // assets ARTEX anchored that the term does not cover: revisar antes de entregar
	EvidenciaMinima   string    `json:"evidencia_minima"`
	Impacto           string    `json:"impacto"`
	ComoCorrigir      []string  `json:"como_corrigir"`
	PromptParaIA      string    `json:"prompt_para_ia"`
	Confianca         Confianca `json:"confianca"`
	ContaNaNota       bool      `json:"conta_na_nota"`
	MotivoNaoConta    string    `json:"motivo_nao_conta,omitempty"`
	CausaRaiz         string    `json:"causa_raiz"`
	EvidenciasTrafego int       `json:"evidencias_trafego"`
}

type Nota struct {
	Valor         int    `json:"valor"`
	Faixa         string `json:"faixa"`
	DescontoBruto int    `json:"desconto_bruto"`
	Teto          int    `json:"teto"`
	Observacao    string `json:"observacao"`
}

type Fonte struct {
	Ferramenta  string `json:"ferramenta"`
	Repositorio string `json:"repositorio"`
	TaskID      string `json:"task_id"`
	TaskStatus  string `json:"task_status"`
	TermoID     string `json:"termo_id"`
	TermoSHA256 string `json:"termo_sha256"`
}

type Identificacao struct {
	Projeto           string   `json:"projeto"`
	Data              string   `json:"data"`
	EscopoAutorizado  []string `json:"escopo_autorizado"`
	ItensNaoAvaliados []string `json:"itens_nao_avaliados"`
	Metodo            string   `json:"metodo"`
}

// Pacote is what the bridge hands to the guardIAn agent.
type Pacote struct {
	Formato            string         `json:"formato"`
	GeradoEm           time.Time      `json:"gerado_em"`
	Fonte              Fonte          `json:"fonte"`
	Identificacao      Identificacao  `json:"identificacao"`
	Resumo             []string       `json:"resumo"`
	Nota               Nota           `json:"nota"`
	Contagem           map[string]int `json:"contagem"`
	Achados            []Achado       `json:"achados"`
	Hipoteses          []Achado       `json:"hipoteses"`
	Encerrados         map[string]int `json:"encerrados"`
	Avisos             []string       `json:"avisos"`
	RelatorioTecnicoMD string         `json:"relatorio_tecnico_md,omitempty"` // uso interno do agente; nunca entregar cru ao cliente
}

// Entrada is everything the translator needs.
type Entrada struct {
	Projeto          string
	TermoID          string
	TermoSHA256      string
	EscopoAutorizado []string
	ForaDoEscopo     []string
	Task             artex.Task
	Findings         []artex.Finding
	RelatorioMD      string
	// Covers reports whether an asset label host is inside the term. Optional.
	Covers func(host string) bool
	// ExigirVerificacao (default true via Opcoes) only scores findings that
	// ARTEX marked confirmed AND verified; the rest become hypotheses.
	ExigirVerificacao bool
	Agora             time.Time
}

var encerrado = map[string]bool{
	"false_positive": true, "ignored": true, "duplicate": true,
	"resolved": true, "fixed": true, "risk_accepted": true,
}

// Traduzir builds the package.
func Traduzir(in Entrada) Pacote {
	if in.Agora.IsZero() {
		in.Agora = time.Now()
	}
	p := Pacote{
		Formato:  Formato,
		GeradoEm: in.Agora.UTC(),
		Fonte: Fonte{
			Ferramenta:  "ARTEX (fork guardian-artex, AGPL-3.0)",
			Repositorio: "https://github.com/Lucas-Tundo/guardian-artex",
			TaskID:      in.Task.ID,
			TaskStatus:  in.Task.Status,
			TermoID:     in.TermoID,
			TermoSHA256: in.TermoSHA256,
		},
		Identificacao: Identificacao{
			Projeto:          in.Projeto,
			Data:             in.Agora.Format("02/01/2006"),
			EscopoAutorizado: in.EscopoAutorizado,
			ItensNaoAvaliados: append(append([]string{}, in.ForaDoEscopo...),
				"Qualquer sistema fora da lista de escopo autorizado do termo "+in.TermoID),
			Metodo: "Teste de segurança autorizado e não destrutivo, executado pelo motor ARTEX em sandbox, limitado ao escopo do termo assinado",
		},
		Contagem:   map[string]int{Critica: 0, Alta: 0, Media: 0, Baixa: 0, Informativa: 0},
		Encerrados: map[string]int{},
		Achados:    []Achado{},
		Hipoteses:  []Achado{},
		Avisos:     []string{},
	}
	if !in.Task.Finished() {
		p.Avisos = append(p.Avisos, fmt.Sprintf("A tarefa ARTEX %s ainda está %q: o resultado é parcial.", in.Task.ID, in.Task.Status))
	}

	for _, f := range in.Findings {
		st := strings.ToLower(f.Status)
		if encerrado[st] {
			p.Encerrados[st]++
			continue
		}
		a := converter(f, in.Covers)
		confirmed := st == "confirmed"
		verified := strings.EqualFold(f.VerificationStatus, "verified")
		switch {
		case confirmed && (verified || !in.ExigirVerificacao):
			a.ContaNaNota = true
		case confirmed:
			a.MotivoNaoConta = "confirmado pelo ARTEX, mas sem verificação independente (" + nz(f.VerificationStatus, "not_assessed") + ")"
		default:
			a.MotivoNaoConta = "ainda não confirmado pelo ARTEX (status " + nz(f.Status, "pending") + ")"
		}
		if len(a.ForaDoEscopo) > 0 {
			p.Avisos = append(p.Avisos, fmt.Sprintf("Achado %q aponta ativos fora do termo (%s): revisar manualmente antes de entregar.", a.Titulo, strings.Join(a.ForaDoEscopo, ", ")))
		}
		if a.ContaNaNota {
			p.Achados = append(p.Achados, a)
		} else {
			a.Gravidade, a.GravidadeRotulo = Informativa, rotulo[Informativa]
			p.Hipoteses = append(p.Hipoteses, a)
		}
	}

	// Same root cause counts once: keep the most severe, demote the others.
	sortAchados(p.Achados)
	first := map[string]string{}
	for i := range p.Achados {
		a := &p.Achados[i]
		if t, dup := first[a.CausaRaiz]; dup {
			a.ContaNaNota = false
			a.MotivoNaoConta = fmt.Sprintf("mesma causa raiz de %q (conta uma vez)", t)
			continue
		}
		first[a.CausaRaiz] = a.Titulo
	}
	for _, a := range p.Achados {
		if a.ContaNaNota {
			p.Contagem[a.Gravidade]++
		}
	}
	p.Contagem[Informativa] = len(p.Hipoteses)
	sortAchados(p.Hipoteses)

	p.Nota = CalcularNota(p.Contagem)
	p.Resumo = resumo(p, in)
	p.RelatorioTecnicoMD = Redact(in.RelatorioMD)
	return p
}

// CalcularNota applies 02-gravidade.md: 100 minus 40/20/8/2/0, clamp 0-100,
// cap 39 with any critical, else 69 with any high.
func CalcularNota(c map[string]int) Nota {
	bruto := 0
	for g, n := range c {
		bruto += desconto[g] * n
	}
	v := 100 - bruto
	if v < 0 {
		v = 0
	}
	teto := 100
	if c[Critica] > 0 {
		teto = 39
	} else if c[Alta] > 0 {
		teto = 69
	}
	if v > teto {
		v = teto
	}
	n := Nota{Valor: v, DescontoBruto: bruto, Teto: teto,
		Observacao: "A nota resume os achados confirmados deste escopo e não é certificação de segurança."}
	switch {
	case v <= 39:
		n.Faixa = "risco grave"
	case v <= 69:
		n.Faixa = "precisa de correção"
	case v <= 89:
		n.Faixa = "bom com ajustes"
	default:
		n.Faixa = "sem problemas relevantes encontrados no escopo"
	}
	return n
}

func sortAchados(a []Achado) {
	sort.SliceStable(a, func(i, j int) bool {
		gi, gj := ordem[a[i].GravidadeOriginal], ordem[a[j].GravidadeOriginal]
		if gi != gj {
			return gi < gj
		}
		if a[i].Confianca.NivelProva != a[j].Confianca.NivelProva {
			return a[i].Confianca.NivelProva > a[j].Confianca.NivelProva
		}
		return a[i].ArtexID < a[j].ArtexID
	})
}

func resumo(p Pacote, in Entrada) []string {
	c := p.Contagem
	total := c[Critica] + c[Alta] + c[Media] + c[Baixa]
	var partes []string
	for _, g := range []string{Critica, Alta, Media, Baixa} {
		if c[g] > 0 {
			partes = append(partes, fmt.Sprintf("%d %s", c[g], strings.ToLower(rotulo[g])))
		}
	}
	l1 := "Nenhum problema confirmado no escopo autorizado."
	if total > 0 {
		l1 = fmt.Sprintf("Foram encontrados %d problemas confirmados: %s.", total, strings.Join(partes, ", "))
	}
	l2 := "Não houve achado confirmado; isso não prova que o sistema é seguro fora do que foi testado."
	for _, a := range p.Achados {
		if a.ContaNaNota {
			l2 = "O risco mais importante é: " + a.Titulo + "."
			break
		}
	}
	l3 := "Corrija primeiro os itens críticos e altos; a avaliação cobre só o escopo do termo " + in.TermoID + "."
	if len(p.Hipoteses) > 0 {
		l3 += fmt.Sprintf(" Há %d hipótese(s) sem confirmação que não entram na nota.", len(p.Hipoteses))
	}
	return []string{l1, l2, l3}
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func converter(f artex.Finding, covers func(string) bool) Achado {
	g := MapSeverity(f.Severity)
	titulo := strings.TrimSpace(f.Name)
	if titulo == "" {
		titulo = nz(f.VulnClass, "Achado sem título")
	}
	a := Achado{
		ArtexID:           f.ID,
		ArtexFindingID:    f.FindingID,
		Titulo:            Redact(titulo),
		Gravidade:         g,
		GravidadeRotulo:   rotulo[g],
		GravidadeOriginal: g,
		Classe:            f.VulnClass,
		Status:            f.Status,
		Onde:              []string{},
		EvidenciaMinima:   truncate(Redact(f.Evidence), 700),
		Impacto:           truncate(Redact(f.Summary), 700),
		Confianca: Confianca{
			NivelProva:      f.PoELevel,
			Verificacao:     f.VerificationStatus,
			Justificativa:   truncate(Redact(f.ConfidenceRationale), 400),
			Contraevidencia: truncate(Redact(f.Counterevidence), 400),
		},
		EvidenciasTrafego: f.TrafficCount,
	}
	if a.EvidenciaMinima == "" {
		a.EvidenciaMinima = "Evidência registrada no ARTEX (tráfego capturado), não reproduzida aqui."
	}
	if a.Impacto == "" {
		a.Impacto = "Ver detalhe técnico do achado."
	}
	host := ""
	for _, as := range f.Assets {
		l := Redact(strings.TrimSpace(as.Label))
		if l == "" {
			continue
		}
		a.Onde = append(a.Onde, l)
		h := hostOf(l)
		if host == "" {
			host = h
		}
		if covers != nil && h != "" && !covers(h) {
			a.ForaDoEscopo = append(a.ForaDoEscopo, h)
		}
	}
	a.CausaRaiz = strings.ToLower(nz(f.VulnClass, titulo)) + "@" + host
	a.ComoCorrigir = comoCorrigir(f)
	a.PromptParaIA = prompt(a)
	return a
}

// hostOf extracts the host from labels like "GET https://a.b/c", "a.b:443", "1.2.3.4:80".
func hostOf(label string) string {
	s := label
	if i := strings.LastIndex(s, " "); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i > 0 {
			return strings.ToLower(s[1:i])
		}
	}
	if strings.Count(s, ":") == 1 {
		s = s[:strings.Index(s, ":")]
	}
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:n])) + "…"
}

var (
	headingRE = regexp.MustCompile(`(?im)^#{1,6}\s*(.+?)\s*$`)
	fixWordRE = regexp.MustCompile(`(?i)(remedia|recommend|recomenda|mitiga|fix|correc|corrig|solu|how to)`)
	bulletRE  = regexp.MustCompile(`^\s*(?:[-*+]|\d+[.)])\s+`)
)

// comoCorrigir extracts the remediation section of the ARTEX finding report
// when present; otherwise uses defensive guidance by vulnerability class.
func comoCorrigir(f artex.Finding) []string {
	if steps := extractFix(f.Report); len(steps) > 0 {
		return append(steps, passoReteste)
	}
	return append(fallback(f.VulnClass+" "+f.Name), passoReteste)
}

const passoReteste = "Depois de corrigir, peça a reverificação (reteste) no guardIAn para confirmar que o problema não aparece mais."

func extractFix(md string) []string {
	if strings.TrimSpace(md) == "" {
		return nil
	}
	locs := headingRE.FindAllStringSubmatchIndex(md, -1)
	for i, l := range locs {
		title := md[l[2]:l[3]]
		if !fixWordRE.MatchString(title) {
			continue
		}
		end := len(md)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		var out []string
		var para []string
		flush := func() {
			if len(para) > 0 {
				out = append(out, strings.Join(para, " "))
				para = nil
			}
		}
		inCode := false
		for _, line := range strings.Split(md[l[1]:end], "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "```") {
				inCode = !inCode
				flush()
				continue
			}
			if inCode {
				continue
			}
			switch {
			case t == "":
				flush()
			case bulletRE.MatchString(t):
				flush()
				para = append(para, bulletRE.ReplaceAllString(t, ""))
			default:
				para = append(para, t)
			}
		}
		flush()
		var clean []string
		for _, s := range out {
			s = truncate(Redact(strings.TrimSpace(s)), 400)
			if s != "" {
				clean = append(clean, s)
			}
			if len(clean) == 8 {
				break
			}
		}
		if len(clean) > 0 {
			return clean
		}
	}
	return nil
}

func fallback(cls string) []string {
	c := strings.ToLower(cls)
	has := func(ws ...string) bool {
		for _, w := range ws {
			if strings.Contains(c, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("sqli", "sql injection", "sql_injection", "injeção sql"):
		return []string{
			"Troque a montagem de SQL por concatenação por consultas parametrizadas (prepared statements) ou pelo ORM.",
			"Valide e restrinja os tipos de entrada no servidor.",
			"Use um usuário de banco com o menor privilégio necessário.",
		}
	case has("xss", "cross-site scripting", "html injection"):
		return []string{
			"Escape a saída conforme o contexto (HTML, atributo, JavaScript, URL) em vez de inserir texto cru na página.",
			"Evite APIs como innerHTML / dangerouslySetInnerHTML com dados do usuário.",
			"Adicione uma Content Security Policy restritiva como camada extra.",
		}
	case has("idor", "bola", "authz", "authorization", "access control", "broken access", "privilege"):
		return []string{
			"Verifique no servidor, em toda rota, se o usuário logado é dono ou tem permissão sobre o recurso pedido.",
			"Não confie em IDs, papéis ou flags vindos do navegador.",
			"Crie testes automatizados com dois usuários fictícios para garantir que um não acessa os dados do outro.",
		}
	case has("ssrf"):
		return []string{
			"Restrinja as URLs que o servidor pode buscar a uma lista de destinos permitidos.",
			"Bloqueie endereços internos, de metadados de nuvem e redirecionamentos para eles.",
		}
	case has("secret", "key", "token", "credential", "password", "exposure", "leak", "disclosure"):
		return []string{
			"Revogue e gere de novo a credencial exposta no painel do serviço.",
			"Remova o segredo do código enviado ao navegador e do histórico do repositório.",
			"Guarde segredos só em variáveis de ambiente protegidas no servidor, com o menor privilégio possível.",
		}
	case has("cors"):
		return []string{
			"Restrinja Access-Control-Allow-Origin às origens próprias do sistema; nunca reflita a origem recebida com credenciais.",
		}
	case has("jwt", "session", "auth", "login", "csrf"):
		return []string{
			"Revise a autenticação e a sessão: tokens assinados e validados no servidor, expiração curta, cookies HttpOnly/Secure/SameSite.",
			"Proteja ações que mudam estado contra CSRF.",
		}
	case has("rls", "supabase", "database", "storage", "bucket"):
		return []string{
			"Ative controle de acesso por linha (RLS) ou regras equivalentes e crie políticas de menor privilégio.",
			"Teste as regras com contas fictícias antes de aplicar em produção.",
		}
	}
	return []string{
		"Reproduza o problema em ambiente de desenvolvimento com dados fictícios, a partir da evidência técnica.",
		"Corrija a causa raiz no servidor (não apenas esconda o sintoma no navegador).",
		"Adicione um teste automatizado que falharia antes da correção.",
	}
}

func prompt(a Achado) string {
	onde := "no local indicado no relatório"
	if len(a.Onde) > 0 {
		onde = "em " + strings.Join(a.Onde, ", ")
	}
	return fmt.Sprintf("Corrija este achado de segurança no meu projeto: %s (gravidade %s), %s. "+
		"Resumo do problema: %s "+
		"Não copie nem imprima segredos ou dados reais. Encontre a causa raiz, aplique a correção com o menor privilégio possível e mantenha o comportamento do sistema. "+
		"Não altere produção nem faça deploy. Mostre os arquivos alterados e como testar localmente com dados fictícios. "+
		"Antes de qualquer migração ou ação irreversível, pare e me peça autorização.",
		a.Titulo, strings.ToLower(a.GravidadeRotulo), onde, truncate(a.Impacto, 300))
}
