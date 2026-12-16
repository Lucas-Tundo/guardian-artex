// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package report turns the bridge package into the pages the buyer sees.
// The internal engine name never appears.
package report

import (
	"html/template"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/integrations/guardian/traduzir"
	"github.com/Autumn-27/artex/portal/internal/termbuild"
)

var (
	engineWord = regexp.MustCompile(`(?i)\bartex\b`)
	termoID    = regexp.MustCompile(`termo GA-[0-9a-fA-F]+`)
	hips       = regexp.MustCompile(`(\d+) hipótese\(s\)`)
)

// Item is one problem in plain language.
type Item struct {
	Titulo    string   `json:"titulo"`
	Gravidade string   `json:"gravidade"`
	Rotulo    string   `json:"rotulo"`
	Onde      []string `json:"onde"`
	Impacto   string   `json:"impacto"`
	Evidencia string   `json:"evidencia"`
	Passos    []string `json:"passos"`
	Prompt    string   `json:"prompt"`
}

// View is the customer-facing result.
type View struct {
	Nota       int      `json:"nota"`
	Faixa      string   `json:"faixa"`
	Observacao string   `json:"observacao"`
	Resumo     []string `json:"resumo"`
	Achados    []Item   `json:"achados"`
	Hipoteses  []Item   `json:"hipoteses"`
	Plano      []string `json:"plano"`
	Avisos     []string `json:"avisos"`
	Escopo     []string `json:"escopo"`
	Metodo     string   `json:"metodo"`
	Criticos   int      `json:"criticos"`
	Kind       string   `json:"tipo"`
	Projeto    string   `json:"projeto"`
	Quando     string   `json:"quando"`
}

// FromPackage builds the view. kind is "site" or "codigo".
func FromPackage(p traduzir.Pacote, kind string) View {
	v := View{
		Nota:       p.Nota.Valor,
		Faixa:      limpar(p.Nota.Faixa),
		Observacao: "A nota resume o que foi visto aqui e não é um certificado de segurança.",
		Kind:       kind,
		Projeto:    limpar(p.Identificacao.Projeto),
		Quando:     p.GeradoEm.Local().Format("02/01/2006"),
		Criticos:   p.Contagem[traduzir.Critica],
	}
	for _, s := range p.Resumo {
		v.Resumo = append(v.Resumo, limpar(s))
	}
	if kind == "codigo" {
		v.Metodo = "Leitura do código que você enviou, sem acessar nenhum site."
		v.Escopo = []string{"Código enviado por você"}
		v.Projeto = strings.TrimSuffix(v.Projeto, "")
		if v.Projeto == termbuild.SentinelHost || strings.Contains(v.Projeto, "revisao-estatica") {
			v.Projeto = "Seu código"
		}
	} else {
		v.Metodo = "Verificação cuidadosa, só no endereço que você autorizou e provou que é seu."
		for _, s := range p.Identificacao.EscopoAutorizado {
			if s == termbuild.SentinelHost {
				continue
			}
			v.Escopo = append(v.Escopo, s)
		}
	}
	for _, a := range p.Achados {
		if !a.ContaNaNota {
			continue
		}
		v.Achados = append(v.Achados, item(a, kind))
	}
	for _, a := range p.Hipoteses {
		v.Hipoteses = append(v.Hipoteses, item(a, kind))
	}
	seen := map[string]bool{}
	push := func(step string) {
		step = strings.TrimSpace(step)
		if step == "" || seen[step] {
			return
		}
		seen[step] = true
		v.Plano = append(v.Plano, step)
	}
	for _, a := range v.Achados {
		push(a.Titulo)
		for _, p := range a.Passos {
			push(p)
		}
	}
	if len(v.Plano) == 0 {
		v.Plano = []string{"Não há um passo urgente. Quando mudar o site, vale rodar de novo."}
	} else {
		push("Quando terminar os ajustes, peça uma nova verificação para confirmar.")
	}
	for _, s := range p.Avisos {
		if strings.Contains(strings.ToLower(s), "fora do termo") || strings.Contains(s, "fora do endereço") {
			v.Avisos = append(v.Avisos, "Um ponto encontrado ficou fora do endereço autorizado e não entrou na nota.")
			continue
		}
		if strings.Contains(strings.ToLower(s), "parcial") {
			continue
		}
		if t := limpar(s); t != "" && !strings.Contains(strings.ToLower(t), "guardIAn ainda") {
			v.Avisos = append(v.Avisos, t)
		}
	}
	return v
}

func item(a traduzir.Achado, kind string) Item {
	it := Item{
		Titulo:    limpar(a.Titulo),
		Gravidade: a.Gravidade,
		Rotulo:    a.GravidadeRotulo,
		Impacto:   limpar(a.Impacto),
		Evidencia: limpar(a.EvidenciaMinima),
		Prompt:    limpar(a.PromptParaIA),
	}
	for _, p := range a.ComoCorrigir {
		it.Passos = append(it.Passos, limpar(p))
	}
	if kind == "codigo" {
		it.Onde = []string{"No código que você enviou"}
	} else {
		for _, o := range a.Onde {
			o = limpar(o)
			if strings.Contains(o, termbuild.SentinelHost) {
				continue
			}
			it.Onde = append(it.Onde, o)
		}
	}
	return it
}

func limpar(s string) string {
	s = engineWord.ReplaceAllString(s, "guardIAn")
	s = termoID.ReplaceAllString(s, "endereço que você autorizou")
	s = hips.ReplaceAllStringFunc(s, func(m string) string {
		parts := hips.FindStringSubmatch(m)
		if len(parts) == 2 && parts[1] == "1" {
			return "1 hipótese"
		}
		if len(parts) == 2 {
			return parts[1] + " hipóteses"
		}
		return m
	})
	return strings.TrimSpace(s)
}

// HTML renders a standalone page the buyer can save or print.
func HTML(v View) ([]byte, error) {
	var b strings.Builder
	if err := page.Execute(&b, v); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

var page = template.Must(template.New("relatorio").Funcs(template.FuncMap{
	"grav": func(g string) string {
		switch g {
		case "critica":
			return "Crítico"
		case "alta":
			return "Alto"
		case "media":
			return "Médio"
		case "baixa":
			return "Baixo"
		default:
			return "Para observar"
		}
	},
}).Parse(`<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<title>guardIAn — resultado</title>
<style>
  :root { --orange:#FF6A13; --ink:#2B2B2B; --cream:#F7F1E8; --paper:#F4F0EA; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: "Segoe UI", "Trebuchet MS", sans-serif; color:var(--ink); background:var(--paper); }
  main { max-width: 760px; margin: 0 auto; padding: 32px 20px 64px; }
  .logo { font-weight: 800; font-size: 28px; letter-spacing: -0.04em; }
  .logo span { color: var(--orange); }
  .score { display:flex; gap:18px; align-items:center; background:#fff; border-radius:28px; padding:22px; margin:22px 0; }
  .num { font-size: 56px; font-weight: 800; line-height: 1; }
  .faixa { text-transform: lowercase; color:#6b625c; }
  h2 { font-size: 18px; margin: 28px 0 8px; }
  .card { background:#fff; border-radius: 22px; padding: 16px 18px; margin: 10px 0; }
  .tag { display:inline-block; border-radius: 999px; padding: 2px 10px; font-size: 12px; font-weight: 700; background: var(--cream); }
  .tag.critica, .tag.alta { background: #FFE1D0; color: #9A3412; }
  ol { padding-left: 18px; }
  li { margin: 6px 0; }
  .note { color:#6b625c; font-size: 14px; }
  @media print { body { background:#fff; } .card, .score { break-inside: avoid; } }
</style>
</head>
<body>
<main>
  <div class="logo">guard<span>IA</span>n</div>
  <p class="note">{{.Projeto}} · {{.Quando}}</p>
  <div class="score">
    <div class="num">{{.Nota}}</div>
    <div>
      <strong>{{.Faixa}}</strong>
      <div class="note">{{.Observacao}}</div>
    </div>
  </div>
  <h2>Em poucas linhas</h2>
  {{range .Resumo}}<p>{{.}}</p>{{end}}
  <h2>O que encontramos</h2>
  {{if not .Achados}}<p>Nada confirmado neste olhar.</p>{{end}}
  {{range .Achados}}
  <article class="card">
    <span class="tag {{.Gravidade}}">{{grav .Gravidade}}</span>
    <h3>{{.Titulo}}</h3>
    <p>{{.Impacto}}</p>
    {{if .Onde}}<p class="note">{{range .Onde}}{{.}} {{end}}</p>{{end}}
  </article>
  {{end}}
  {{if .Hipoteses}}
  <h2>Ainda não confirmamos</h2>
  <p class="note">Estes pontos não entram na nota.</p>
  {{range .Hipoteses}}<article class="card"><h3>{{.Titulo}}</h3><p>{{.Impacto}}</p></article>{{end}}
  {{end}}
  <h2>O que fazer agora</h2>
  <ol>{{range .Plano}}<li>{{.}}</li>{{end}}</ol>
  <p class="note">{{.Metodo}}</p>
</main>
</body>
</html>`))

// When returns a stable stamp for tests that only check the document is non-empty.
func When(t time.Time) string { return t.UTC().Format(time.RFC3339) }
