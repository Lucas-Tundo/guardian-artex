// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Command artex-guardian is the bridge ("agente tradutor") between a guardIAn
// authorization term and an ARTEX instance.
//
//	artex-guardian validar -termo termo.json
//	artex-guardian iniciar -termo termo.json [-timeout 4h] [-perfil web_api] [-dry-run]
//	artex-guardian status  -task ID [-termo termo.json]
//	artex-guardian coletar -task ID -termo termo.json [-out pacote.json]
//
// Connection: ARTEX_URL (default http://127.0.0.1:8787) and either
// ARTEX_TOKEN (session Bearer) or ARTEX_USER + ARTEX_PASSWORD.
//
// The bridge never creates a task without a valid term, always sends the
// term as a dedicated ARTEX company scope (company_ids), forces
// target_gate=true and turbo=false, and pauses the task if the egress ARTEX
// reports is not fully inside the term.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/integrations/guardian/artex"
	"github.com/Autumn-27/artex/integrations/guardian/termo"
	"github.com/Autumn-27/artex/integrations/guardian/traduzir"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	var err error
	switch os.Args[1] {
	case "validar":
		err = cmdValidar(os.Args[2:])
	case "iniciar":
		err = cmdIniciar(ctx, os.Args[2:])
	case "status":
		err = cmdStatus(ctx, os.Args[2:])
	case "coletar":
		err = cmdColetar(ctx, os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "uso: artex-guardian validar|iniciar|status|coletar [flags]  (veja integrations/guardian/README.md)")
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func loadValid(path string, now time.Time) (*termo.Termo, string, error) {
	if path == "" {
		return nil, "", errors.New("-termo obrigatorio")
	}
	t, raw, err := termo.Load(path)
	if err != nil {
		return nil, "", err
	}
	if errs := t.Validate(now); len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = "  - " + e.Error()
		}
		return nil, "", fmt.Errorf("termo NAO autoriza a auditoria:\n%s", strings.Join(msgs, "\n"))
	}
	return t, termo.Fingerprint(raw), nil
}

func client(ctx context.Context) (*artex.Client, error) {
	u := os.Getenv("ARTEX_URL")
	if u == "" {
		u = "http://127.0.0.1:8787"
	}
	c, err := artex.New(u, os.Getenv("ARTEX_TOKEN"))
	if err != nil {
		return nil, err
	}
	if err := c.Health(ctx); err != nil {
		return nil, fmt.Errorf("ARTEX indisponivel em %s: %w", u, err)
	}
	if c.Token == "" {
		user, pass := os.Getenv("ARTEX_USER"), os.Getenv("ARTEX_PASSWORD")
		if user == "" {
			user = "ARTEX"
		}
		if pass == "" {
			return nil, errors.New("defina ARTEX_TOKEN ou ARTEX_PASSWORD")
		}
		if err := c.Login(ctx, user, pass); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func cmdValidar(args []string) error {
	fs := flag.NewFlagSet("validar", flag.ExitOnError)
	path := fs.String("termo", "", "arquivo JSON do termo guardIAn")
	_ = fs.Parse(args)
	t, fp, err := loadValid(*path, time.Now())
	if err != nil {
		return err
	}
	printJSON(map[string]any{
		"autorizado":   true,
		"termo_id":     t.TermoID,
		"termo_sha256": fp,
		"company":      t.CompanyName(),
		"scope":        t.ScopeInputs(),
		"janela_fim":   t.Janela.Fim,
	})
	return nil
}

// Description and Goal mirror the term so the ARTEX planner sees the same
// limits the client signed. They are guidance; the hard limit is the
// company scope + target_gate + sandbox egress.
func description(t *termo.Termo, fp string) string {
	var scope []string
	for _, s := range t.ScopeInputs() {
		scope = append(scope, s.Value)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[guardIAn] Termo de autorizacao %s (sha256 do termo %s; PDF assinado %s).\n", t.TermoID, fp, t.DocumentoAssinadoSHA256)
	fmt.Fprintf(&b, "Cliente: %s. Responsavel: %s. Assinado por %s em %s.\n", t.Cliente.Nome, t.Cliente.Responsavel, t.AssinadoPor, t.AssinadoEm.Format(time.RFC3339))
	fmt.Fprintf(&b, "Janela autorizada: %s ate %s.\n", t.Janela.Inicio.Format(time.RFC3339), t.Janela.Fim.Format(time.RFC3339))
	fmt.Fprintf(&b, "Escopo autorizado (SOMENTE estes alvos e subdominios dos hosts listados): %s.\n", strings.Join(scope, ", "))
	fmt.Fprintf(&b, "Fora do escopo (nao tocar): %s.\n", strings.Join(t.ForaDoEscopo, "; "))
	rules := []string{"sem negacao de servico ou carga excessiva", "sem alterar ou apagar dados reais"}
	if t.Restricoes.SomenteContasDeTeste {
		rules = append(rules, "usar somente contas de teste fornecidas pelo cliente")
	}
	fmt.Fprintf(&b, "Regras: %s.", strings.Join(rules, "; "))
	if t.Observacoes != "" {
		fmt.Fprintf(&b, "\nObservacoes do termo: %s", t.Observacoes)
	}
	return b.String()
}

const goal = "Avaliar a seguranca dos sistemas do escopo autorizado e registrar cada vulnerabilidade com evidencia e recomendacao de correcao. " +
	"Teste nao destrutivo: nada de negacao de servico, nada de alterar ou apagar dados reais, nada fora do escopo listado. " +
	"Em qualquer duvida sobre escopo ou impacto, pare e peca aprovacao do operador."

func cmdIniciar(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("iniciar", flag.ExitOnError)
	path := fs.String("termo", "", "arquivo JSON do termo guardIAn")
	timeout := fs.Duration("timeout", 4*time.Hour, "tempo maximo da tarefa (limitado ao fim da janela)")
	perfil := fs.String("perfil", "", "coverage_profile opcional: web_api | auth_access | recon_surface")
	dry := fs.Bool("dry-run", false, "so mostra o que seria enviado, sem chamar o ARTEX")
	_ = fs.Parse(args)

	now := time.Now()
	t, fp, err := loadValid(*path, now)
	if err != nil {
		return err
	}
	scope := t.ScopeInputs()
	limit := *timeout
	if rest := t.Janela.Fim.Sub(now); rest < limit {
		limit = rest
	}
	if limit < 10*time.Minute {
		return fmt.Errorf("menos de 10 minutos ate o fim da janela (%s); emita um termo novo", t.Janela.Fim.Format(time.RFC3339))
	}
	yes, no := true, false
	req := artex.CreateTaskRequest{
		Name:            "guardIAn | " + t.Cliente.Nome + " | " + t.TermoID,
		Description:     description(t, fp),
		Goal:            goal,
		TimeoutSeconds:  int(limit.Seconds()),
		TargetGate:      &yes,
		Turbo:           &no,
		TaskMode:        "goal",
		CoverageProfile: *perfil,
	}
	if *dry {
		req.CompanyIDs = []int64{0}
		printJSON(map[string]any{"dry_run": true, "company": t.CompanyName(), "scope": scope, "task": req})
		return nil
	}

	c, err := client(ctx)
	if err != nil {
		return err
	}
	companyID, res, err := ensureCompany(ctx, c, t, scope)
	if err != nil {
		return err
	}
	if res.Invalid > 0 || len(res.Errors) > 0 {
		return fmt.Errorf("ARTEX recusou parte do escopo (invalid=%d): %v — nenhuma tarefa criada", res.Invalid, res.Errors)
	}
	req.CompanyIDs = []int64{companyID}
	task, err := c.CreateTask(ctx, req)
	if err != nil {
		return err
	}
	// Post-creation guard: if anything is off, pause and fail loudly.
	if problem := verifyTask(ctx, c, t, task.ID, companyID); problem != "" {
		perr := c.PauseTask(ctx, task.ID)
		return fmt.Errorf("tarefa %s criada mas reprovada na conferencia (%s); pausada=%v", task.ID, problem, perr == nil)
	}
	eg, _ := c.TaskEgress(ctx, task.ID)
	printJSON(map[string]any{
		"task_id":      task.ID,
		"company_id":   companyID,
		"company":      t.CompanyName(),
		"termo_id":     t.TermoID,
		"termo_sha256": fp,
		"timeout_s":    req.TimeoutSeconds,
		"egress":       eg,
		"warnings":     res.Warnings,
	})
	return nil
}

func ensureCompany(ctx context.Context, c *artex.Client, t *termo.Termo, scope []artex.ScopeInput) (int64, artex.ScopeResult, error) {
	name := t.CompanyName()
	res, err := c.CreateCompany(ctx, name, scope)
	if err == nil {
		if res.ID == 0 {
			return 0, res, errors.New("ARTEX nao devolveu o id da company")
		}
		return res.ID, res, nil
	}
	if !artex.IsStatus(err, 409) {
		return 0, res, err
	}
	// Same term re-run: reuse its company and RESET the scope to exactly the term.
	list, lerr := c.ListCompanies(ctx)
	if lerr != nil {
		return 0, res, lerr
	}
	for _, co := range list {
		if co.Name == name {
			r, err := c.ReplaceCompanyScope(ctx, co.ID, scope, "guardIAn termo "+t.TermoID)
			return co.ID, r, err
		}
	}
	return 0, res, fmt.Errorf("company %q existe mas nao foi encontrada na lista", name)
}

func verifyTask(ctx context.Context, c *artex.Client, t *termo.Termo, taskID string, companyID int64) string {
	got, err := c.GetTask(ctx, taskID)
	if err != nil {
		return "nao consegui reler a tarefa: " + err.Error()
	}
	if !slices.Contains(got.CompanyIDs, companyID) || len(got.CompanyIDs) != 1 {
		return fmt.Sprintf("company_ids=%v, esperado [%d]", got.CompanyIDs, companyID)
	}
	if !got.TargetGate {
		return "target_gate desligado"
	}
	if got.Turbo {
		return "turbo ligado"
	}
	return checkEgress(ctx, c, t, taskID)
}

// checkEgress compares the allow-list ARTEX applied with the term.
func checkEgress(ctx context.Context, c *artex.Client, t *termo.Termo, taskID string) string {
	eg, err := c.TaskEgress(ctx, taskID)
	if err != nil {
		return "nao consegui ler o egress: " + err.Error()
	}
	if eg.ScopeError != "" {
		return "scope_error do ARTEX: " + eg.ScopeError
	}
	if eg.SandboxMode != "" && !strings.EqualFold(eg.SandboxMode, "required") {
		return "sandbox_mode=" + eg.SandboxMode + " (exigido: required)"
	}
	for _, d := range eg.Domains {
		if !t.Covers(d) {
			return "egress libera dominio fora do termo: " + d
		}
	}
	for _, n := range eg.CIDRs {
		if !t.Covers(n) {
			return "egress libera rede fora do termo: " + n
		}
	}
	return ""
}

func cmdStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	id := fs.String("task", "", "id da tarefa ARTEX")
	path := fs.String("termo", "", "termo (opcional) para conferir o egress")
	_ = fs.Parse(args)
	if *id == "" {
		return errors.New("-task obrigatorio")
	}
	c, err := client(ctx)
	if err != nil {
		return err
	}
	task, err := c.GetTask(ctx, *id)
	if err != nil {
		return err
	}
	out := map[string]any{"task": task}
	if *path != "" {
		t, _, err := termo.Load(*path)
		if err != nil {
			return err
		}
		if p := checkEgress(ctx, c, t, *id); p != "" {
			perr := c.PauseTask(ctx, *id)
			out["egress_problema"] = p
			out["pausada"] = perr == nil
		} else {
			out["egress_ok"] = true
		}
	}
	printJSON(out)
	return nil
}

func cmdColetar(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("coletar", flag.ExitOnError)
	id := fs.String("task", "", "id da tarefa ARTEX")
	path := fs.String("termo", "", "termo usado em iniciar")
	outPath := fs.String("out", "", "arquivo de saida (padrao: stdout)")
	semVerif := fs.Bool("aceitar-nao-verificados", false, "conta na nota achados confirmed mesmo sem verification_status=verified")
	semRel := fs.Bool("sem-relatorio", false, "nao inclui o relatorio tecnico Markdown do ARTEX no pacote")
	_ = fs.Parse(args)
	if *id == "" || *path == "" {
		return errors.New("-task e -termo obrigatorios")
	}
	t, raw, err := termo.Load(*path)
	if err != nil {
		return err
	}
	fp := termo.Fingerprint(raw)
	c, err := client(ctx)
	if err != nil {
		return err
	}
	task, err := c.GetTask(ctx, *id)
	if err != nil {
		return err
	}
	if !strings.Contains(task.Description, fp) {
		return fmt.Errorf("a tarefa %s nao foi criada com este termo (sha256 %s ausente da descricao)", *id, fp)
	}
	findings, err := c.ListTaskFindings(ctx, *id)
	if err != nil {
		return err
	}
	// Detail endpoint carries the per-finding Markdown report (remediation).
	for i := range findings {
		if i >= 200 {
			break
		}
		f := &findings[i]
		if f.Report == "" && f.FindingID != "" {
			if d, err := c.GetFinding(ctx, f.FindingID, *id); err == nil {
				f.Report = d.Report
			}
		}
	}
	md := ""
	if !*semRel {
		md, _ = c.TaskReport(ctx, *id)
	}
	var escopo []string
	for _, s := range t.ScopeInputs() {
		escopo = append(escopo, s.Value)
	}
	p := traduzir.Traduzir(traduzir.Entrada{
		Projeto:           t.Cliente.Nome,
		TermoID:           t.TermoID,
		TermoSHA256:       fp,
		EscopoAutorizado:  escopo,
		ForaDoEscopo:      t.ForaDoEscopo,
		Task:              task,
		Findings:          findings,
		RelatorioMD:       md,
		Covers:            t.Covers,
		ExigirVerificacao: !*semVerif,
	})
	if *outPath == "" {
		printJSON(p)
		return nil
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, b, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pacote guardIAn gravado em %s: nota %d (%s), %d achados, %d hipoteses\n",
		*outPath, p.Nota.Valor, p.Nota.Faixa, len(p.Achados), len(p.Hipoteses))
	return nil
}
