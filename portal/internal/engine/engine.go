// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package engine drives a check through the existing bridge: a validated
// term becomes one company, one task with the gate on and turbo off, and
// the translator's package. A code reading uses the same path with a
// sentinel scope so the sandbox has nothing real to contact.
package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/integrations/guardian/artex"
	"github.com/Autumn-27/artex/integrations/guardian/termo"
	"github.com/Autumn-27/artex/integrations/guardian/traduzir"
)

const goalSite = "Avaliar a seguranca dos sistemas do escopo autorizado e registrar cada vulnerabilidade com evidencia e recomendacao de correcao. " +
	"Teste nao destrutivo: nada de negacao de servico, nada de alterar ou apagar dados reais, nada fora do escopo listado. " +
	"Em qualquer duvida sobre escopo ou impacto, pare e peca aprovacao do operador."

const goalCode = "REVISAO ESTATICA DE CODIGO. Nao faca nenhuma requisicao de rede, nao resolva DNS, nao abra sockets. " +
	"O codigo a revisar esta na descricao. Registre achados apenas sobre esse codigo. Nada de teste ativo."

// Engine talks to one ARTEX (or to the local mock that speaks the same API).
type Engine struct {
	URL      string
	User     string
	Password string
	Token    string

	mu     sync.Mutex
	client *artex.Client
}

// Open logs in once and reuses the session.
func (e *Engine) Open(ctx context.Context) (*artex.Client, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.client != nil && e.client.Token != "" {
		return e.client, nil
	}
	c, err := artex.New(e.URL, e.Token)
	if err != nil {
		return nil, err
	}
	if err := c.Health(ctx); err != nil {
		return nil, fmt.Errorf("o guardIAn não conseguiu começar agora")
	}
	if c.Token == "" {
		user := e.User
		if user == "" {
			user = "ARTEX"
		}
		if e.Password == "" {
			return nil, fmt.Errorf("o guardIAn não está configurado")
		}
		if err := c.Login(ctx, user, e.Password); err != nil {
			return nil, fmt.Errorf("o guardIAn não conseguiu começar agora")
		}
	}
	e.client = c
	return c, nil
}

// Started is the handle of a task that passed the egress check.
type Started struct {
	TaskID    string
	CompanyID int64
}

// Iniciar creates the company and the task, then pauses the task if the
// allow-list is not exactly the term. No call is made when the term is invalid.
func (e *Engine) Iniciar(ctx context.Context, t *termo.Termo, raw []byte, codeExcerpt string) (Started, error) {
	now := time.Now()
	if errs := t.Validate(now); len(errs) > 0 {
		return Started{}, fmt.Errorf("a autorização não foi aceita")
	}
	c, err := e.Open(ctx)
	if err != nil {
		return Started{}, err
	}
	scope := t.ScopeInputs()
	companyID, res, err := ensureCompany(ctx, c, t, scope)
	if err != nil {
		return Started{}, fmt.Errorf("não consegui preparar a verificação")
	}
	if res.Invalid > 0 || len(res.Errors) > 0 {
		return Started{}, fmt.Errorf("não consegui travar o endereço autorizado")
	}
	fp := termo.Fingerprint(raw)
	limit := 2 * time.Hour
	if rest := t.Janela.Fim.Sub(now); rest < limit {
		limit = rest
	}
	if limit < 10*time.Minute {
		return Started{}, fmt.Errorf("a janela de autorização está curta demais")
	}
	yes, no := true, false
	goal := goalSite
	if codeExcerpt != "" {
		goal = goalCode
	}
	req := artex.CreateTaskRequest{
		Name:           "guardIAn | " + t.Cliente.Nome + " | " + t.TermoID,
		Description:    description(t, fp, codeExcerpt),
		Goal:           goal,
		CompanyIDs:     []int64{companyID},
		TimeoutSeconds: int(limit.Seconds()),
		TargetGate:     &yes,
		Turbo:          &no,
		TaskMode:       "goal",
	}
	task, err := c.CreateTask(ctx, req)
	if err != nil {
		return Started{}, fmt.Errorf("não consegui começar a verificação")
	}
	if problem := verifyTask(ctx, c, t, task.ID, companyID); problem != "" {
		_ = c.PauseTask(ctx, task.ID)
		return Started{}, fmt.Errorf("a verificação foi interrompida porque saiu do endereço autorizado")
	}
	return Started{TaskID: task.ID, CompanyID: companyID}, nil
}

// Snapshot is a poll of a running task.
type Snapshot struct {
	Status   string
	Findings int
	Done     bool
	Problem  string
}

// Status re-reads the task and the allow-list. A problem means the task was paused.
func (e *Engine) Status(ctx context.Context, taskID string, t *termo.Termo) (Snapshot, error) {
	c, err := e.Open(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	task, err := c.GetTask(ctx, taskID)
	if err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{
		Status:   task.Status,
		Findings: task.Findings.Critical + task.Findings.High + task.Findings.Medium + task.Findings.Low,
		Done:     task.Finished(),
	}
	if t != nil {
		if p := checkEgress(ctx, c, t, taskID); p != "" {
			_ = c.PauseTask(ctx, taskID)
			snap.Problem = "a verificação foi interrompida porque saiu do endereço autorizado"
		}
	}
	return snap, nil
}

// Coletar translates the finished task. It refuses a task that was not
// created with this exact term.
func (e *Engine) Coletar(ctx context.Context, taskID string, t *termo.Termo, raw []byte) (traduzir.Pacote, error) {
	c, err := e.Open(ctx)
	if err != nil {
		return traduzir.Pacote{}, err
	}
	fp := termo.Fingerprint(raw)
	task, err := c.GetTask(ctx, taskID)
	if err != nil {
		return traduzir.Pacote{}, err
	}
	if !strings.Contains(task.Description, fp) {
		return traduzir.Pacote{}, fmt.Errorf("essa verificação não corresponde à autorização")
	}
	findings, err := c.ListTaskFindings(ctx, taskID)
	if err != nil {
		return traduzir.Pacote{}, err
	}
	for i := range findings {
		if i >= 200 {
			break
		}
		f := &findings[i]
		if f.Report == "" && f.FindingID != "" {
			if d, err := c.GetFinding(ctx, f.FindingID, taskID); err == nil {
				f.Report = d.Report
			}
		}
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
		Covers:            t.Covers,
		ExigirVerificacao: true,
	})
	return p, nil
}

func description(t *termo.Termo, fp, code string) string {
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
	b.WriteString("Regras: sem negacao de servico ou carga excessiva; sem alterar ou apagar dados reais.")
	if code != "" {
		b.WriteString("\n\nCODIGO PARA LEITURA ESTATICA (nao executar, nao contatar a rede):\n")
		b.WriteString(code)
	}
	return b.String()
}

func ensureCompany(ctx context.Context, c *artex.Client, t *termo.Termo, scope []artex.ScopeInput) (int64, artex.ScopeResult, error) {
	name := t.CompanyName()
	res, err := c.CreateCompany(ctx, name, scope)
	if err == nil {
		if res.ID == 0 {
			return 0, res, fmt.Errorf("sem id")
		}
		return res.ID, res, nil
	}
	if !artex.IsStatus(err, 409) {
		return 0, res, err
	}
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
	return 0, res, fmt.Errorf("company ausente")
}

func verifyTask(ctx context.Context, c *artex.Client, t *termo.Termo, taskID string, companyID int64) string {
	got, err := c.GetTask(ctx, taskID)
	if err != nil {
		return "releitura"
	}
	if len(got.CompanyIDs) != 1 || got.CompanyIDs[0] != companyID {
		return "company"
	}
	if !got.TargetGate || got.Turbo {
		return "gate"
	}
	return checkEgress(ctx, c, t, taskID)
}

func checkEgress(ctx context.Context, c *artex.Client, t *termo.Termo, taskID string) string {
	eg, err := c.TaskEgress(ctx, taskID)
	if err != nil {
		return "egress"
	}
	if eg.ScopeError != "" {
		return "scope"
	}
	if eg.SandboxMode != "" && !strings.EqualFold(eg.SandboxMode, "required") {
		return "sandbox"
	}
	for _, d := range eg.Domains {
		if !t.Covers(d) {
			return "dominio"
		}
	}
	for _, n := range eg.CIDRs {
		if !t.Covers(n) {
			return "rede"
		}
	}
	return ""
}
