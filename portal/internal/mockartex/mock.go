// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package mockartex is a local stand-in for the ARTEX HTTP API. It speaks
// only the routes the bridge uses, advances a task across phases, and never
// contacts a third party. Tests and `GUARDIAN_MOCK=1` use it.
package mockartex

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/integrations/guardian/artex"
)

// Server is the fake engine.
type Server struct {
	URL       string
	Fast      bool
	BadEgress bool
	Password  string
	Phase     time.Duration

	srv   *httptest.Server
	mu    sync.Mutex
	next  int64
	comps map[string]company
	tasks map[string]*task
}

type company struct {
	ID    int64
	Name  string
	Scope []artex.ScopeInput
}

type task struct {
	artex.Task
	Scope   []artex.ScopeInput
	Code    bool
	Excerpt string
	Polls   int
	Born    time.Time
	Paused  bool
}

// New starts the fake on a loopback port.
func New(fast, badEgress bool) *Server {
	m := &Server{
		Fast:      fast,
		BadEgress: badEgress,
		Password:  "senha-de-teste",
		Phase:     3 * time.Second,
		comps:     map[string]company{},
		tasks:     map[string]*task{},
	}
	m.srv = httptest.NewServer(m)
	m.URL = m.srv.URL
	return m
}

// Close stops the server.
func (m *Server) Close() { m.srv.Close() }

func (m *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/health":
		write(w, map[string]any{"ok": true})
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/login":
		m.login(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/companies":
		m.listCompanies(w)
	case r.Method == http.MethodPost && r.URL.Path == "/api/companies":
		m.createCompany(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/companies/") && strings.HasSuffix(r.URL.Path, "/scope"):
		m.replaceScope(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
		m.createTask(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/tasks/") && strings.HasSuffix(r.URL.Path, "/egress"):
		m.egress(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/tasks/") && strings.HasSuffix(r.URL.Path, "/control"):
		m.control(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/tasks/"):
		m.getTask(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
		m.findings(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/exploration/findings/"):
		m.finding(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/report":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("# Relatório técnico interno\nUso da equipe. Não entregar ao cliente.\n"))
	default:
		http.NotFound(w, r)
	}
}

func (m *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || (m.Password != "" && in.Password != m.Password) {
		http.Error(w, `{"error":"credenciais"}`, http.StatusUnauthorized)
		return
	}
	write(w, map[string]string{"token": "mock-token"})
}

func (m *Server) listCompanies(w http.ResponseWriter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]artex.Company, 0, len(m.comps))
	for _, c := range m.comps {
		out = append(out, artex.Company{ID: c.ID, Name: c.Name})
	}
	write(w, out)
}

func (m *Server) createCompany(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name  string             `json:"name"`
		Scope []artex.ScopeInput `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Name) == "" {
		http.Error(w, `{"error":"nome"}`, http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.comps {
		if c.Name == in.Name {
			http.Error(w, `{"error":"existe"}`, http.StatusConflict)
			return
		}
	}
	m.next++
	id := m.next
	m.comps[in.Name] = company{ID: id, Name: in.Name, Scope: in.Scope}
	write(w, map[string]any{"id": id, "scope_added": len(in.Scope), "scope_skipped": 0, "scope_invalid": 0})
}

func (m *Server) replaceScope(w http.ResponseWriter, r *http.Request) {
	idPart := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/companies/"), "/scope")
	var in struct {
		Scope []artex.ScopeInput `json:"scope"`
		Reset bool               `json:"reset"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, c := range m.comps {
		if itoa(c.ID) == idPart {
			c.Scope = in.Scope
			m.comps[name] = c
			write(w, map[string]any{"id": c.ID, "added": len(in.Scope), "invalid": 0})
			return
		}
	}
	http.NotFound(w, r)
}

func (m *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var in artex.CreateTaskRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, `{"error":"json"}`, http.StatusBadRequest)
		return
	}
	if in.TargetGate == nil || !*in.TargetGate || in.Turbo == nil || *in.Turbo || len(in.CompanyIDs) != 1 {
		http.Error(w, `{"error":"tarefa recusada"}`, http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var scope []artex.ScopeInput
	var found bool
	for _, c := range m.comps {
		if c.ID == in.CompanyIDs[0] {
			scope = c.Scope
			found = true
		}
	}
	if !found {
		http.Error(w, `{"error":"company"}`, http.StatusBadRequest)
		return
	}
	m.next++
	id := itoa(m.next)
	code := strings.Contains(in.Goal, "REVISAO ESTATICA") || strings.Contains(in.Description, "LEITURA ESTATICA")
	tk := &task{
		Task: artex.Task{
			ID: id, Name: in.Name, Description: in.Description, Status: "running",
			CreatedAt: time.Now().UTC().Format(time.RFC3339), CompanyIDs: in.CompanyIDs,
			TargetGate: true, Turbo: false,
		},
		Scope: scope, Code: code, Excerpt: in.Description, Born: time.Now(),
	}
	m.tasks[id] = tk
	write(w, tk.public())
}

func (m *Server) getTask(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/tasks/")
	m.mu.Lock()
	defer m.mu.Unlock()
	tk, ok := m.tasks[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	m.advance(tk)
	write(w, tk.public())
}

func (m *Server) advance(tk *task) {
	if tk.Paused {
		tk.Status = "paused"
		return
	}
	tk.Polls++
	stage := tk.Polls
	if !m.Fast {
		elapsed := time.Since(tk.Born)
		switch {
		case elapsed < m.Phase:
			stage = 1
		case elapsed < 2*m.Phase:
			stage = 2
		default:
			stage = 3
		}
	}
	findings := m.buildFindings(tk)
	switch {
	case stage <= 1:
		tk.Status = "running"
		tk.Findings = artex.Task{}.Findings
	case stage == 2:
		tk.Status = "running"
		tk.Findings.Critical, tk.Findings.High, tk.Findings.Medium, tk.Findings.Low = countSev(findings)
	default:
		tk.Status = "done"
		tk.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		tk.Findings.Critical, tk.Findings.High, tk.Findings.Medium, tk.Findings.Low = countSev(findings)
	}
}

func (m *Server) egress(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/tasks/"), "/egress")
	m.mu.Lock()
	defer m.mu.Unlock()
	tk, ok := m.tasks[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	var domains []string
	for _, s := range tk.Scope {
		if s.Kind == "domain" {
			domains = append(domains, s.Value)
		}
	}
	if m.BadEgress {
		domains = append(domains, "evil.example.invalid")
	}
	write(w, artex.Egress{SandboxMode: "required", Domains: domains, AllowRuleCount: len(domains)})
}

func (m *Server) control(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/tasks/"), "/control")
	m.mu.Lock()
	defer m.mu.Unlock()
	tk, ok := m.tasks[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	tk.Paused = true
	tk.Status = "paused"
	write(w, map[string]any{"ok": true})
}

func (m *Server) findings(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("task")
	m.mu.Lock()
	defer m.mu.Unlock()
	tk, ok := m.tasks[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if tk.Status == "running" && tk.Findings.High+tk.Findings.Medium+tk.Findings.Critical+tk.Findings.Low == 0 && !tk.Code {
		write(w, []artex.Finding{})
		return
	}
	if tk.Polls < 2 && m.Fast && tk.Status != "done" {
		write(w, []artex.Finding{})
		return
	}
	write(w, m.buildFindings(tk))
}

func (m *Server) finding(w http.ResponseWriter, r *http.Request) {
	// Detail is already on the list payload. Return an empty report supplement.
	write(w, artex.Finding{Report: ""})
}

func (m *Server) buildFindings(tk *task) []artex.Finding {
	host := "revisao-estatica.invalid"
	for _, s := range tk.Scope {
		if s.Kind == "domain" && s.Value != "" {
			host = s.Value
			break
		}
	}
	if tk.Code {
		return codeFindings(tk.Excerpt)
	}
	return []artex.Finding{
		{
			ID: "1", FindingID: "1", VulnClass: "idor", Name: "Outras pessoas podem ver pedidos trocando o número na URL",
			Severity: "high", Status: "confirmed",
			Summary:  "Quem está logado consegue abrir o pedido de outra pessoa só mudando o número no endereço.",
			Evidence: "GET /pedidos/1002 com a conta de teste A devolveu o pedido da conta de teste B.",
			Report:   "## Correção\n- Confira no servidor, em toda página, se o pedido é da pessoa que está logada.\n- Não use o número que veio na URL para decidir de quem é o pedido.\n- Crie um teste com duas contas fictícias.",
			PoELevel: 3, VerificationStatus: "verified", TrafficCount: 2,
			Assets: []artex.Asset{{Label: "GET https://" + host + "/pedidos/1002"}},
		},
		{
			ID: "2", FindingID: "2", VulnClass: "missing-security-headers", Name: "Falta uma trava de proteção no navegador",
			Severity: "medium", Status: "confirmed",
			Summary:  "A página principal não envia uma regra que dificulta um script indevido no navegador.",
			Evidence: "A resposta de GET / não trouxe o cabeçalho Content-Security-Policy.",
			Report:   "## Correção\n- Envie um cabeçalho Content-Security-Policy restrito a partir do servidor.\n- Evite liberar scripts de qualquer origem.",
			PoELevel: 1, VerificationStatus: "verified",
			Assets: []artex.Asset{{Label: "GET https://" + host + "/"}},
		},
		{
			ID: "3", FindingID: "3", VulnClass: "sqli", Name: "A busca pode estar montando a consulta do banco com o texto digitado",
			Severity: "critical", Status: "pending",
			Summary:  "Apareceu um erro de banco quando a busca recebeu um apóstrofo. Ainda não há prova de que dê para explorar.",
			Evidence: "GET /busca?q=' mostrou uma mensagem de erro do banco.",
			PoELevel: 0, VerificationStatus: "not_assessed",
			Assets: []artex.Asset{{Label: "GET https://" + host + "/busca?q="}},
		},
	}
}

func codeFindings(excerpt string) []artex.Finding {
	low := strings.ToLower(excerpt)
	var out []artex.Finding
	add := func(id, class, name, sev, summary, fix string) {
		out = append(out, artex.Finding{
			ID: id, FindingID: id, VulnClass: class, Name: name, Severity: sev, Status: "confirmed",
			Summary: summary, Evidence: "Trecho enviado para leitura estática.",
			Report:   "## Correção\n- " + fix,
			PoELevel: 2, VerificationStatus: "verified",
			Assets: []artex.Asset{{Label: "revisao-estatica.invalid"}},
		})
	}
	if strings.Contains(low, "eval(") {
		add("c1", "code-eval", "O código executa texto como se fosse programa", "high",
			"Um eval (ou equivalente) roda o que vier de fora. Quem controlar esse texto controla o sistema.",
			"Troque o eval por uma alternativa que não executa texto livre.")
	}
	if strings.Contains(low, "innerhtml") {
		add("c2", "xss", "Texto de fora é colocado direto na página", "medium",
			"innerHTML com dados de outra pessoa permite injetar um script na tela.",
			"Mostre o texto como texto, sem innerHTML, e escape a saída.")
	}
	if strings.Contains(low, "password") && strings.Contains(excerpt, `"`) {
		add("c3", "secret", "Parece haver uma senha escrita no código", "high",
			"Uma senha fixa no código pode vazar para quem lê o projeto.",
			"Apague a senha do código, troque-a no serviço e guarde o novo valor só no servidor.")
	}
	return out
}

func countSev(fs []artex.Finding) (c, h, med, l int) {
	for _, f := range fs {
		if f.Status != "confirmed" {
			continue
		}
		switch f.Severity {
		case "critical":
			c++
		case "high":
			h++
		case "medium":
			med++
		case "low":
			l++
		}
	}
	return
}

func (tk *task) public() artex.Task { return tk.Task }

func write(w http.ResponseWriter, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
