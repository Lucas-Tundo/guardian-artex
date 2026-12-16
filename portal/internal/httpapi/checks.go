// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/integrations/guardian/termo"
	"github.com/Autumn-27/artex/integrations/guardian/traduzir"
	"github.com/Autumn-27/artex/portal/internal/codepack"
	"github.com/Autumn-27/artex/portal/internal/report"
	"github.com/Autumn-27/artex/portal/internal/ssrf"
	"github.com/Autumn-27/artex/portal/internal/store"
	"github.com/Autumn-27/artex/portal/internal/termbuild"
)

func (s *Server) termoTexto(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("tipo")
	text := termbuild.TextoAtivo
	if kind == "codigo" {
		text = termbuild.TextoCodigo
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"texto":  text,
		"sha256": termbuild.HashText(text),
	})
}

func (s *Server) checks(w http.ResponseWriter, r *http.Request, rest string) {
	u, sess, ok := s.session(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Entre de novo para continuar.")
		return
	}
	rest = strings.Trim(rest, "/")
	if rest == "" {
		if r.Method == http.MethodGet {
			s.listChecks(w, r, u)
			return
		}
		if r.Method == http.MethodPost {
			if !s.csrfSession(w, r, sess) {
				return
			}
			s.createCheck(w, r, u)
			return
		}
		writeErr(w, http.StatusMethodNotAllowed, "Não dá para fazer isso aqui.")
		return
	}
	id, action := splitAction(rest)
	if !validID(id) {
		writeErr(w, http.StatusNotFound, "Não encontrei essa verificação.")
		return
	}
	if r.Method != http.MethodGet && !s.csrfSession(w, r, sess) {
		return
	}
	switch {
	case action == "" && r.Method == http.MethodGet:
		s.getCheck(w, r, u, id)
	case action == "termo" && r.Method == http.MethodPost:
		s.acceptTerm(w, r, u, id)
	case action == "provar" && r.Method == http.MethodPost:
		s.prove(w, r, u, id)
	case action == "comecar" && r.Method == http.MethodPost:
		s.start(w, r, u, id)
	case action == "relatorio.html" && r.Method == http.MethodGet:
		s.download(w, r, u, id, false)
	case action == "relatorio.pdf" && r.Method == http.MethodGet:
		s.download(w, r, u, id, true)
	default:
		writeErr(w, http.StatusNotFound, "Não encontrei essa verificação.")
	}
}

func splitAction(rest string) (id, action string) {
	parts := strings.SplitN(rest, "/", 2)
	id = parts[0]
	if len(parts) == 2 {
		action = parts[1]
	}
	return id, action
}

func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, r := range id {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func (s *Server) listChecks(w http.ResponseWriter, r *http.Request, u store.User) {
	list, err := s.Store.ListChecks(u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Não consegui carregar o histórico.")
		return
	}
	out := make([]any, 0, len(list))
	for _, c := range list {
		out = append(out, s.publicCheck(c, false))
	}
	writeJSON(w, http.StatusOK, map[string]any{"verificacoes": out})
}

func (s *Server) createCheck(w http.ResponseWriter, r *http.Request, u store.User) {
	ip := s.ip(r)
	if !s.Limit.Allow("nova:"+u.ID, 8, time.Hour) {
		writeErr(w, http.StatusTooManyRequests, "Você abriu muitas verificações. Espere um pouco.")
		return
	}
	ct := r.Header.Get("Content-Type")
	var urlStr, code string
	var pack codepack.Pack
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			writeErr(w, http.StatusBadRequest, "Não consegui ler o arquivo.")
			return
		}
		urlStr = r.FormValue("url")
		code = r.FormValue("codigo")
		f, hdr, err := r.FormFile("arquivo")
		if err == nil {
			defer f.Close()
			b, err := io.ReadAll(io.LimitReader(f, 8<<20+1))
			if err != nil || len(b) > 8<<20 {
				writeErr(w, http.StatusBadRequest, "O arquivo precisa ter até 8 MB.")
				return
			}
			pack, err = codepack.FromZip(b)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			_ = hdr
		}
	} else {
		var in struct {
			URL    string `json:"url"`
			Codigo string `json:"codigo"`
		}
		if err := readJSON(r, 200_000, &in); err != nil {
			writeErr(w, http.StatusBadRequest, "Não entendi o pedido.")
			return
		}
		urlStr = in.URL
		code = in.Codigo
	}
	hasURL := strings.TrimSpace(urlStr) != ""
	hasCode := strings.TrimSpace(code) != "" || pack.Files > 0
	if hasURL == hasCode {
		writeErr(w, http.StatusBadRequest, "Escolha o site ou o código, um de cada vez.")
		return
	}
	c := store.Check{UserID: u.ID, Mascot: "idle"}
	if hasURL {
		host, err := ssrf.ParseSiteURL(urlStr)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		c.Kind = "site"
		c.URL = "https://" + host + "/"
		c.Host = host
		c.Status = "rascunho"
		c.Phase = "verificar"
		c.VerifyToken = randHex(16)
		c.Mascot = "alert"
	} else {
		if pack.Files == 0 {
			var err error
			pack, err = codepack.FromPaste(code)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		c.Kind = "codigo"
		c.Status = "rascunho"
		c.Phase = "ler"
		c.CodeSHA = pack.SHA
		c.CodeBytes = pack.Bytes
		c.CodeExcerpt = pack.Excerpt
		c.Mascot = "alert"
	}
	c, err := s.Store.CreateCheck(c)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Não consegui guardar isso agora.")
		return
	}
	s.Store.Audit(u.ID, u.Email, "verificacao_criada", c.Host, ip, c.Kind)
	writeJSON(w, http.StatusCreated, s.publicCheck(c, true))
}

func (s *Server) acceptTerm(w http.ResponseWriter, r *http.Request, u store.User, id string) {
	c, err := s.owned(u, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "Não encontrei essa verificação.")
		return
	}
	if c.Status != "rascunho" && c.Status != "aguardando_prova" && c.Status != "pronto" {
		writeErr(w, http.StatusConflict, "Esta verificação já começou.")
		return
	}
	var in struct {
		Nome      string `json:"nome"`
		Documento string `json:"documento"`
		Empresa   string `json:"empresa"`
		Aceito    bool   `json:"aceito"`
	}
	if err := readJSON(r, 1<<16, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "Não entendi o pedido.")
		return
	}
	if !in.Aceito {
		writeErr(w, http.StatusBadRequest, "É preciso aceitar o termo para continuar.")
		return
	}
	nome := strings.TrimSpace(in.Nome)
	if utf8.RuneCountInString(nome) < 3 || utf8.RuneCountInString(nome) > 80 {
		writeErr(w, http.StatusBadRequest, "Escreva seu nome completo.")
		return
	}
	doc := strings.TrimSpace(in.Documento)
	if c.Kind == "site" {
		if !docOK(doc) {
			writeErr(w, http.StatusBadRequest, "Informe o CPF ou o CNPJ.")
			return
		}
	}
	text := termbuild.TextoAtivo
	if c.Kind == "codigo" {
		text = termbuild.TextoCodigo
	}
	acc := termbuild.Acceptance{
		Nome: nome, Documento: doc, Empresa: strings.TrimSpace(in.Empresa),
		IP: s.ip(r), Em: s.now(), TextoSHA: termbuild.HashText(text), Texto: text,
	}
	raw, err := json.Marshal(acc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Não consegui registrar o aceite.")
		return
	}
	c.AcceptanceJSON = string(raw)
	if c.Kind == "site" {
		c.Status = "aguardando_prova"
		c.Phase = "verificar"
		c.Mascot = "alert"
	} else {
		c.Status = "pronto"
		c.Phase = "ler"
		c.Mascot = "alert"
	}
	c.Error = ""
	if err := s.Store.SaveCheck(c); err != nil {
		writeErr(w, http.StatusInternalServerError, "Não consegui registrar o aceite.")
		return
	}
	s.Store.Audit(u.ID, u.Email, "termo_aceito", c.Host, acc.IP, acc.TextoSHA)
	writeJSON(w, http.StatusOK, s.publicCheck(c, true))
}

func docOK(s string) bool {
	n := 0
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			n++
		case r == '.' || r == '-' || r == '/' || r == ' ':
		default:
			return false
		}
	}
	return n >= 11 && n <= 14
}

func (s *Server) prove(w http.ResponseWriter, r *http.Request, u store.User, id string) {
	c, err := s.owned(u, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "Não encontrei essa verificação.")
		return
	}
	if c.Kind != "site" {
		writeErr(w, http.StatusBadRequest, "Leitura de código não usa prova de domínio.")
		return
	}
	if c.Status != "aguardando_prova" && c.Status != "pronto" {
		writeErr(w, http.StatusConflict, "Aceite o termo antes de provar o domínio.")
		return
	}
	ip := s.ip(r)
	if !s.Limit.Allow("provar:"+c.ID, 12, time.Hour) {
		writeErr(w, http.StatusTooManyRequests, "Muitas conferências. Espere um minuto.")
		return
	}
	method := ""
	if s.allowSkipVerify() {
		method = "dev"
	} else {
		var err error
		method, err = s.Verify.Prove(r.Context(), c.Host, c.VerifyToken)
		if err != nil {
			s.Store.Audit(u.ID, u.Email, "prova_falhou", c.Host, ip, "")
			writeErr(w, http.StatusUnprocessableEntity, "Ainda não encontrei o código no seu domínio. Confira o TXT ou o arquivo e tente de novo.")
			return
		}
	}
	c.VerifyMethod = method
	c.VerifiedAt = s.now()
	c.Status = "pronto"
	c.Mascot = "alert"
	if err := s.Store.SaveCheck(c); err != nil {
		writeErr(w, http.StatusInternalServerError, "Não consegui guardar a prova.")
		return
	}
	s.Store.Audit(u.ID, u.Email, "prova_ok", c.Host, ip, method)
	writeJSON(w, http.StatusOK, s.publicCheck(c, true))
}

func (s *Server) allowSkipVerify() bool {
	return s.Cfg.SkipVerify && s.Cfg.Mock && s.Cfg.Env != "production"
}

func (s *Server) start(w http.ResponseWriter, r *http.Request, u store.User, id string) {
	mu := s.lock(id)
	mu.Lock()
	defer mu.Unlock()
	c, err := s.owned(u, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "Não encontrei essa verificação.")
		return
	}
	if c.Status == "rodando" || c.Status == "concluido" {
		writeJSON(w, http.StatusOK, s.publicCheck(c, true))
		return
	}
	if c.Status != "pronto" {
		if c.Kind == "site" && c.Status == "aguardando_prova" {
			writeErr(w, http.StatusConflict, "Primeiro prove que o domínio é seu. Sem isso a verificação não começa.")
			return
		}
		writeErr(w, http.StatusConflict, "Falta aceitar o termo antes de começar.")
		return
	}
	var acc termbuild.Acceptance
	if err := json.Unmarshal([]byte(c.AcceptanceJSON), &acc); err != nil || acc.Nome == "" {
		writeErr(w, http.StatusConflict, "Falta aceitar o termo antes de começar.")
		return
	}
	var t *termo.Termo
	var raw []byte
	if c.Kind == "codigo" {
		t, raw, err = termbuild.Codigo(s.now(), acc, c.ID)
	} else {
		if c.VerifiedAt.IsZero() || c.VerifyMethod == "" {
			writeErr(w, http.StatusConflict, "Primeiro prove que o domínio é seu. Sem isso a verificação não começa.")
			return
		}
		t, raw, err = termbuild.Site(s.now(), acc, c.Host, c.VerifyMethod, c.ID)
	}
	if err != nil {
		writeErr(w, http.StatusConflict, "A autorização não ficou válida. Recarregue e aceite de novo.")
		return
	}
	c.TermoJSON = string(raw)
	c.TermoSHA = termo.Fingerprint(raw)
	if _, err := s.Store.TakeQuota(c.ID, u.ID, s.Cfg.QuotaChecks, s.now().Add(-s.Cfg.QuotaWindow), s.now()); err != nil {
		if err == store.ErrQuota {
			writeErr(w, http.StatusPaymentRequired, "Sua verificação deste período já foi usada. Se precisar de outra, fale com a NALU.")
			return
		}
		writeErr(w, http.StatusInternalServerError, "Não consegui reservar sua verificação.")
		return
	}
	excerpt := ""
	if c.Kind == "codigo" {
		excerpt = c.CodeExcerpt
	}
	started, err := s.Engine.Iniciar(r.Context(), t, raw, excerpt)
	if err != nil {
		_ = s.Store.RefundQuota(c.ID)
		c.QuotaSource = ""
		c.StartedAt = time.Time{}
		c.Status = "pronto"
		c.Error = err.Error()
		_ = s.Store.SaveCheck(c)
		s.Store.Audit(u.ID, u.Email, "verificacao_falhou", c.Host, s.ip(r), "inicio")
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	// Reload quota fields written by TakeQuota.
	fresh, _ := s.Store.Check(c.ID)
	c.QuotaSource = fresh.QuotaSource
	c.StartedAt = fresh.StartedAt
	c.ArtexTaskID = started.TaskID
	c.Status = "rodando"
	if c.Kind == "codigo" {
		c.Phase = "ler"
	} else {
		c.Phase = "mapear"
	}
	c.Mascot = "defending"
	c.Error = ""
	c.CodeExcerpt = ""
	if err := s.Store.SaveCheck(c); err != nil {
		writeErr(w, http.StatusInternalServerError, "A verificação começou, mas não consegui anotar. Atualize a página.")
		return
	}
	s.Store.Audit(u.ID, u.Email, "verificacao_iniciada", c.Host, s.ip(r), c.Kind)
	writeJSON(w, http.StatusOK, s.publicCheck(c, true))
}

func (s *Server) getCheck(w http.ResponseWriter, r *http.Request, u store.User, id string) {
	c, err := s.owned(u, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "Não encontrei essa verificação.")
		return
	}
	if c.Status == "rodando" {
		c = s.poll(r, u, c)
	}
	writeJSON(w, http.StatusOK, s.publicCheck(c, true))
}

func (s *Server) poll(r *http.Request, u store.User, c store.Check) store.Check {
	mu := s.lock(c.ID)
	mu.Lock()
	defer mu.Unlock()
	fresh, err := s.Store.Check(c.ID)
	if err != nil {
		return c
	}
	c = fresh
	if c.Status != "rodando" || c.ArtexTaskID == "" || c.TermoJSON == "" {
		return c
	}
	t, err := termo.Parse([]byte(c.TermoJSON))
	if err != nil {
		return c
	}
	snap, err := s.Engine.Status(r.Context(), c.ArtexTaskID, t)
	if err != nil {
		return c
	}
	if snap.Problem != "" {
		c.Status = "falhou"
		c.Error = snap.Problem
		c.Mascot = "worried"
		c.FinishedAt = s.now()
		_ = s.Store.SaveCheck(c)
		s.Store.Audit(u.ID, u.Email, "verificacao_interrompida", c.Host, s.ip(r), "")
		return c
	}
	if !snap.Done {
		if c.Kind == "codigo" {
			if snap.Findings > 0 {
				c.Phase = "analisar"
				c.Mascot = "defending"
			} else {
				c.Phase = "ler"
				c.Mascot = "alert"
			}
		} else if snap.Findings > 0 {
			c.Phase = "testar"
			c.Mascot = "defending"
		} else {
			c.Phase = "mapear"
			c.Mascot = "alert"
		}
		c.FindingsSeen = snap.Findings
		_ = s.Store.SaveCheck(c)
		return c
	}
	p, err := s.Engine.Coletar(r.Context(), c.ArtexTaskID, t, []byte(c.TermoJSON))
	if err != nil {
		c.Phase = "relatorio"
		c.Mascot = "alert"
		_ = s.Store.SaveCheck(c)
		return c
	}
	b, err := json.Marshal(p)
	if err != nil {
		return c
	}
	c.PacoteJSON = string(b)
	c.Status = "concluido"
	c.Phase = "concluido"
	c.FinishedAt = s.now()
	c.FindingsSeen = snap.Findings
	if p.Contagem[traduzir.Critica] > 0 {
		c.Mascot = "worried"
	} else {
		c.Mascot = "victory"
	}
	_ = s.Store.SaveCheck(c)
	s.Store.Audit(u.ID, u.Email, "verificacao_concluida", c.Host, s.ip(r), c.Kind)
	return c
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, u store.User, id string, pdf bool) {
	c, err := s.owned(u, id)
	if err != nil || c.PacoteJSON == "" {
		writeErr(w, http.StatusNotFound, "O relatório ainda não está pronto.")
		return
	}
	var p traduzir.Pacote
	if err := json.Unmarshal([]byte(c.PacoteJSON), &p); err != nil {
		writeErr(w, http.StatusInternalServerError, "Não consegui montar o relatório.")
		return
	}
	v := report.FromPackage(p, c.Kind)
	s.Store.Audit(u.ID, u.Email, "relatorio_baixado", c.Host, s.ip(r), "")
	if pdf {
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="guardIAn-relatorio.pdf"`)
		_, _ = w.Write(report.PDF(v))
		return
	}
	b, err := report.HTML(v)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Não consegui montar o relatório.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="guardIAn-relatorio.html"`)
	_, _ = w.Write(b)
}

func (s *Server) owned(u store.User, id string) (store.Check, error) {
	c, err := s.Store.Check(id)
	if err != nil || c.UserID != u.ID {
		return store.Check{}, store.ErrNotFound
	}
	return c, nil
}

func (s *Server) publicCheck(c store.Check, detail bool) map[string]any {
	out := map[string]any{
		"id":       c.ID,
		"tipo":     c.Kind,
		"status":   c.Status,
		"fase":     c.Phase,
		"mascote":  c.Mascot,
		"criado":   c.CreatedAt.UTC().Format(time.RFC3339),
		"endereco": c.Host,
	}
	if c.URL != "" {
		out["url"] = c.URL
	}
	if c.Error != "" {
		out["erro"] = c.Error
	}
	if detail && c.Kind == "site" && c.VerifyToken != "" && c.VerifiedAt.IsZero() {
		val := "guardian-verify=" + c.VerifyToken
		out["codigo_verificacao"] = val
		out["instrucoes"] = map[string]string{
			"dns":     "No DNS do domínio " + c.Host + ", crie um registro TXT com o valor " + val + ".",
			"arquivo": "Ou publique esse mesmo texto, sozinho, em https://" + c.Host + "/.well-known/guardian-verify.txt",
		}
	}
	if c.Status == "rodando" || c.Status == "concluido" || c.Status == "falhou" {
		out["linha_do_tempo"] = timeline(c)
		out["achados_vistos"] = c.FindingsSeen
	}
	if c.PacoteJSON != "" {
		var p traduzir.Pacote
		if json.Unmarshal([]byte(c.PacoteJSON), &p) == nil {
			v := report.FromPackage(p, c.Kind)
			out["resultado"] = v
			out["nota"] = v.Nota
			out["faixa"] = v.Faixa
		}
	}
	return out
}

func timeline(c store.Check) []map[string]string {
	type step struct{ id, label string }
	var steps []step
	if c.Kind == "codigo" {
		steps = []step{{"ler", "Lendo o código"}, {"analisar", "Procurando pontos frágeis"}, {"relatorio", "Montando seu relatório"}}
	} else {
		steps = []step{
			{"verificar", "Verificando o domínio"},
			{"mapear", "Mapeando o site"},
			{"testar", "Testando as defesas"},
			{"relatorio", "Montando seu relatório"},
		}
	}
	cur := map[string]int{}
	for i, st := range steps {
		cur[st.id] = i
	}
	idx := 0
	switch c.Phase {
	case "mapear", "analisar":
		idx = cur[c.Phase]
	case "testar":
		idx = cur["testar"]
	case "relatorio":
		idx = cur["relatorio"]
	case "ler":
		idx = cur["ler"]
	case "concluido":
		idx = len(steps)
	default:
		if c.Kind == "site" {
			idx = cur["verificar"]
		}
	}
	if c.Status == "concluido" {
		idx = len(steps)
	}
	out := make([]map[string]string, 0, len(steps))
	for i, st := range steps {
		state := "pendente"
		if i < idx {
			state = "feito"
		} else if i == idx {
			state = "agora"
		}
		out = append(out, map[string]string{"id": st.id, "rotulo": st.label, "estado": state})
	}
	return out
}
