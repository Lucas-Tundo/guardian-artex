// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package httpapi is the buyer-facing portal. It never exposes the engine
// by name and never puts a secret in a response the browser can read.
package httpapi

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/portal/internal/config"
	"github.com/Autumn-27/artex/portal/internal/engine"
	"github.com/Autumn-27/artex/portal/internal/kiwify"
	"github.com/Autumn-27/artex/portal/internal/mail"
	"github.com/Autumn-27/artex/portal/internal/ratelimit"
	"github.com/Autumn-27/artex/portal/internal/store"
	"github.com/Autumn-27/artex/portal/internal/verify"
)

// Server is the portal HTTP handler.
type Server struct {
	Store  *store.Store
	Cfg    config.Config
	Engine *engine.Engine
	Verify *verify.Verifier
	Limit  *ratelimit.Limiter
	Now    func() time.Time
	// Mail, when set, replaces SMTP. Tests capture messages here.
	Mail func(to, subject, body string) error

	locks sync.Map
}

// Handler is the root handler.
func (s *Server) Handler() http.Handler {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Limit == nil {
		s.Limit = ratelimit.New(s.Now)
	}
	return http.HandlerFunc(s.serve)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.headers(w)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		s.api(w, r)
		return
	}
	if r.URL.Path == "/robots.txt" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "User-agent: *\nDisallow: /\n")
		return
	}
	s.static(w, r)
}

func (s *Server) headers(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex")
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors "+s.Cfg.FrameAncestors)
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func (s *Server) api(w http.ResponseWriter, r *http.Request) {
	if !s.Limit.Allow("api:"+s.ip(r), 180, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "Muitas tentativas. Espere um minuto e tente de novo.")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api")
	switch {
	case r.Method == http.MethodGet && path == "/saude":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case r.Method == http.MethodGet && path == "/csrf":
		s.issueCSRF(w, r)
	case r.Method == http.MethodGet && path == "/termo":
		s.termoTexto(w, r)
	case r.Method == http.MethodPost && path == "/auth/codigo":
		s.authCodigo(w, r)
	case r.Method == http.MethodPost && path == "/auth/entrar":
		s.authEntrar(w, r)
	case r.Method == http.MethodPost && path == "/auth/sair":
		s.authSair(w, r)
	case r.Method == http.MethodGet && path == "/eu":
		s.eu(w, r)
	case r.Method == http.MethodPost && path == "/webhooks/kiwify":
		s.webhook(w, r)
	case strings.HasPrefix(path, "/admin/"):
		s.admin(w, r, strings.TrimPrefix(path, "/admin"))
	case r.Method == http.MethodGet && path == "/dev/correio":
		s.devCorreio(w, r)
	case path == "/verificacoes" || strings.HasPrefix(path, "/verificacoes/"):
		s.checks(w, r, strings.TrimPrefix(path, "/verificacoes"))
	default:
		writeErr(w, http.StatusNotFound, "Não encontrei essa página.")
	}
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) ip(r *http.Request) string {
	if s.Cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			part := strings.TrimSpace(strings.Split(xff, ",")[0])
			if part != "" {
				return part
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) secureCookie(r *http.Request) bool {
	switch s.Cfg.CookieSecure {
	case "1":
		return true
	case "0":
		return false
	default:
		return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	}
}

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, name, value string, httpOnly bool, maxAge int) {
	same := http.SameSiteLaxMode
	switch s.Cfg.CookieSameSite {
	case "strict":
		same = http.SameSiteStrictMode
	case "none":
		same = http.SameSiteNoneMode
	}
	secure := s.secureCookie(r)
	if same == http.SameSiteNoneMode {
		secure = true
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", HttpOnly: httpOnly,
		Secure: secure, SameSite: same, MaxAge: maxAge,
		Partitioned: same == http.SameSiteNoneMode,
	})
}

func (s *Server) issueCSRF(w http.ResponseWriter, r *http.Request) {
	tok := randHex(16)
	if c, err := r.Cookie("guardian_csrf"); err == nil && len(c.Value) >= 16 {
		tok = c.Value
	}
	s.setCookie(w, r, "guardian_csrf", tok, false, 86400)
	writeJSON(w, http.StatusOK, map[string]string{"csrf": tok})
}

func (s *Server) csrfAnon(w http.ResponseWriter, r *http.Request) bool {
	c, err := r.Cookie("guardian_csrf")
	tok := r.Header.Get("X-CSRF-Token")
	if err != nil || tok == "" || tok != c.Value {
		writeErr(w, http.StatusForbidden, "Recarregue a página e tente de novo.")
		return false
	}
	return true
}

func (s *Server) session(r *http.Request) (store.User, store.Session, bool) {
	c, err := r.Cookie("guardian_session")
	if err != nil || c.Value == "" {
		return store.User{}, store.Session{}, false
	}
	sess, err := s.Store.SessionByToken(c.Value, s.now())
	if err != nil {
		return store.User{}, store.Session{}, false
	}
	u, err := s.Store.UserByID(sess.UserID)
	if err != nil || !u.Enabled {
		return store.User{}, store.Session{}, false
	}
	return u, sess, true
}

func (s *Server) csrfSession(w http.ResponseWriter, r *http.Request, sess store.Session) bool {
	tok := r.Header.Get("X-CSRF-Token")
	if tok == "" || tok != sess.CSRF {
		writeErr(w, http.StatusForbidden, "Recarregue a página e tente de novo.")
		return false
	}
	return true
}

func (s *Server) authCodigo(w http.ResponseWriter, r *http.Request) {
	if !s.csrfAnon(w, r) {
		return
	}
	var in struct {
		Email string `json:"email"`
	}
	if err := readJSON(r, 1<<16, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "Não entendi o pedido.")
		return
	}
	email := store.NormalizeEmail(in.Email)
	ip := s.ip(r)
	if !s.Limit.Allow("codigo:"+email, 5, time.Hour) || !s.Limit.Allow("codigo-ip:"+ip, 20, time.Hour) {
		writeErr(w, http.StatusTooManyRequests, "Muitos pedidos de código. Espere um pouco.")
		return
	}
	// Same answer whether or not the account exists.
	writeJSON(w, http.StatusOK, map[string]string{"mensagem": "Se este e-mail tiver acesso, enviamos um código."})
	u, err := s.Store.UserByEmail(email)
	if err != nil || !u.Enabled || !strings.Contains(email, "@") {
		s.Store.Audit("", email, "login_recusado", "", ip, "sem conta ativa")
		return
	}
	code := digits(6)
	if err := s.Store.SaveMagic(email, store.HashSecret(s.Cfg.Secret, email+"\n"+code), ip, 15*time.Minute); err != nil {
		return
	}
	s.Store.Audit(u.ID, email, "login_codigo", "", ip, "")
	body := "Olá,\r\n\r\nSeu código para entrar no guardIAn é " + code + ".\r\nEle vale por 15 minutos.\r\n\r\nSe não foi você, ignore esta mensagem.\r\n"
	if s.Cfg.DevMailbox && s.Cfg.Env != "production" {
		_ = s.Store.SaveDevMail(email, code)
	}
	if s.Mail != nil {
		if err := s.Mail(email, "Seu código para entrar no guardIAn", body); err != nil {
			s.logMailErr(err, code)
		}
		return
	}
	if s.Cfg.SMTPHost != "" {
		if err := mail.Send(s.Cfg, mail.Message{To: email, Subject: "Seu código para entrar no guardIAn", Body: body}); err != nil {
			s.logMailErr(err, code)
		}
	}
}

// logMailErr records a delivery failure. The login code and the SMTP
// password are stripped so the log can be shared. The buyer already got
// the same answer whether or not the message left.
func (s *Server) logMailErr(err error, code string) {
	msg := err.Error()
	for _, secret := range []string{code, s.Cfg.SMTPPassword, s.Cfg.Secret} {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "[oculto]")
		}
	}
	if len(msg) > 240 {
		msg = msg[:240]
	}
	log.Printf("guardIAn: falha ao enviar e-mail de entrada: %s", msg)
}

func (s *Server) authEntrar(w http.ResponseWriter, r *http.Request) {
	if !s.csrfAnon(w, r) {
		return
	}
	var in struct {
		Email  string `json:"email"`
		Codigo string `json:"codigo"`
	}
	if err := readJSON(r, 1<<16, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "Não entendi o pedido.")
		return
	}
	email := store.NormalizeEmail(in.Email)
	ip := s.ip(r)
	if !s.Limit.Allow("entrar:"+ip, 12, 15*time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "Muitas tentativas. Espere um pouco.")
		return
	}
	code := strings.TrimSpace(in.Codigo)
	if !s.Store.ConsumeMagic(email, store.HashSecret(s.Cfg.Secret, email+"\n"+code), s.now()) {
		s.Store.Audit("", email, "login_falhou", "", ip, "")
		writeErr(w, http.StatusUnauthorized, "Código incorreto ou vencido.")
		return
	}
	u, err := s.Store.UserByEmail(email)
	if err != nil || !u.Enabled {
		writeErr(w, http.StatusUnauthorized, "Código incorreto ou vencido.")
		return
	}
	raw, csrf, err := s.Store.CreateSession(u.ID, ip, r.UserAgent(), 14*24*time.Hour)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Não consegui entrar agora. Tente de novo.")
		return
	}
	s.setCookie(w, r, "guardian_session", raw, true, 14*24*3600)
	s.setCookie(w, r, "guardian_csrf", csrf, false, 14*24*3600)
	s.Store.Audit(u.ID, email, "login_ok", "", ip, "")
	writeJSON(w, http.StatusOK, map[string]any{"csrf": csrf, "nome": u.Name, "email": u.Email})
}

func (s *Server) authSair(w http.ResponseWriter, r *http.Request) {
	u, sess, ok := s.session(r)
	if !ok || !s.csrfSession(w, r, sess) {
		if ok {
			return
		}
		writeErr(w, http.StatusUnauthorized, "Entre de novo para continuar.")
		return
	}
	if c, err := r.Cookie("guardian_session"); err == nil {
		s.Store.DeleteSession(c.Value)
	}
	s.setCookie(w, r, "guardian_session", "", true, -1)
	s.Store.Audit(u.ID, u.Email, "logout", "", s.ip(r), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) eu(w http.ResponseWriter, r *http.Request) {
	u, sess, ok := s.session(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Entre de novo para continuar.")
		return
	}
	since := s.now().Add(-s.Cfg.QuotaWindow)
	used, err := s.Store.PeriodicUsed(u.ID, since)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Não consegui carregar sua conta.")
		return
	}
	left := s.Cfg.QuotaChecks - used
	if left < 0 {
		left = 0
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nome":  u.Name,
		"email": u.Email,
		"csrf":  sess.CSRF,
		"cota": map[string]any{
			"disponiveis": left + u.Bonus,
			"limite":      s.Cfg.QuotaChecks,
			"janela_dias": s.Cfg.WindowDays(),
			"bonus":       u.Bonus,
		},
	})
}

func (s *Server) webhook(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("token")
	if tok == "" {
		tok = r.Header.Get("X-Guardian-Token")
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") && tok == "" {
		tok = strings.TrimPrefix(h, "Bearer ")
	}
	if !kiwify.TokenOK(tok, s.Cfg.WebhookToken) {
		writeErr(w, http.StatusUnauthorized, "Token inválido.")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Não entendi o aviso.")
		return
	}
	ev, err := kiwify.Parse(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Não entendi o aviso.")
		return
	}
	action := kiwify.Decide(ev, s.Cfg.ProductIDs)
	if ev.Email == "" || action == kiwify.Ignore {
		writeJSON(w, http.StatusOK, map[string]string{"resultado": "ignorado"})
		return
	}
	switch action {
	case kiwify.Enable:
		u, err := s.Store.EnableUser(ev.Email, ev.Name, ev.Document, "kiwify", ev.OrderID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Não consegui registrar a compra.")
			return
		}
		s.Store.Audit(u.ID, ev.Email, "webhook_ativar", ev.OrderID, s.ip(r), ev.Type)
	case kiwify.Disable:
		_ = s.Store.DisableUser(ev.Email, ev.Type)
		s.Store.Audit("", ev.Email, "webhook_desativar", ev.OrderID, s.ip(r), ev.Type)
	}
	writeJSON(w, http.StatusOK, map[string]string{"resultado": action})
}

func (s *Server) admin(w http.ResponseWriter, r *http.Request, path string) {
	h := r.Header.Get("Authorization")
	tok := strings.TrimPrefix(h, "Bearer ")
	if !strings.HasPrefix(h, "Bearer ") || !kiwify.TokenOK(tok, s.Cfg.AdminToken) {
		writeErr(w, http.StatusUnauthorized, "Acesso de administração recusado.")
		return
	}
	switch {
	case r.Method == http.MethodPost && path == "/usuarios":
		var in struct {
			Email string `json:"email"`
			Nome  string `json:"nome"`
		}
		if err := readJSON(r, 1<<16, &in); err != nil || !strings.Contains(in.Email, "@") {
			writeErr(w, http.StatusBadRequest, "Informe um e-mail.")
			return
		}
		u, err := s.Store.EnableUser(in.Email, in.Nome, "", "admin", "")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Não consegui criar a conta.")
			return
		}
		s.Store.Audit(u.ID, u.Email, "admin_criar", "", s.ip(r), "")
		writeJSON(w, http.StatusOK, map[string]any{"email": u.Email, "nome": u.Name, "ativo": u.Enabled})
	case r.Method == http.MethodPost && path == "/cota":
		var in struct {
			Email      string `json:"email"`
			Quantidade int    `json:"quantidade"`
			Nota       string `json:"nota"`
		}
		if err := readJSON(r, 1<<16, &in); err != nil {
			writeErr(w, http.StatusBadRequest, "Não entendi o pedido.")
			return
		}
		u, err := s.Store.AddBonus(in.Email, in.Quantidade)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Não encontrei essa conta, ou a quantidade não serve.")
			return
		}
		s.Store.Audit(u.ID, u.Email, "admin_cota", "", s.ip(r), in.Nota)
		writeJSON(w, http.StatusOK, map[string]any{"email": u.Email, "bonus": u.Bonus})
	case r.Method == http.MethodPost && path == "/desativar":
		var in struct {
			Email  string `json:"email"`
			Motivo string `json:"motivo"`
		}
		if err := readJSON(r, 1<<16, &in); err != nil || in.Email == "" {
			writeErr(w, http.StatusBadRequest, "Informe o e-mail.")
			return
		}
		if err := s.Store.DisableUser(in.Email, in.Motivo); err != nil {
			writeErr(w, http.StatusInternalServerError, "Não consegui desativar.")
			return
		}
		s.Store.Audit("", in.Email, "admin_desativar", "", s.ip(r), in.Motivo)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case r.Method == http.MethodGet && path == "/usuarios":
		list, err := s.Store.ListUsers()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Não consegui listar.")
			return
		}
		out := make([]map[string]any, 0, len(list))
		for _, u := range list {
			out = append(out, map[string]any{"email": u.Email, "nome": u.Name, "ativo": u.Enabled, "bonus": u.Bonus, "origem": u.Source})
		}
		writeJSON(w, http.StatusOK, map[string]any{"usuarios": out})
	default:
		writeErr(w, http.StatusNotFound, "Não encontrei essa ação.")
	}
}

func (s *Server) devCorreio(w http.ResponseWriter, r *http.Request) {
	if !s.Cfg.DevMailbox || s.Cfg.Env == "production" {
		writeErr(w, http.StatusNotFound, "Não encontrei essa página.")
		return
	}
	code, err := s.Store.LatestDevMail(r.URL.Query().Get("email"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "Nenhum código por aqui.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"codigo": code})
}

func (s *Server) lock(id string) *sync.Mutex {
	v, _ := s.locks.LoadOrStore(id, &sync.Mutex{})
	return v.(*sync.Mutex)
}

func readJSON(r *http.Request, max int64, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, max))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"erro": msg})
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	const hexd = "0123456789abcdef"
	out := make([]byte, n*2)
	for i, v := range b {
		out[i*2] = hexd[v>>4]
		out[i*2+1] = hexd[v&0x0f]
	}
	return string(out)
}

func digits(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		v, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			b.WriteByte('0')
			continue
		}
		b.WriteByte(byte('0' + v.Int64()))
	}
	return b.String()
}
