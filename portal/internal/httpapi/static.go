// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package httpapi

import (
	"net/http"
	"path"
	"strings"

	"github.com/Autumn-27/artex/portal/web"
)

func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "Não dá para fazer isso aqui.")
		return
	}
	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if p == "." || p == "" || isPage(p) {
		p = "index.html"
	}
	b, err := web.Files.ReadFile(p)
	if err != nil {
		if strings.Contains(path.Base(p), ".") {
			http.NotFound(w, r)
			return
		}
		b, err = web.Files.ReadFile("index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		p = "index.html"
	}
	w.Header().Set("Content-Type", mimeOf(p))
	if p == "index.html" {
		w.Header().Set("Cache-Control", "no-cache")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=86400")
	}
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

func isPage(p string) bool {
	switch p {
	case "entrar", "demo", "app":
		return true
	}
	return strings.HasPrefix(p, "app/")
}

func mimeOf(p string) string {
	switch path.Ext(p) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".png":
		return "image/png"
	case ".webp":
		return "image/webp"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	default:
		return "application/octet-stream"
	}
}
