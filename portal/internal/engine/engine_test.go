// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/integrations/guardian/termo"
	"github.com/Autumn-27/artex/portal/internal/mockartex"
	"github.com/Autumn-27/artex/portal/internal/termbuild"
)

func TestTermoInvalidoNaoChamaRede(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	e := &Engine{URL: srv.URL, Password: "x"}
	_, err := e.Iniciar(context.Background(), &termo.Termo{}, []byte("{}"), "")
	if err == nil || hit {
		t.Fatalf("err=%v hit=%v", err, hit)
	}
}

func TestCodigoNaoAbreRedeDoCliente(t *testing.T) {
	mock := mockartex.New(true, false)
	defer mock.Close()
	e := &Engine{URL: mock.URL, User: "ARTEX", Password: "senha-de-teste"}
	now := time.Now()
	acc := termbuild.Acceptance{Nome: "Ana Silva", Em: now, TextoSHA: termbuild.HashText(termbuild.TextoCodigo)}
	term, raw, err := termbuild.Codigo(now, acc, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	started, err := e.Iniciar(context.Background(), term, raw, "function x(){ eval(input) }")
	if err != nil {
		t.Fatal(err)
	}
	if started.TaskID == "" {
		t.Fatal("sem tarefa")
	}
}
