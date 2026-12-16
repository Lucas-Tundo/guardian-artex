// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Command guardian-portal is the buyer-facing guardIAn site.
//
//	guardian-portal serve
//	guardian-portal admin add-user -email a@b.com -nome "Ana Silva"
//	guardian-portal admin grant -email a@b.com -n 2
//	guardian-portal admin disable -email a@b.com
//	guardian-portal admin list
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/portal/internal/config"
	"github.com/Autumn-27/artex/portal/internal/engine"
	"github.com/Autumn-27/artex/portal/internal/httpapi"
	"github.com/Autumn-27/artex/portal/internal/mockartex"
	"github.com/Autumn-27/artex/portal/internal/store"
	"github.com/Autumn-27/artex/portal/internal/verify"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve()
	case "admin":
		err = admin(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal("erro: ", err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "uso: guardian-portal serve | admin add-user|grant|disable|list")
}

func openStore() (*store.Store, config.Config, error) {
	cfg, err := config.FromEnv()
	if err != nil {
		return nil, config.Config{}, err
	}
	st, err := store.Open(cfg.DB)
	if err != nil {
		return nil, config.Config{}, err
	}
	return st, cfg, nil
}

func serve() error {
	st, cfg, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	eng := &engine.Engine{
		URL: cfg.ArtexURL, User: cfg.ArtexUser, Password: cfg.ArtexPassword, Token: cfg.ArtexToken,
	}
	if cfg.Mock {
		mock := mockartex.New(false, false)
		mock.Password = ""
		eng.URL = mock.URL
		if eng.Password == "" {
			eng.Password = "local"
		}
		defer mock.Close()
		if cfg.Env != "production" {
			cfg.DevMailbox = true
		}
		log.Printf("guardIAn em modo local: motor simulado, sem teste em site de verdade")
	}
	srv := &httpapi.Server{
		Store: st, Cfg: cfg, Engine: eng, Verify: verify.New(),
	}
	httpSrv := &http.Server{
		Addr:              cfg.Bind,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	log.Printf("guardIAn ouvindo em http://%s", cfg.Bind)
	return httpSrv.ListenAndServe()
}

func admin(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("uso: admin add-user|grant|disable|list")
	}
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	switch args[0] {
	case "add-user":
		fs := flag.NewFlagSet("add-user", flag.ContinueOnError)
		email := fs.String("email", "", "e-mail do comprador")
		nome := fs.String("nome", "", "nome")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if !strings.Contains(*email, "@") {
			return fmt.Errorf("-email obrigatório")
		}
		u, err := st.EnableUser(*email, *nome, "", "admin", "")
		if err != nil {
			return err
		}
		st.Audit(u.ID, u.Email, "admin_criar", "", "cli", "")
		fmt.Printf("conta ativa: %s\n", u.Email)
	case "grant":
		fs := flag.NewFlagSet("grant", flag.ContinueOnError)
		email := fs.String("email", "", "e-mail")
		n := fs.Int("n", 1, "verificações extras")
		nota := fs.String("nota", "", "motivo")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		u, err := st.AddBonus(*email, *n)
		if err != nil {
			return err
		}
		st.Audit(u.ID, u.Email, "admin_cota", "", "cli", *nota)
		fmt.Printf("%s agora tem %d verificação(ões) extra(s)\n", u.Email, u.Bonus)
	case "disable":
		fs := flag.NewFlagSet("disable", flag.ContinueOnError)
		email := fs.String("email", "", "e-mail")
		motivo := fs.String("motivo", "admin", "motivo")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if err := st.DisableUser(*email, *motivo); err != nil {
			return err
		}
		st.Audit("", *email, "admin_desativar", "", "cli", *motivo)
		fmt.Printf("conta desativada: %s\n", store.NormalizeEmail(*email))
	case "list":
		list, err := st.ListUsers()
		if err != nil {
			return err
		}
		for _, u := range list {
			estado := "ativa"
			if !u.Enabled {
				estado = "desativada"
			}
			fmt.Printf("%s  %s  %s  extra=%d\n", u.Email, u.Name, estado, u.Bonus)
		}
	default:
		return fmt.Errorf("comando admin desconhecido")
	}
	return nil
}
