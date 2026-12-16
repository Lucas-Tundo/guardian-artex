// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package codepack reads a pasted snippet or a zip of source files into a
// single redacted text. Nothing is executed and nothing is fetched.
package codepack

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/integrations/guardian/traduzir"
)

const (
	maxPaste   = 150_000
	maxZip     = 8 << 20
	maxUnpack  = 20 << 20
	maxFiles   = 200
	maxExcerpt = 120_000
)

var allowed = map[string]bool{
	".go": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".mjs": true, ".cjs": true,
	".py": true, ".php": true, ".rb": true, ".java": true, ".kt": true, ".cs": true,
	".html": true, ".htm": true, ".css": true, ".vue": true, ".svelte": true,
	".json": true, ".yml": true, ".yaml": true, ".toml": true, ".ini": true, ".cfg": true,
	".sql": true, ".xml": true, ".md": true, ".txt": true, ".env": true,
}

// Pack is the redacted source that will be read.
type Pack struct {
	SHA     string
	Bytes   int
	Excerpt string
	Files   int
}

// FromPaste redacts a snippet the buyer typed.
func FromPaste(s string) (Pack, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Pack{}, fmt.Errorf("cole um trecho de código")
	}
	if len(s) > maxPaste {
		return Pack{}, fmt.Errorf("o trecho passou de %d caracteres", maxPaste)
	}
	if !utf8.ValidString(s) {
		return Pack{}, fmt.Errorf("o texto precisa estar em UTF-8")
	}
	red := traduzir.Redact(s)
	sum := sha256.Sum256([]byte(s))
	return Pack{SHA: hex.EncodeToString(sum[:]), Bytes: len(s), Excerpt: clip(red), Files: 1}, nil
}

// FromZip reads source files out of a zip. Paths are not used as filesystem
// paths, so a crafted name cannot write outside the process.
func FromZip(b []byte) (Pack, error) {
	if len(b) == 0 || len(b) > maxZip {
		return Pack{}, fmt.Errorf("o arquivo zip precisa ter até 8 MB")
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return Pack{}, fmt.Errorf("não consegui abrir o zip")
	}
	var bld strings.Builder
	files := 0
	unpacked := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := path.Clean("/" + strings.ReplaceAll(f.Name, "\\", "/"))
		name = strings.TrimPrefix(name, "/")
		if name == "" || strings.Contains(name, "..") || skipDir(name) {
			continue
		}
		ext := strings.ToLower(path.Ext(name))
		base := strings.ToLower(path.Base(name))
		if ext == "" && (base == ".env" || base == "dockerfile" || base == "gemfile") {
			ext = base
		}
		if !allowed[ext] && base != ".env" && base != "dockerfile" {
			continue
		}
		if files >= maxFiles {
			break
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		buf, err := io.ReadAll(io.LimitReader(rc, 200_000))
		rc.Close()
		if err != nil || len(buf) == 0 || !utf8.Valid(buf) {
			continue
		}
		unpacked += len(buf)
		if unpacked > maxUnpack {
			return Pack{}, fmt.Errorf("o zip descompactado é grande demais")
		}
		files++
		fmt.Fprintf(&bld, "\n\n# arquivo: %s\n%s", name, string(buf))
	}
	if files == 0 {
		return Pack{}, fmt.Errorf("não achei código legível nesse zip")
	}
	text := strings.TrimSpace(bld.String())
	red := traduzir.Redact(text)
	sum := sha256.Sum256([]byte(text))
	return Pack{SHA: hex.EncodeToString(sum[:]), Bytes: len(text), Excerpt: clip(red), Files: files}, nil
}

func clip(s string) string {
	if len(s) <= maxExcerpt {
		return s
	}
	return s[:maxExcerpt] + "\n…(trecho cortado para caber na leitura)"
}

func skipDir(name string) bool {
	for _, p := range strings.Split(name, "/") {
		switch strings.ToLower(p) {
		case "node_modules", "vendor", "dist", "build", ".git", "__pycache__":
			return true
		}
	}
	return false
}
