// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package report

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf16"
)

// PDF renders a short, printable report. Standard fonts speak WinAnsi, which
// covers Portuguese, so the file needs no embedded font.
func PDF(v View) []byte {
	var lines []string
	lines = append(lines, "guardIAn")
	lines = append(lines, v.Projeto+"  ·  "+v.Quando)
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("Nota: %d  (%s)", v.Nota, v.Faixa))
	lines = append(lines, wrap(v.Observacao, 90)...)
	lines = append(lines, "")
	lines = append(lines, "Em poucas linhas")
	for _, s := range v.Resumo {
		lines = append(lines, wrap(s, 90)...)
	}
	lines = append(lines, "")
	lines = append(lines, "O que encontramos")
	if len(v.Achados) == 0 {
		lines = append(lines, "Nada confirmado neste olhar.")
	}
	for _, a := range v.Achados {
		lines = append(lines, "")
		lines = append(lines, strings.ToUpper(a.Rotulo)+": "+a.Titulo)
		lines = append(lines, wrap(a.Impacto, 90)...)
		for _, o := range a.Onde {
			lines = append(lines, wrap(o, 90)...)
		}
	}
	if len(v.Hipoteses) > 0 {
		lines = append(lines, "", "Ainda não confirmamos (não entram na nota)")
		for _, a := range v.Hipoteses {
			lines = append(lines, "• "+a.Titulo)
		}
	}
	lines = append(lines, "", "O que fazer agora")
	for i, p := range v.Plano {
		lines = append(lines, wrap(fmt.Sprintf("%d. %s", i+1, p), 90)...)
	}
	lines = append(lines, "")
	lines = append(lines, wrap(v.Metodo, 90)...)

	const top = 800
	const lead = 16
	var pages [][]string
	var cur []string
	y := top
	for _, ln := range lines {
		if y < 56 {
			pages = append(pages, cur)
			cur = nil
			y = top
		}
		cur = append(cur, ln)
		y -= lead
	}
	if len(cur) > 0 {
		pages = append(pages, cur)
	}
	if len(pages) == 0 {
		pages = [][]string{{"guardIAn"}}
	}
	return buildPDF(pages)
}

func wrap(s string, n int) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	words := strings.Fields(s)
	var out []string
	var b strings.Builder
	for _, w := range words {
		if b.Len() == 0 {
			b.WriteString(w)
			continue
		}
		if b.Len()+1+len(w) > n {
			out = append(out, b.String())
			b.Reset()
			b.WriteString(w)
			continue
		}
		b.WriteByte(' ')
		b.WriteString(w)
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

func buildPDF(pages [][]string) []byte {
	var body bytes.Buffer
	var offsets []int
	write := func(s string) { body.WriteString(s) }
	obj := func(n int, content string) {
		offsets = append(offsets, body.Len())
		fmt.Fprintf(&body, "%d 0 obj\n%s\nendobj\n", n, content)
	}
	write("%PDF-1.4\n")
	// 1 catalog, 2 pages, then for each page: page obj + content obj, then font.
	nPages := len(pages)
	fontID := 3 + nPages*2
	kids := make([]string, nPages)
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", 3+i*2)
	}
	obj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	obj(2, fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] >>", nPages, strings.Join(kids, " ")))
	for i, lines := range pages {
		pageID := 3 + i*2
		contentID := pageID + 1
		stream := contentStream(lines)
		obj(pageID, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> >>", contentID, fontID))
		obj(contentID, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream))
	}
	obj(fontID, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	xref := body.Len()
	fmt.Fprintf(&body, "xref\n0 %d\n0000000000 65535 f \n", fontID+1)
	for _, off := range offsets {
		fmt.Fprintf(&body, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&body, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", fontID+1, xref)
	return body.Bytes()
}

func contentStream(lines []string) string {
	var b strings.Builder
	b.WriteString("BT\n/F1 11 Tf\n14 TL\n48 800 Td\n")
	for i, ln := range lines {
		if i > 0 {
			b.WriteString("T*\n")
		}
		if strings.HasPrefix(ln, "guardIAn") && i == 0 {
			b.WriteString("/F1 18 Tf\n")
		}
		b.WriteString("(" + pdfEscape(winAnsi(ln)) + ") Tj\n")
		if strings.HasPrefix(ln, "guardIAn") && i == 0 {
			b.WriteString("/F1 11 Tf\n")
		}
	}
	b.WriteString("ET")
	return b.String()
}

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "(", `\(`)
	s = strings.ReplaceAll(s, ")", `\)`)
	return s
}

func winAnsi(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 128 {
			b.WriteByte(byte(r))
			continue
		}
		if bts, ok := cp1252[r]; ok {
			b.WriteByte(bts)
			continue
		}
		// Drop characters the standard font cannot draw.
		if utf16.IsSurrogate(r) {
			continue
		}
		b.WriteByte('?')
	}
	return b.String()
}

// cp1252 covers the Portuguese letters we write in the report.
var cp1252 = map[rune]byte{
	'€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87,
	'ˆ': 0x88, '‰': 0x89, 'Š': 0x8A, '‹': 0x8B, 'Œ': 0x8C, 'Ž': 0x8E,
	'‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97,
	'˜': 0x98, '™': 0x99, 'š': 0x9A, '›': 0x9B, 'œ': 0x9C, 'ž': 0x9E, 'Ÿ': 0x9F,
	'¡': 0xA1, '¢': 0xA2, '£': 0xA3, '¥': 0xA5, '¦': 0xA6, '§': 0xA7, '¨': 0xA8,
	'©': 0xA9, 'ª': 0xAA, '«': 0xAB, '¬': 0xAC, '®': 0xAE, '¯': 0xAF,
	'°': 0xB0, '±': 0xB1, '²': 0xB2, '³': 0xB3, '´': 0xB4, 'µ': 0xB5, '¶': 0xB6,
	'·': 0xB7, '¸': 0xB8, '¹': 0xB9, 'º': 0xBA, '»': 0xBB, '¼': 0xBC, '½': 0xBD, '¾': 0xBE, '¿': 0xBF,
	'À': 0xC0, 'Á': 0xC1, 'Â': 0xC2, 'Ã': 0xC3, 'Ä': 0xC4, 'Å': 0xC5, 'Æ': 0xC6, 'Ç': 0xC7,
	'È': 0xC8, 'É': 0xC9, 'Ê': 0xCA, 'Ë': 0xCB, 'Ì': 0xCC, 'Í': 0xCD, 'Î': 0xCE, 'Ï': 0xCF,
	'Ð': 0xD0, 'Ñ': 0xD1, 'Ò': 0xD2, 'Ó': 0xD3, 'Ô': 0xD4, 'Õ': 0xD5, 'Ö': 0xD6, '×': 0xD7,
	'Ø': 0xD8, 'Ù': 0xD9, 'Ú': 0xDA, 'Û': 0xDB, 'Ü': 0xDC, 'Ý': 0xDD, 'Þ': 0xDE, 'ß': 0xDF,
	'à': 0xE0, 'á': 0xE1, 'â': 0xE2, 'ã': 0xE3, 'ä': 0xE4, 'å': 0xE5, 'æ': 0xE6, 'ç': 0xE7,
	'è': 0xE8, 'é': 0xE9, 'ê': 0xEA, 'ë': 0xEB, 'ì': 0xEC, 'í': 0xED, 'î': 0xEE, 'ï': 0xEF,
	'ð': 0xF0, 'ñ': 0xF1, 'ò': 0xF2, 'ó': 0xF3, 'ô': 0xF4, 'õ': 0xF5, 'ö': 0xF6, '÷': 0xF7,
	'ø': 0xF8, 'ù': 0xF9, 'ú': 0xFA, 'û': 0xFB, 'ü': 0xFC, 'ý': 0xFD, 'þ': 0xFE, 'ÿ': 0xFF,
	'­': 0xAD,
}
