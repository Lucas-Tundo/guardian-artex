// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package web is the portal interface, embedded in the server binary.
package web

import "embed"

// Files is the browser app and the mascot cutouts.
//
//go:embed index.html app.css app.js mascot.css mascot.js assets
var Files embed.FS
