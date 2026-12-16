// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package ratelimit is a small in-memory sliding window. One portal process
// on the VPS is the only writer, so a process-local limit is the right tool.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter counts events per key inside a rolling window.
type Limiter struct {
	mu     sync.Mutex
	hits   map[string][]time.Time
	now    func() time.Time
	maxKey int
}

// New returns a limiter. now may be nil.
func New(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{hits: map[string][]time.Time{}, now: now, maxKey: 4000}
}

// Allow reports whether key may proceed, recording the attempt when it may.
func (l *Limiter) Allow(key string, limit int, window time.Duration) bool {
	if limit <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cut := now.Add(-window)
	prev := l.hits[key]
	kept := prev[:0]
	for _, t := range prev {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		l.hits[key] = kept
		return false
	}
	kept = append(kept, now)
	if len(l.hits) > l.maxKey {
		l.sweep(cut)
	}
	l.hits[key] = kept
	return true
}

func (l *Limiter) sweep(cut time.Time) {
	for k, v := range l.hits {
		fresh := false
		for _, t := range v {
			if t.After(cut) {
				fresh = true
				break
			}
		}
		if !fresh {
			delete(l.hits, k)
		}
	}
}
