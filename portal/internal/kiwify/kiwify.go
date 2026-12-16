// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package kiwify understands the purchase webhook. An approved order opens
// an account; a refund or chargeback closes it.
package kiwify

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"strings"
)

// Action is what the portal should do with the account.
const (
	Enable  = "enable"
	Disable = "disable"
	Ignore  = "ignore"
)

// Event is the part of a Kiwify payload the portal needs.
type Event struct {
	OrderID   string
	Status    string
	Type      string
	ProductID string
	Email     string
	Name      string
	Document  string
}

// Parse reads a webhook body. Kiwify sends PascalCase objects; a few
// integrations send the same fields in lower case, and both are accepted.
func Parse(body []byte) (Event, error) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return Event{}, err
	}
	ev := Event{
		OrderID: str(raw, "order_id", "orderId"),
		Status:  strings.ToLower(str(raw, "order_status", "orderStatus")),
		Type:    strings.ToLower(str(raw, "webhook_event_type", "webhookEventType", "event")),
	}
	product := obj(raw, "Product", "product")
	ev.ProductID = str(product, "product_id", "productId", "id")
	customer := obj(raw, "Customer", "customer")
	ev.Email = strings.ToLower(strings.TrimSpace(str(customer, "email", "Email")))
	ev.Name = strings.TrimSpace(str(customer, "full_name", "fullName", "name", "nome"))
	ev.Document = strings.TrimSpace(str(customer, "CPF", "cpf", "document", "cnpj"))
	return ev, nil
}

// Decide says whether the account should be opened, closed or left alone.
// productIDs, when not empty, ignores events for other products.
func Decide(ev Event, productIDs []string) string {
	if len(productIDs) > 0 && ev.ProductID != "" && !contains(productIDs, ev.ProductID) {
		return Ignore
	}
	switch ev.Type {
	case "order_approved", "compra_aprovada", "subscription_renewed":
		return Enable
	case "order_refunded", "refunded", "chargeback", "order_chargedback", "subscription_canceled", "subscription_cancelled":
		return Disable
	}
	switch ev.Status {
	case "paid", "approved":
		if ev.Type == "" || ev.Type == "order_approved" {
			return Enable
		}
	case "refunded", "chargedback", "chargeback":
		return Disable
	}
	return Ignore
}

// TokenOK compares a presented webhook token with the configured one.
func TokenOK(got, want string) bool {
	if want == "" {
		return false
	}
	g := sha256.Sum256([]byte(got))
	w := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(g[:], w[:]) == 1
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func obj(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		if v, ok := m[k].(map[string]any); ok {
			return v
		}
	}
	return map[string]any{}
}

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
	}
	return ""
}
