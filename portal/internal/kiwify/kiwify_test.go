// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

package kiwify

import "testing"

func TestDecide(t *testing.T) {
	body := []byte(`{
	  "order_id": "ord-1",
	  "order_status": "paid",
	  "webhook_event_type": "order_approved",
	  "Product": {"product_id": "prod-9", "product_name": "guardIAn"},
	  "Customer": {"full_name": "Ana Silva", "email": "Ana@Loja.com", "CPF": "123"}
	}`)
	ev, err := Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Email != "ana@loja.com" || ev.Name != "Ana Silva" || ev.ProductID != "prod-9" {
		t.Fatalf("%+v", ev)
	}
	if Decide(ev, nil) != Enable {
		t.Fatal("aprovada")
	}
	if Decide(ev, []string{"outro"}) != Ignore {
		t.Fatal("produto filtrado")
	}
	ev.Type = "order_refunded"
	if Decide(ev, nil) != Disable {
		t.Fatal("reembolso")
	}
	ev.Type = "chargeback"
	if Decide(ev, nil) != Disable {
		t.Fatal("chargeback")
	}
	ev.Type = "pix_created"
	ev.Status = "waiting_payment"
	if Decide(ev, nil) != Ignore {
		t.Fatal("pix")
	}
	if TokenOK("segredo", "segredo") != true || TokenOK("x", "segredo") || TokenOK("", "segredo") || TokenOK("a", "") {
		t.Fatal("token")
	}
}
