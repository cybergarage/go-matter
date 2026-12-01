// Copyright (C) 2026 The go-matter Authors. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package im

import (
	"sync"
	"testing"

	"github.com/cybergarage/go-matter/matter/encoding/message"
)

// TestSubscriptionLimits fills the subscriptions up to their limit and
// checks which one a new one ends.
func TestSubscriptionLimits(t *testing.T) {
	srv := testServer()
	srv.SetSubscriptionLimits(2, 5)
	add := func(fabric uint8) (*subscription, bool) {
		sub := &subscription{id: newSubscriptionID(), fabric: fabric, done: make(chan struct{}), once: sync.Once{}}
		key := pendingKey{sess: nil, exchange: message.ExchangeID(sub.id)}
		if !srv.admit(sub, key) {
			return sub, false
		}
		// Pending, it counts; then active.
		srv.subs.mutex.Lock()
		delete(srv.subs.pending, key)
		srv.subs.active[sub.id] = sub
		srv.subs.mutex.Unlock()
		return sub, true
	}
	ended := func(sub *subscription) bool {
		select {
		case <-sub.done:
			return true
		default:
			return false
		}
	}
	// Fabric 1 takes 4 of the 5, fabric 2 one.
	f1 := make([]*subscription, 4)
	for i := range f1 {
		f1[i], _ = add(1)
	}
	f2, _ := add(2)
	// Fabric 2, under its guaranteed 2, ends fabric 1's oldest.
	if _, ok := add(2); !ok || !ended(f1[0]) {
		t.Fatalf("a subscription of fabric 2 within its minimum: admitted %v, fabric 1's oldest ended %v", ok, ended(f1[0]))
	}
	// Fabric 2, at its 2, ends its own oldest.
	if _, ok := add(2); !ok || !ended(f2) || ended(f1[1]) {
		t.Fatalf("a third subscription of fabric 2: admitted %v, its oldest ended %v, fabric 1's ended %v", ok, ended(f2), ended(f1[1]))
	}
	if active, _ := srv.subs.count(); active != 5 {
		t.Fatalf("%d active subscriptions, want 5", active)
	}
	// A pending subscription counts, and is ended as an active one is:
	// fabric 2, at its 2, ends its oldest twice.
	pending := &subscription{id: newSubscriptionID(), fabric: 2, done: make(chan struct{}), once: sync.Once{}}
	if !srv.admit(pending, pendingKey{sess: nil, exchange: 1}) {
		t.Fatal("a subscription of fabric 2 was refused")
	}
	if active, n := srv.subs.count(); active != 4 || n != 1 {
		t.Fatalf("%d active and %d pending subscriptions, want 4 and 1", active, n)
	}
	add(2)
	add(2)
	if active, n := srv.subs.count(); !ended(pending) || active != 5 || n != 0 {
		t.Fatalf("the pending one ended %v; %d active and %d pending, want 5 and 0", ended(pending), active, n)
	}

	// With every fabric at its minimum and none over it, a new fabric is
	// refused.
	srv.SetSubscriptionLimits(2, 4)
	srv.subs.mutex.Lock()
	for id, sub := range srv.subs.active {
		if sub.fabric == 1 && sub != f1[3] && sub != f1[2] {
			delete(srv.subs.active, id)
		}
	}
	srv.subs.mutex.Unlock()
	if _, ok := add(3); ok {
		t.Fatal("a subscription of fabric 3 was admitted with fabrics 1 and 2 at their minimum")
	}
}
