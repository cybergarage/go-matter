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

package device

import (
	"testing"
	"time"
)

func TestSessionToEvict(t *testing.T) {
	now := time.Now()
	session := func(fabric uint8, age int, isCASE bool) *Session {
		return &Session{isCASE: isCASE, fabricIndex: fabric, lastActive: now.Add(-time.Duration(age) * time.Minute)}
	}
	// Fabric 1 has 4, over its 3; fabric 2 has 2 and a new one.
	f1old, f1 := session(1, 50, true), session(1, 10, true)
	f2old, f2 := session(2, 90, true), session(2, 5, true)
	paseOld := session(0, 99, false)
	keep := session(2, 0, true)
	sessions := []*Session{f1old, f1, session(1, 20, true), session(1, 30, true), f2old, f2, paseOld, keep}
	if got := sessionToEvict(sessions, keep, 3, 8); got != nil {
		t.Fatalf("within the capacity, %+v is evicted", got)
	}
	// Over the capacity of 6: fabric 1's least recently used, not fabric
	// 2's older one, which is within its minimum, nor the PASE session.
	if got := sessionToEvict(sessions, keep, 3, 6); got != f1old {
		t.Fatalf("evicted %+v, want fabric 1's least recently used", got)
	}
	// With no fabric over its minimum, keep's fabric gives up its own.
	sessions = []*Session{f1old, f1, f2old, f2, keep}
	if got := sessionToEvict(sessions, keep, 3, 4); got != f2old {
		t.Fatalf("evicted %+v, want fabric 2's least recently used", got)
	}
	// keep is never evicted.
	if got := sessionToEvict([]*Session{keep}, keep, 3, 0); got != nil {
		t.Fatalf("evicted %+v, want none", got)
	}
}
