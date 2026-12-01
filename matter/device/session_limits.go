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
	"time"

	"github.com/cybergarage/go-logger/log"
)

// caseSessionCapacity returns how many CASE sessions the device keeps:
// CASESessionsPerFabric, which Basic Information's CapabilityMinima
// reports, for each fabric it supports.
func (d *Device) caseSessionCapacity() int {
	return int(d.supportedFabrics) * defaultCaseSessionsPerFabric
}

// touchLocked marks a session used now, for the eviction of the
// least recently used.
func (s *Session) touchLocked() {
	s.lastActive = time.Now()
}

// evictSessionsLocked closes CASE sessions while there are more than the
// capacity, after keep was established. Peers reconnect after a reboot or
// a lost session without closing the old one, which would otherwise stay
// until the device stops.
func (d *Device) evictSessionsLocked(keep *Session) {
	for {
		sessions := make([]*Session, 0, len(d.sessions))
		for _, sess := range d.sessions {
			sessions = append(sessions, sess)
		}
		victim := sessionToEvict(sessions, keep, defaultCaseSessionsPerFabric, d.caseSessionCapacity())
		if victim == nil {
			return
		}
		log.Infof("device: closing CASE session with node 0x%016X on fabric %d at %s, the least recently used, for a new one on fabric %d",
			victim.peerNodeID, victim.fabricIndex, victim.peer, keep.fabricIndex)
		d.closeSessionLocked(victim)
	}
}

// sessionToEvict returns the CASE session to close when there are more
// than capacity, or nil: each fabric is guaranteed perFabric, so the
// least recently used of a fabric with more than
// perFabric goes first, then that of keep's fabric; keep stays.
func sessionToEvict(sessions []*Session, keep *Session, perFabric, capacity int) *Session {
	counts := map[uint8]int{}
	total := 0
	for _, sess := range sessions {
		if sess.isCASE {
			counts[sess.fabricIndex]++
			total++
		}
	}
	if total <= capacity {
		return nil
	}
	var over, own *Session
	older := func(a, b *Session) bool { return b == nil || a.lastActive.Before(b.lastActive) }
	for _, sess := range sessions {
		if !sess.isCASE || sess == keep {
			continue
		}
		if counts[sess.fabricIndex] > perFabric && older(sess, over) {
			over = sess
		}
		if sess.fabricIndex == keep.fabricIndex && older(sess, own) {
			own = sess
		}
	}
	if over != nil {
		return over
	}
	return own
}
