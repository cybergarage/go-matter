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
	"errors"
	"fmt"
	"maps"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/datamodel/command"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// 7.13.6. Fabric-Scoped Quality: the FabricIndex member of a fabric-scoped
// structure.
const fabricIndexMember = "FabricIndex"

var errFabricIndex = errors.New("each entry of a fabric-scoped list needs its FabricIndex, 1 to 254")

// fabricScopedList reports whether an attribute is a list of fabric-scoped
// structures, such as Binding's.
func fabricScopedList(f command.Field) bool {
	return f.Kind == command.KindList && f.Elem != nil && f.Elem.FabricScoped
}

func checkFabricIndexes(v any) error {
	entries, _ := v.([]any)
	for i, e := range entries {
		if fabricOfEntry(e) == 0 {
			return fmt.Errorf("[%d]: %w", i, errFabricIndex)
		}
	}
	return nil
}

// fabricOfEntry returns the fabric index of an entry of a fabric-scoped
// list, 0 for none.
func fabricOfEntry(e any) uint8 {
	m, _ := e.(Fields)
	n, _ := m[fabricIndexMember].(uint64)
	if n == 0 || 254 < n {
		return 0
	}
	return uint8(n)
}

// withFabricEntries returns the entries of a fabric-scoped list after a
// write by a fabric (7.13.6): the entries written replace that fabric's,
// or are appended to them, given the fabric's index; the entries of the
// other fabrics stay.
func withFabricEntries(old, written any, fabric uint8, appended bool) any {
	entries, _ := old.([]any)
	var next []any
	if appended {
		next = append(next, entries...)
		return append(next, withFabricIndex(written, fabric))
	}
	for _, e := range entries {
		if fabricOfEntry(e) != fabric {
			next = append(next, e)
		}
	}
	list, _ := written.([]any)
	for _, e := range list {
		next = append(next, withFabricIndex(e, fabric))
	}
	if next == nil {
		next = []any{}
	}
	return next
}

func withFabricIndex(e any, fabric uint8) any {
	m, _ := e.(Fields)
	out := make(Fields, len(m)+1)
	maps.Copy(out, m)
	out[fabricIndexMember] = uint64(fabric)
	return out
}

// registerFabricScoped serves the reads of a list of fabric-scoped
// structures (7.13.6, 7.13.7): a fabric-filtered read reports the entries
// of the reader's fabric, another every entry, without the
// fabric-sensitive members of the entries of the other fabrics. It also
// removes the entries of a fabric RemoveFabric removes.
func (c *Cluster) registerFabricScoped(a datamodel.Attribute, f command.Field, read im.Privilege) {
	others := othersField(f)
	c.ep.HandleAttributeRead(c.def.ID, a.ID, func(req *im.AttributeRequest, enc tlv.Encoder, tag tlv.Tag) im.Status {
		c.mu.Lock()
		entries, _ := c.values[a.ID].([]any)
		c.mu.Unlock()
		return encodeFabricEntries(enc, tag, f, others, entries, c.ep.AccessingFabric(req.Session), req.FabricFiltered)
	}, im.WithPrivilege(read))

	c.mu.Lock()
	first := !c.fabricRemoval
	c.fabricRemoval = true
	c.mu.Unlock()
	if first {
		c.ep.HandleFabricRemoved(c.removeFabric)
	}
}

// othersField returns the entry field of a fabric-scoped list as the
// other fabrics read it: with its fabric-sensitive members optional.
func othersField(f command.Field) command.Field {
	others := *f.Elem
	others.Members = make([]command.Field, len(f.Elem.Members))
	for i, m := range f.Elem.Members {
		if m.FabricSensitive {
			m.Optional = true
		}
		others.Members[i] = m
	}
	return others
}

// encodeFabricEntries encodes the entries of a fabric-scoped list a
// fabric reads: its own, in full, and those of the others, without their
// fabric-sensitive members, unless the read is fabric-filtered. others is
// the entry field with those members optional.
func encodeFabricEntries(enc tlv.Encoder, tag tlv.Tag, f, others command.Field, entries []any, fabric uint8, filtered bool) im.Status {
	enc.BeginArray(tag)
	for _, e := range entries {
		own := fabricOfEntry(e) == fabric
		if filtered && !own {
			continue
		}
		field, value := *f.Elem, e
		if !own {
			field, value = others, withoutSensitive(e, f.Elem.Members)
		}
		if err := field.EncodeValue(enc, tlv.NewAnonymousTag(), value); err != nil {
			return im.StatusFailure
		}
	}
	if err := enc.EndContainer(); err != nil {
		return im.StatusFailure
	}
	return im.StatusSuccess
}

func withoutSensitive(e any, members []command.Field) any {
	m, _ := e.(Fields)
	out := maps.Clone(m)
	if out == nil {
		out = Fields{}
	}
	for _, member := range members {
		if member.FabricSensitive {
			delete(out, member.Name)
		}
	}
	return out
}

// removeFabric removes the entries of a removed fabric from the cluster's
// fabric-scoped lists.
func (c *Cluster) removeFabric(fabric uint8) {
	type changed struct {
		attribute datamodel.Attribute
		field     command.Field
		value     any
		persist   bool
	}
	var changes []changed
	c.mu.Lock()
	for id, f := range c.fields {
		if !fabricScopedList(f) {
			continue
		}
		entries, _ := c.values[id].([]any)
		kept := make([]any, 0, len(entries))
		for _, e := range entries {
			if fabricOfEntry(e) != fabric {
				kept = append(kept, e)
			}
		}
		if len(kept) == len(entries) {
			continue
		}
		c.values[id] = kept
		a, _ := c.def.Attribute(id)
		changes = append(changes, changed{attribute: a, field: f, value: kept, persist: c.persistent[id]})
	}
	c.mu.Unlock()
	for _, ch := range changes {
		c.ep.NotifyAttributeChanged(c.def.ID, ch.attribute.ID)
		if ch.persist {
			if err := c.save(ch.attribute, ch.field, ch.value); err != nil {
				log.Warnf("device: %v", err)
			}
		}
	}
}
