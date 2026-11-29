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

package command

import (
	"errors"
	"fmt"
	"sort"

	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// ErrUnknownElement is returned when the catalog has no attribute or
// event with the cluster and ID.
var ErrUnknownElement = errors.New("unknown attribute or event")

const responseSource = "server"

// NewResponse returns the schema of a response command of a cluster, the
// one a server sends, such as AddGroupResponse.
func NewResponse(catalog *datamodel.Catalog, clusterID im.ClusterID, commandID im.CommandID) (*Schema, error) {
	return newSchema(catalog, clusterID, commandID, responseSource)
}

// AttributeField returns the field of an attribute of a cluster: its type,
// nullability and bounds. A list attribute, typed "array" in the SDK, is a
// KindList of its entry type.
func AttributeField(catalog *datamodel.Catalog, clusterID im.ClusterID, attributeID im.AttributeID) (Field, error) {
	a, ok := catalog.Attribute(attributeID, clusterID)
	if !ok {
		return Field{}, fmt.Errorf("%w: attribute 0x%04X of cluster 0x%04X", ErrUnknownElement, uint32(attributeID), uint32(clusterID))
	}
	def := a.Definition
	f := Field{ID: 0, Name: a.Name, Type: a.Type, Nullable: a.Nullable, MaxLength: noMaximumLength}
	if a.Type == "array" {
		entry := def.Property("entryType")
		if entry == "" {
			return f, fmt.Errorf("%w: %s: a list without an entry type", ErrInvalidSchema, a.Name)
		}
		lf, err := listField(catalog, clusterID, f, entry, def, 0)
		if err != nil {
			return lf, fmt.Errorf("%w: %w", ErrInvalidSchema, err)
		}
		return lf, nil
	}
	if err := setType(catalog, clusterID, &f, a.Type, 0); err != nil {
		return f, fmt.Errorf("%w: %s: %w", ErrInvalidSchema, a.Name, err)
	}
	if err := setBounds(&f, def); err != nil {
		return f, fmt.Errorf("%w: %s: %w", ErrInvalidSchema, a.Name, err)
	}
	return f, nil
}

// EventField returns the fields of an event of a cluster, as a KindStruct
// whose Members are the event's fields.
func EventField(catalog *datamodel.Catalog, clusterID im.ClusterID, eventID im.EventID) (Field, error) {
	cluster, ok := catalog.Cluster(clusterID)
	if !ok {
		return Field{}, fmt.Errorf("%w: cluster 0x%04X", ErrUnknownElement, uint32(clusterID))
	}
	for _, ev := range cluster.Definition.NamedChildren("event") {
		id, err := parseUnsigned(ev.Property("code"), 32)
		if err != nil || id != uint64(eventID) {
			continue
		}
		f := Field{ID: 0, Name: ev.Property("name"), Type: ev.Property("name"), Kind: KindStruct, MaxLength: noMaximumLength}
		fields := ev.NamedChildren(fieldElement)
		positional := idsCollide(fields)
		seen := map[uint8]bool{}
		for index, def := range fields {
			if positional {
				def = withoutID(def)
			}
			m, err := newField(catalog, clusterID, def, index)
			if err != nil {
				return f, fmt.Errorf("%w: %s: %w", ErrInvalidSchema, f.Name, err)
			}
			if seen[m.ID] {
				return f, fmt.Errorf("%w: %s: duplicate field ID %d", ErrInvalidSchema, f.Name, m.ID)
			}
			seen[m.ID] = true
			f.Members = append(f.Members, m)
		}
		sort.SliceStable(f.Members, func(i, j int) bool { return f.Members[i].ID < f.Members[j].ID })
		return f, nil
	}
	return Field{}, fmt.Errorf("%w: event 0x%02X of %s", ErrUnknownElement, uint32(eventID), cluster.Name)
}

// Decode decodes the fields of a command, the structure elem begins, to
// their values by name, as Field.Decode gives them.
func (s *Schema) Decode(dec tlv.Decoder, elem tlv.Element) (map[string]any, error) {
	st := Field{ID: 0, Name: s.CommandName, Type: s.CommandName, Kind: KindStruct, Members: s.Fields, MaxLength: noMaximumLength}
	v, err := st.Decode(dec, elem)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[string]any)
	return m, nil
}

// Decode decodes the value of the field elem holds, reading a container's
// members from dec, which has just returned elem. A value is:
//   - null: nil
//   - KindBool: a bool
//   - KindUnsigned, KindEnum, KindBitmap: a uint64
//   - KindSigned: an int64
//   - KindFloat: a float64
//   - KindString: a string
//   - KindOctets: a []byte
//   - KindList: a []any of the entries
//   - KindStruct: a map[string]any of the members present, by name; a
//     member the field does not define is skipped
func (f Field) Decode(dec tlv.Decoder, elem tlv.Element) (any, error) {
	return f.decode(dec, elem, 0)
}

func (f Field) decode(dec tlv.Decoder, elem tlv.Element, depth int) (any, error) {
	typ := elem.Type()
	if typ.IsNull() {
		return nil, nil
	}
	wrong := func() error {
		return fmt.Errorf("%w: %s: a %s is expected, not %s", ErrInvalidValue, f.Name, f.Kind, elem)
	}
	switch f.Kind {
	case KindBool:
		if v, ok := elem.Bool(); ok {
			return v, nil
		}
	case KindUnsigned, KindEnum, KindBitmap:
		if v, ok := elem.Unsigned(); ok {
			return v, nil
		}
	case KindSigned:
		if v, ok := elem.Signed(); ok {
			return v, nil
		}
	case KindFloat:
		if v, ok := elem.Float(); ok {
			return v, nil
		}
	case KindString:
		if v, ok := elem.UTF8(); ok {
			return v, nil
		}
	case KindOctets:
		if v, ok := elem.Bytes(); ok {
			return v, nil
		}
	case KindList:
		if !typ.IsArray() && !typ.IsList() {
			return nil, wrong()
		}
		return f.decodeList(dec, depth)
	case KindStruct:
		if !typ.IsStructure() {
			return nil, wrong()
		}
		return f.decodeStruct(dec, depth)
	case KindUnsupported:
		return nil, fmt.Errorf("%w: %s (%s): %s", ErrUnsupportedField, f.Name, f.Type, f.Unsupported)
	}
	if typ.IsContainer() {
		if err := skipContainer(dec); err != nil {
			return nil, err
		}
	}
	return nil, wrong()
}

func (f Field) decodeList(dec tlv.Decoder, depth int) (any, error) {
	if maxDepth <= depth {
		return nil, fmt.Errorf("%w: %s: lists and structures nest too deeply", ErrInvalidValue, f.Name)
	}
	entries := []any{}
	for dec.Next() {
		e := dec.Element()
		if e.Type().IsEndOfContainer() {
			return entries, nil
		}
		v, err := f.Elem.decode(dec, e, depth+1)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", f.Name, len(entries), err)
		}
		entries = append(entries, v)
	}
	return nil, unterminated(dec, f.Name)
}

func (f Field) decodeStruct(dec tlv.Decoder, depth int) (any, error) {
	if maxDepth <= depth {
		return nil, fmt.Errorf("%w: %s: lists and structures nest too deeply", ErrInvalidValue, f.Name)
	}
	members := map[string]any{}
	for dec.Next() {
		e := dec.Element()
		if e.Type().IsEndOfContainer() {
			return members, nil
		}
		m, ok := f.memberOf(e.Tag())
		if !ok {
			if e.Type().IsContainer() {
				if err := skipContainer(dec); err != nil {
					return nil, err
				}
			}
			continue
		}
		v, err := m.decode(dec, e, depth+1)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		members[m.Name] = v
	}
	return nil, unterminated(dec, f.Name)
}

// memberOf returns the member of a structure with a context tag.
func (f Field) memberOf(tag tlv.Tag) (Field, bool) {
	ct, ok := tag.(tlv.ContextTag)
	if !ok {
		return Field{}, false
	}
	for _, m := range f.Members {
		if m.ID == uint8(ct.ContextNumber()) {
			return m, true
		}
	}
	return Field{}, false
}

// skipContainer reads the members of a container dec has just entered, up
// to its end.
func skipContainer(dec tlv.Decoder) error {
	depth := 1
	for dec.Next() {
		e := dec.Element()
		switch {
		case e.Type().IsEndOfContainer():
			depth--
			if depth == 0 {
				return nil
			}
		case e.Type().IsContainer():
			depth++
		}
	}
	return unterminated(dec, "a container")
}

func unterminated(dec tlv.Decoder, name string) error {
	if err := dec.Error(); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s is not terminated", ErrInvalidValue, name)
}
