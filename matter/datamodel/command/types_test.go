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
	"math"
	"reflect"
	"testing"

	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// decodeFields decodes the CommandFields Encode returned.
func decodeFields(t *testing.T, s *Schema, fields []byte) map[string]any {
	t.Helper()
	dec := tlv.NewDecoderWithBytes(fields)
	if !dec.Next() {
		t.Fatalf("no CommandFields: %v", dec.Error())
	}
	got, err := s.Decode(dec, dec.Element())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// roundTrip encodes a value of a field and decodes it back.
func roundTrip(t *testing.T, f Field, v any) any {
	t.Helper()
	enc := tlv.NewEncoder()
	if err := f.EncodeValue(enc, tlv.NewAnonymousTag(), v); err != nil {
		t.Fatalf("EncodeValue(%s, %#v) error = %v", f.Name, v, err)
	}
	dec := tlv.NewDecoderWithBytes(enc.Bytes())
	if !dec.Next() {
		t.Fatalf("no element: %v", dec.Error())
	}
	got, err := f.Decode(dec, dec.Element())
	if err != nil {
		t.Fatalf("Decode(%s) error = %v", f.Name, err)
	}
	return got
}

func attributeField(t *testing.T, cluster im.ClusterID, attribute im.AttributeID) Field {
	t.Helper()
	f, err := AttributeField(catalog(t), cluster, attribute)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestEveryFieldOfTheCatalogIsSupported builds the field of every
// attribute, event and response command of every cluster: none is
// KindUnsupported, at any depth.
func TestEveryFieldOfTheCatalogIsSupported(t *testing.T) {
	c := catalog(t)
	var check func(where string, f Field)
	check = func(where string, f Field) {
		if f.Kind == KindUnsupported {
			t.Errorf("%s: unsupported: %s", where, f.Unsupported)
		}
		if f.Elem != nil {
			check(where+"[]", *f.Elem)
		}
		for _, m := range f.Members {
			check(where+"."+m.Name, m)
		}
	}
	counts := map[string]int{}
	for _, cl := range c.Clusters {
		for _, a := range cl.Attributes {
			f, err := AttributeField(c, cl.ID, a.ID)
			if err != nil {
				t.Errorf("%s %s: %v", cl.Name, a.Name, err)
				continue
			}
			check(cl.Name+" "+a.Name, f)
			counts["attributes"]++
		}
		for _, ev := range cl.Definition.NamedChildren("event") {
			id, err := parseUnsigned(ev.Property("code"), 32)
			if err != nil {
				t.Fatal(err)
			}
			f, err := EventField(c, cl.ID, im.EventID(id))
			if err != nil {
				t.Errorf("%s event %s: %v", cl.Name, ev.Property("name"), err)
				continue
			}
			check(cl.Name+" "+f.Name, f)
			counts["events"]++
		}
		for _, cmd := range cl.Commands {
			var s *Schema
			var err error
			if cmd.Source == requestSource {
				s, err = New(c, cl.ID, cmd.ID)
			} else {
				s, err = NewResponse(c, cl.ID, cmd.ID)
			}
			if err != nil {
				t.Errorf("%s %s: %v", cl.Name, cmd.Name, err)
				continue
			}
			for _, f := range s.Fields {
				check(cl.Name+" "+cmd.Name+"."+f.Name, f)
			}
			counts["commands"]++
		}
	}
	if counts["attributes"] < 1000 || counts["events"] < 100 || counts["commands"] < 500 {
		t.Fatalf("counts = %v, want the whole catalog", counts)
	}
}

func TestAListOfAttributeIDs(t *testing.T) {
	// Thermostat AtomicRequest: its fields, all id 0 in the SDK XML, are
	// numbered by position; AttributeRequests is a list.
	c := catalog(t)
	thermostat, _ := c.Cluster(0x0201)
	var atomic *Schema
	for _, cmd := range thermostat.Commands {
		if cmd.Name == "AtomicRequest" && cmd.Source == requestSource {
			atomic = schema(t, 0x0201, cmd.ID)
		}
	}
	if atomic == nil {
		t.Fatal("no AtomicRequest")
	}
	requests, ok := atomic.Field("AttributeRequests")
	if !ok || requests.ID != 1 || requests.Kind != KindList || requests.Elem.Kind != KindUnsigned || requests.Elem.Bits != 32 {
		t.Fatalf("AttributeRequests = %+v", requests)
	}
	got := decodeFields(t, atomic, mustEncode(t, atomic, map[string]any{"RequestType": 0, "AttributeRequests": []uint32{0x12, 0x11}, "Timeout": 3000}))
	if !reflect.DeepEqual(got["AttributeRequests"], []any{uint64(0x12), uint64(0x11)}) || got["Timeout"] != uint64(3000) {
		t.Fatalf("decoded = %#v", got)
	}
	if _, err := atomic.Encode(map[string]any{"RequestType": 0, "AttributeRequests": []any{"x"}}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("a list with a wrong entry: %v", err)
	}
	if _, err := atomic.Encode(map[string]any{"RequestType": 0, "AttributeRequests": 5}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("a number for a list: %v", err)
	}
}

func mustEncode(t *testing.T, s *Schema, values map[string]any) []byte {
	t.Helper()
	b, err := s.Encode(values)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStructuresNestedInLists(t *testing.T) {
	// Scenes Management AddScene: a list of ExtensionFieldSetStruct, each
	// with a list of AttributeValuePairStruct.
	s := schema(t, 0x0062, 0x00)
	sets, ok := s.Field("ExtensionFieldSetStructs")
	if !ok || sets.Kind != KindList || sets.Elem.Kind != KindStruct {
		t.Fatalf("ExtensionFieldSetStructs = %+v", sets)
	}
	values := map[string]any{
		"GroupID": 0, "SceneID": 1, "TransitionTime": 0, "SceneName": "evening",
		"ExtensionFieldSetStructs": []any{
			map[string]any{"ClusterID": 6, "AttributeValueList": []any{map[string]any{"AttributeID": 0, "ValueUnsigned8": 1}}},
		},
	}
	got := decodeFields(t, s, mustEncode(t, s, values))
	set := got["ExtensionFieldSetStructs"].([]any)[0].(map[string]any)
	pair := set["AttributeValueList"].([]any)[0].(map[string]any)
	if set["ClusterID"] != uint64(6) || pair["AttributeID"] != uint64(0) || pair["ValueUnsigned8"] != uint64(1) {
		t.Fatalf("decoded = %#v", got)
	}
	// A structure needs its mandatory members, and knows its members.
	bad := map[string]any{
		"GroupID": 0, "SceneID": 1, "TransitionTime": 0, "SceneName": "",
		"ExtensionFieldSetStructs": []any{map[string]any{"AttributeValueList": []any{}}},
	}
	if _, err := s.Encode(bad); !errors.Is(err, ErrMissingField) {
		t.Fatalf("a structure without ClusterID: %v", err)
	}
	bad["ExtensionFieldSetStructs"] = []any{map[string]any{"ClusterID": 6, "AttributeValueList": []any{}, "Color": 1}}
	if _, err := s.Encode(bad); !errors.Is(err, ErrUnknownField) {
		t.Fatalf("a structure with an unknown member: %v", err)
	}
}

func TestAFabricScopedListAttribute(t *testing.T) {
	// Access Control ACL: a list of fabric-scoped AccessControlEntryStruct.
	acl := attributeField(t, 0x001F, 0x0000)
	if acl.Kind != KindList || acl.Elem.Kind != KindStruct || !acl.Elem.FabricScoped {
		t.Fatalf("ACL = %+v", acl)
	}
	fabric, ok := acl.Elem.member("FabricIndex")
	if !ok || fabric.ID != fabricIndexFieldID || !fabric.Optional {
		t.Fatalf("FabricIndex = %+v, %v", fabric, ok)
	}
	if privilege, _ := acl.Elem.member("Privilege"); !privilege.FabricSensitive || fabric.FabricSensitive {
		t.Fatalf("Privilege = %+v", privilege)
	}
	entry := map[string]any{"Privilege": "Administer", "AuthMode": "CASE", "Subjects": []uint64{0x1122}, "Targets": nil}
	got := roundTrip(t, acl, []any{entry})
	e := got.([]any)[0].(map[string]any)
	if e["Privilege"] != uint64(5) || e["AuthMode"] != uint64(2) || !reflect.DeepEqual(e["Subjects"], []any{uint64(0x1122)}) || e["Targets"] != nil {
		t.Fatalf("decoded entry = %#v", e)
	}
	if _, has := e["FabricIndex"]; has {
		t.Fatalf("an entry written without FabricIndex has one: %#v", e)
	}
	entry["FabricIndex"] = 2
	if got := roundTrip(t, acl, []any{entry}).([]any)[0].(map[string]any); got["FabricIndex"] != uint64(2) {
		t.Fatalf("FabricIndex = %#v", got["FabricIndex"])
	}
}

func TestListLengthAndNullAttributes(t *testing.T) {
	// Descriptor DeviceTypeList has at least one entry.
	types := attributeField(t, 0x001D, 0x0000)
	if types.Kind != KindList || types.MinLength != 1 {
		t.Fatalf("DeviceTypeList = %+v", types)
	}
	enc := tlv.NewEncoder()
	if err := types.EncodeValue(enc, tlv.NewAnonymousTag(), []any{}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("an empty DeviceTypeList: %v", err)
	}
	// On/Off StartUpOnOff is a nullable enum.
	startUp := attributeField(t, 0x0006, 0x4003)
	if startUp.Kind != KindEnum || !startUp.Nullable {
		t.Fatalf("StartUpOnOff = %+v", startUp)
	}
	if got := roundTrip(t, startUp, nil); got != nil {
		t.Fatalf("null StartUpOnOff = %#v", got)
	}
	if got := roundTrip(t, startUp, "Toggle"); got != uint64(2) {
		t.Fatalf("StartUpOnOff Toggle = %#v", got)
	}
}

func TestAFloatAttribute(t *testing.T) {
	// Carbon Monoxide Concentration Measurement MeasuredValue: a nullable
	// single precision float.
	measured := attributeField(t, 0x040C, 0x0000)
	if measured.Kind != KindFloat || measured.Bits != 32 || !measured.Nullable {
		t.Fatalf("MeasuredValue = %+v", measured)
	}
	if got := roundTrip(t, measured, 12.5); got != 12.5 {
		t.Fatalf("12.5 decodes as %#v", got)
	}
	if got := roundTrip(t, measured, "3"); got != float64(3) {
		t.Fatalf("\"3\" decodes as %#v", got)
	}
	enc := tlv.NewEncoder()
	if err := measured.EncodeValue(enc, tlv.NewAnonymousTag(), math.MaxFloat64); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("a double for a single: %v", err)
	}
}

func TestEventFieldsAndResponses(t *testing.T) {
	c := catalog(t)
	changed, err := EventField(c, 0x001F, 0x00) // AccessControlEntryChanged
	if err != nil {
		t.Fatal(err)
	}
	latest, ok := changed.member("LatestValue")
	if !ok || latest.Kind != KindStruct || !latest.Nullable || !latest.FabricScoped {
		t.Fatalf("LatestValue = %+v", latest)
	}
	if admin, ok := changed.member("AdminNodeID"); !ok || admin.ID != 1 || !admin.Nullable {
		t.Fatalf("AdminNodeID = %+v", admin)
	}
	if _, err := EventField(c, 0x001F, 0x7F); !errors.Is(err, ErrUnknownElement) {
		t.Fatalf("an unknown event: %v", err)
	}
	if _, err := AttributeField(c, 0x0006, 0x7777); !errors.Is(err, ErrUnknownElement) {
		t.Fatalf("an unknown attribute: %v", err)
	}

	add, err := NewResponse(c, 0x0004, 0x00) // Groups AddGroupResponse
	if err != nil || add.CommandName != "AddGroupResponse" || len(add.Fields) != 2 {
		t.Fatalf("AddGroupResponse = %+v, %v", add, err)
	}
	got := decodeFields(t, add, mustEncode(t, add, map[string]any{"Status": 0, "GroupID": 7}))
	if got["Status"] != uint64(0) || got["GroupID"] != uint64(7) {
		t.Fatalf("decoded AddGroupResponse = %#v", got)
	}
	if _, err := NewResponse(c, 0x0004, 0x7F); !errors.Is(err, ErrUnknownCommand) {
		t.Fatalf("an unknown response: %v", err)
	}
}

func TestDecodeSkipsUnknownMembersAndRefusesWrongTypes(t *testing.T) {
	add := schema(t, 0x0004, 0x00) // Groups AddGroup
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewContextTag(1))
	enc.PutUnsigned2(tlv.NewContextTag(0), 9)
	enc.BeginList(tlv.NewContextTag(9)) // not a member
	enc.PutBool(tlv.NewAnonymousTag(), true)
	_ = enc.EndContainer()
	_ = enc.PutUTF8(tlv.NewContextTag(1), "kitchen")
	_ = enc.EndContainer()
	got := decodeFields(t, add, enc.Bytes())
	if got["GroupID"] != uint64(9) || got["GroupName"] != "kitchen" || len(got) != 2 {
		t.Fatalf("decoded = %#v", got)
	}

	wrong := tlv.NewEncoder()
	wrong.BeginStructure(tlv.NewContextTag(1))
	_ = wrong.PutUTF8(tlv.NewContextTag(0), "nine")
	_ = wrong.EndContainer()
	dec := tlv.NewDecoderWithBytes(wrong.Bytes())
	dec.Next()
	if _, err := add.Decode(dec, dec.Element()); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("a string GroupID: %v", err)
	}
}

// TestIlluminanceMeasuredValueRange takes the SDK's max="0" of
// Illuminance Measurement's MeasuredValue as no maximum: its values go up
// to 0xFFFE.
func TestIlluminanceMeasuredValueRange(t *testing.T) {
	f, err := AttributeField(catalog(t), 0x0400, 0x0000)
	if err != nil {
		t.Fatal(err)
	}
	if f.UMin != 0 || f.UMax != 0xFFFF {
		t.Fatalf("MeasuredValue range %d..%d, want 0..0xFFFF", f.UMin, f.UMax)
	}
	if got := roundTrip(t, f, uint64(24776)); got != uint64(24776) {
		t.Fatalf("MeasuredValue 24776 round-trips as %v", got)
	}
}
