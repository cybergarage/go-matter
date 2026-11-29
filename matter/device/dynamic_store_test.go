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
	"reflect"
	"testing"

	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/store"
)

const bindingClusterID im.ClusterID = 0x001E

func storedCluster(t *testing.T, s store.DeviceStore, name string, opts ...ClusterOption) *Cluster {
	t.Helper()
	d, _, _ := startTestDevice(t, WithDeviceStore(s))
	ep, err := d.AddEndpoint(1, dimmableLight)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ep.AddCluster(name, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPersistentAttributes(t *testing.T) {
	s := store.NewMemDeviceStore()
	onOff := storedCluster(t, s, "On/Off", WithFeatures("Lighting"))
	if err := onOff.SetPersistent("StartUpOnOff", nil); err != nil {
		t.Fatal(err)
	}
	if err := onOff.SetPersistent("OnOff", false); err != nil {
		t.Fatal(err)
	}
	if err := onOff.Set("StartUpOnOff", "Toggle"); err != nil {
		t.Fatal(err)
	}
	if err := onOff.Set("OnOff", true); err != nil {
		t.Fatal(err)
	}
	if err := onOff.Set("OnTime", 5); err != nil { // not persistent
		t.Fatal(err)
	}

	// The same store, after a restart.
	again := storedCluster(t, s, "On/Off", WithFeatures("Lighting"))
	if err := again.SetPersistent("StartUpOnOff", nil); err != nil {
		t.Fatal(err)
	}
	if err := again.SetPersistent("OnOff", false); err != nil {
		t.Fatal(err)
	}
	if v, _ := again.Get("StartUpOnOff"); v != uint64(2) {
		t.Fatalf("StartUpOnOff after a restart = %#v", v)
	}
	if v, _ := again.Get("OnOff"); v != true {
		t.Fatalf("OnOff after a restart = %#v", v)
	}
	if _, err := again.Get("OnTime"); !errors.Is(err, ErrNoValue) {
		t.Fatalf("OnTime, not persistent, after a restart: %v", err)
	}

	// A stored value the attribute does not take any more is ignored.
	as := s.(store.AttributeStore)
	if err := as.SaveAttribute(1, 0x0006, 0x4003, []byte{0x24, 0x09}); err != nil {
		t.Fatal(err)
	}
	third := storedCluster(t, s, "On/Off", WithFeatures("Lighting"))
	if err := third.SetPersistent("StartUpOnOff", nil); err != nil {
		t.Fatal(err)
	}
	if v, err := third.Get("StartUpOnOff"); v != nil || err != nil {
		t.Fatalf("StartUpOnOff from an invalid stored value = %#v, %v", v, err)
	}
}

func TestSetDefaults(t *testing.T) {
	_, ep, _ := dynamicEndpoint(t)
	lc, err := ep.AddCluster("Level Control", WithFeatures("OnOff", "Lighting"))
	if err != nil {
		t.Fatal(err)
	}
	if err := lc.Set("OnLevel", 100); err != nil {
		t.Fatal(err)
	}
	if err := lc.SetDefaults(); err != nil {
		t.Fatal(err)
	}
	problems, err := lc.Problems()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		if p.Element == "attribute" {
			t.Errorf("after SetDefaults: %v", p)
		}
	}
	for name, want := range map[string]any{
		"OnLevel":             uint64(100), // set before, kept
		"CurrentLevel":        nil,         // nullable, without a default
		"RemainingTime":       uint64(0),
		"Options":             uint64(0),
		"StartUpCurrentLevel": nil,
	} {
		got, err := lc.Get(name)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, %v, want %#v", name, got, err, want)
		}
	}
	// Optional attributes stay out.
	if _, err := lc.Get("OnOffTransitionTime"); !errors.Is(err, ErrNoValue) {
		t.Fatalf("OnOffTransitionTime, optional: %v", err)
	}

	// Every cluster of the catalog gets its mandatory attributes, with no
	// feature.
	d, _ := startCommissioning(t)
	catalog, err := d.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	ep2, err := d.AddEndpoint(2, dimmableLight)
	if err != nil {
		t.Fatal(err)
	}
	for _, cl := range catalog.Clusters {
		c, err := ep2.AddClusterByID(cl.ID, WithProvisional())
		if err != nil {
			t.Errorf("%s: %v", cl.Name, err)
			continue
		}
		if err := c.SetDefaults(); err != nil && !errors.Is(err, ErrNoDefault) {
			t.Errorf("%s: SetDefaults: %v", cl.Name, err)
		}
	}
}

func TestFabricScopedLists(t *testing.T) {
	d, adv, _, _, sess := commissionedDevice(t)
	_ = adv
	ep, err := d.AddEndpoint(1, dimmableLight)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := ep.AddCluster("Binding")
	if err != nil {
		t.Fatal(err)
	}
	if err := binding.Set("Binding", []any{Fields{"Node": 1}}); !errors.Is(err, ErrInvalidAttributeValue) {
		t.Fatalf("an entry without FabricIndex: %v", err)
	}
	other := Fields{"Node": 0x22, "Endpoint": 1, "Cluster": 6, "FabricIndex": 2}
	if err := binding.SetPersistent("Binding", []any{other}); err != nil {
		t.Fatal(err)
	}
	write := func(entries ...Fields) *im.WriteResponse {
		t.Helper()
		resp, err := im.WriteAttribute(sess, 1, bindingClusterID, 0x0000, func(enc tlv.Encoder) error {
			enc.BeginArray(tlv.NewContextTag(2))
			for _, e := range entries {
				enc.BeginStructure(tlv.NewAnonymousTag())
				enc.PutUnsigned2(tlv.NewContextTag(2), uint16(e["Group"].(int)))
				if err := enc.EndContainer(); err != nil {
					return err
				}
			}
			return enc.EndContainer()
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := write(Fields{"Group": 5}, Fields{"Group": 6}); !resp.IsSuccess() {
		t.Fatalf("write Binding = %+v", resp.Status)
	}
	got, _ := binding.Get("Binding")
	want := []any{other, Fields{"Group": 5, "FabricIndex": 1}, Fields{"Group": 6, "FabricIndex": 1}}
	if !reflect.DeepEqual(normalizeFields(t, binding, got), normalizeFields(t, binding, want)) {
		t.Fatalf("Binding = %#v", got)
	}
	// A write replaces the entries of the writer's fabric only.
	if resp := write(Fields{"Group": 7}); !resp.IsSuccess() {
		t.Fatalf("write Binding = %+v", resp.Status)
	}
	got, _ = binding.Get("Binding")
	if entries := got.([]any); len(entries) != 2 || entries[1].(Fields)["Group"] != uint64(7) {
		t.Fatalf("Binding = %#v", got)
	}
	// The entries of a removed fabric go, and are stored without it.
	binding.removeFabric(2)
	got, _ = binding.Get("Binding")
	if entries := got.([]any); len(entries) != 1 || fabricOfEntry(entries[0]) != 1 {
		t.Fatalf("Binding after removing fabric 2 = %#v", got)
	}
	stored, ok := binding.load(mustAttribute(t, binding, "Binding"), binding.fields[0x0000])
	if !ok || len(stored.([]any)) != 1 {
		t.Fatalf("stored Binding = %#v, %v", stored, ok)
	}
}

func normalizeFields(t *testing.T, c *Cluster, v any) any {
	t.Helper()
	n, err := normalize(c.fields[0x0000], v)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func mustAttribute(t *testing.T, c *Cluster, name string) datamodel.Attribute {
	t.Helper()
	a, err := c.attribute(name)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestFabricSensitiveMembers(t *testing.T) {
	_, ep, _ := dynamicEndpoint(t)
	ac, err := ep.AddCluster("Access Control")
	if err != nil {
		t.Fatal(err)
	}
	entries := []any{
		Fields{"Privilege": "Administer", "AuthMode": "CASE", "Subjects": []uint64{1}, "Targets": nil, "FabricIndex": 1},
		Fields{"Privilege": "View", "AuthMode": "CASE", "Subjects": nil, "Targets": nil, "FabricIndex": 2},
	}
	if err := ac.Set("ACL", entries); err != nil {
		t.Fatal(err)
	}
	f := ac.fields[0x0000]
	v, _ := ac.Get("ACL")
	read := func(fabric uint8, filtered bool) []any {
		t.Helper()
		enc := tlv.NewEncoder()
		if status := encodeFabricEntries(enc, tlv.NewAnonymousTag(), f, othersField(f), v.([]any), fabric, filtered); status != im.StatusSuccess {
			t.Fatalf("status = %v", status)
		}
		dec := tlv.NewDecoderWithBytes(enc.Bytes())
		dec.Next()
		got, err := f.Decode(dec, dec.Element())
		if err != nil {
			t.Fatal(err)
		}
		return got.([]any)
	}
	if got := read(1, true); len(got) != 1 || got[0].(Fields)["Privilege"] != uint64(5) {
		t.Fatalf("fabric-filtered read by fabric 1 = %#v", got)
	}
	got := read(1, false)
	if len(got) != 2 || got[0].(Fields)["Privilege"] != uint64(5) {
		t.Fatalf("read by fabric 1 = %#v", got)
	}
	if theirs := got[1].(Fields); len(theirs) != 1 || theirs["FabricIndex"] != uint64(2) {
		t.Fatalf("fabric 2's entry, read by fabric 1 = %#v", theirs)
	}
}
