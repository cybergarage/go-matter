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
	"slices"
	"testing"

	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/store"
)

func TestNewEndpointIDs(t *testing.T) {
	s := store.NewMemDeviceStore()
	d, _, _ := startTestDevice(t, WithDeviceStore(s))
	if _, err := d.AddAggregator(1); err != nil {
		t.Fatal(err)
	}
	ids := make([]im.EndpointID, 0, 3)
	for range 3 {
		id, err := d.NewEndpointID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.AddEndpoint(id, OnOffLightDeviceType); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if !slices.Equal(ids, []im.EndpointID{2, 3, 4}) {
		t.Fatalf("NewEndpointID = %v, want 2, 3, 4 (1 is in use)", ids)
	}
	if err := d.RemoveEndpoint(3); err != nil {
		t.Fatal(err)
	}
	if id, _ := d.NewEndpointID(); id != 5 {
		t.Fatalf("NewEndpointID after removing 3 = %d, want 5: a removed number is not reused", id)
	}
	// After a restart, on the same store.
	again, _, _ := startTestDevice(t, WithDeviceStore(s))
	if id, _ := again.NewEndpointID(); id != 6 {
		t.Fatalf("NewEndpointID after a restart = %d, want 6", id)
	}
}

func TestRemoveEndpoint(t *testing.T) {
	d, adv, _, _, sess := commissionedDevice(t)
	_ = adv
	agg, err := d.AddAggregator(1)
	if err != nil {
		t.Fatal(err)
	}
	keep, err := agg.AddBridgedNode(2, BridgedDeviceInfo{UniqueID: "keep"}, OnOffLightDeviceType)
	if err != nil {
		t.Fatal(err)
	}
	strip, err := agg.AddBridgedNode(3, BridgedDeviceInfo{}, OnOffLightDeviceType)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strip.AddEndpoint(4, onOffPlugInUnit); err != nil {
		t.Fatal(err)
	}
	onOff, err := strip.AddCluster("On/Off")
	if err != nil {
		t.Fatal(err)
	}
	if err := onOff.SetPersistent("OnOff", true); err != nil {
		t.Fatal(err)
	}
	as, _ := strip.AttributeStore()
	if _, ok, _ := as.LoadAttribute(3, uint32(onOffID), 0x0000); !ok {
		t.Fatal("OnOff is not stored")
	}

	if err := d.RemoveEndpoint(0); !errors.Is(err, ErrEndpointReserved) {
		t.Fatalf("removing endpoint 0: %v", err)
	}
	if err := d.RemoveEndpoint(9); !errors.Is(err, ErrNoEndpoint) {
		t.Fatalf("removing an endpoint not there: %v", err)
	}
	if err := d.RemoveEndpoint(3); err != nil {
		t.Fatal(err)
	}
	for ep, want := range map[im.EndpointID][]uint64{0: {1, 2}, 1: {2}} {
		if got := readUintList(t, sess, ep, DescriptorClusterID, partsListAttributeID); !slices.Equal(got, want) {
			t.Errorf("PartsList of endpoint %d = %v, want %v", ep, got, want)
		}
	}
	if _, ok := strip.ClusterByID(onOffID); ok {
		t.Fatal("the removed endpoint keeps its On/Off")
	}
	if r, err := im.ReadAttribute(sess, 3, onOffID, 0x0000); err == nil && r.Status == nil {
		t.Fatalf("a removed endpoint's attribute reads %+v", r)
	}
	if r, err := im.ReadAttribute(sess, 4, DescriptorClusterID, partsListAttributeID); err == nil && r.Status == nil {
		t.Fatalf("an endpoint under the removed one reads %+v", r)
	}
	if _, ok, _ := as.LoadAttribute(3, uint32(onOffID), 0x0000); ok {
		t.Fatal("the removed endpoint's OnOff is still stored")
	}
	// The kept bridged node is untouched, and its number can come back
	// only by a caller's choice: AddEndpoint takes the removed number.
	if !keep.Reachable() {
		t.Fatal("the kept node changed")
	}
	if _, err := agg.AddBridgedNode(3, BridgedDeviceInfo{UniqueID: "again"}, OnOffLightDeviceType); err != nil {
		t.Fatalf("adding endpoint 3 again: %v", err)
	}
}
