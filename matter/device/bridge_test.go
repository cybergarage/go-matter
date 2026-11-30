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
	"slices"
	"testing"

	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/store"
)

const bridgedDeviceBasicInformationID im.ClusterID = 0x0039

var onOffPlugInUnit = DeviceType{ID: 0x010A, Revision: 4}

func TestBridgeComposition(t *testing.T) {
	d, sess := startCommissioning(t)
	agg, err := d.AddAggregator(1)
	if err != nil {
		t.Fatal(err)
	}
	light, err := agg.AddBridgedNode(2, BridgedDeviceInfo{UniqueID: "light-0001", NodeLabel: "Kitchen", VendorName: "Acme", VendorID: 0xFFF1}, OnOffLightDeviceType)
	if err != nil {
		t.Fatal(err)
	}
	if err := light.Complete(); err != nil {
		t.Fatal(err)
	}
	// A composed device: a Bridged Node of its own, with a plug under it.
	strip, err := agg.AddBridgedNode(3, BridgedDeviceInfo{ProductName: "Strip"})
	if err != nil {
		t.Fatal(err)
	}
	plug, err := strip.AddEndpoint(4, onOffPlugInUnit)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := plug.Parent(); !ok || p != 3 {
		t.Fatalf("the plug's parent = %d, %v", p, ok)
	}
	if _, ok := agg.Parent(); ok {
		t.Fatal("the Aggregator has a parent")
	}
	if _, err := strip.AddEndpoint(3, onOffPlugInUnit); err == nil {
		t.Fatal("an endpoint added under itself")
	}
	for ep, want := range map[im.EndpointID][]uint64{0: {1, 2, 3, 4}, 1: {2, 3, 4}, 2: {}, 3: {4}, 4: {}} {
		if got := readUintList(t, sess, ep, DescriptorClusterID, partsListAttributeID); !slices.Equal(got, want) {
			t.Errorf("PartsList of endpoint %d = %v, want %v", ep, got, want)
		}
	}
	if got := readUintList(t, sess, 2, DescriptorClusterID, serverListAttributeID); !slices.Contains(got, uint64(bridgedDeviceBasicInformationID)) || !slices.Contains(got, uint64(onOffID)) {
		t.Fatalf("ServerList of the light = %#x", got)
	}

	if v, _ := light.Info.Get("UniqueID"); v != "light-0001" {
		t.Fatalf("UniqueID = %#v", v)
	}
	if v, _ := light.Info.Get("NodeLabel"); v != "Kitchen" {
		t.Fatalf("NodeLabel = %#v", v)
	}
	if v, _ := light.Info.Get("VendorID"); v != uint64(0xFFF1) {
		t.Fatalf("VendorID = %#v", v)
	}
	if _, err := light.Info.Get("SerialNumber"); err == nil {
		t.Fatal("SerialNumber, not given, is served")
	}
	if u, _ := strip.Info.Get("UniqueID"); len(u.(string)) != 32 {
		t.Fatalf("a made UniqueID = %#v", u)
	}
	for _, ep := range []*Endpoint{agg, light.Endpoint, strip.Endpoint} {
		ps, err := ep.Problems()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			if p.Cluster == "Bridged Device Basic Information" || p.Cluster == "Descriptor" {
				t.Errorf("endpoint %d: %v", ep.ID(), p)
			}
		}
	}

	// Reachable: a change is reported and emits ReachableChanged.
	if !light.Reachable() {
		t.Fatal("a bridged node starts unreachable")
	}
	if err := light.SetReachable(false); err != nil {
		t.Fatal(err)
	}
	if err := light.SetReachable(false); err != nil {
		t.Fatal(err)
	}
	if v, err := im.ReadBoolAttribute(sess, 2, bridgedDeviceBasicInformationID, 0x0011); err != nil || v {
		t.Fatalf("read Reachable = %v, %v", v, err)
	}
	reports, err := im.ReadEvents(sess, []im.EventRequestPath{im.NewEventRequestPath(2, bridgedDeviceBasicInformationID, 0x03)})
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 {
		t.Fatalf("ReachableChanged events = %+v, want one", reports)
	}
	if v, ok := reports[0].Data.Children[0].Element.Bool(); !ok || v {
		t.Fatalf("ReachableNewValue = %v", reports[0].Data.Children[0].Element)
	}
}

func TestBridgedNodeKeepsItsMadeUniqueID(t *testing.T) {
	s := store.NewMemDeviceStore()
	made := func() string {
		t.Helper()
		d, _, _ := startTestDevice(t, WithDeviceStore(s))
		agg, err := d.AddAggregator(1)
		if err != nil {
			t.Fatal(err)
		}
		node, err := agg.AddBridgedNode(2, BridgedDeviceInfo{}, OnOffLightDeviceType)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := node.Info.Get("UniqueID")
		return v.(string)
	}
	first := made()
	if again := made(); again != first {
		t.Fatalf("the UniqueID after a restart = %q, before %q", again, first)
	}
}

func TestAddClustersFromToABridgedNode(t *testing.T) {
	d, sess := startCommissioning(t)
	agg, err := d.AddAggregator(1)
	if err != nil {
		t.Fatal(err)
	}
	node, err := agg.AddBridgedNode(2, BridgedDeviceInfo{UniqueID: "u"}, OnOffLightDeviceType)
	if err != nil {
		t.Fatal(err)
	}
	var relayed []string
	omitted, err := node.AddClustersFrom([]ClusterDescription{
		{ID: DescriptorClusterID},
		{ID: bridgedDeviceBasicInformationID, Attributes: []im.AttributeID{0x0011}},
		{ID: onOffID, FeatureMap: 0x01, Attributes: []im.AttributeID{0x0000, 0x4003}, AcceptedCommands: []im.CommandID{0x00, 0x01, 0x02}},
	}, func(c *Cluster, req *CommandRequest) im.CommandResult {
		relayed = append(relayed, req.Name)
		return im.CommandStatus(im.StatusSuccess)
	})
	if err != nil || len(omitted) != 0 {
		t.Fatalf("AddClustersFrom = %v, %v", omitted, err)
	}
	if got := readUintList(t, sess, 2, onOffID, im.AcceptedCommandListAttributeID); !slices.Equal(got, []uint64{0, 1, 2}) {
		t.Fatalf("AcceptedCommandList = %v", got)
	}
	if resp, err := im.Invoke(sess, 2, onOffID, 0x01, nil); err != nil || !resp.IsSuccess() || !slices.Equal(relayed, []string{"On"}) {
		t.Fatalf("On = %+v, %v; relayed %v", resp, err, relayed)
	}
	// The Bridged Device Basic Information is the node's own.
	if v, _ := node.Info.Get("UniqueID"); v != "u" {
		t.Fatalf("UniqueID = %#v", v)
	}
}
