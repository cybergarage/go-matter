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

package mattertest

import (
	"strconv"
	"strings"
	"testing"

	"github.com/cybergarage/go-matter/matter/device"
)

// TestChipToolOperatesBridgedLight has chip-tool read the composition of a
// bridge, an Aggregator on endpoint 1 with a bridged On/Off Light on
// endpoint 2, switch the light, and read its Bridged Device Basic
// Information.
func TestChipToolOperatesBridgedLight(t *testing.T) {
	chipTool := lookupChipTool(t)
	d := startChipToolDevice(t)
	agg, err := d.dev.AddAggregator(1)
	if err != nil {
		t.Fatal(err)
	}
	node, err := agg.AddBridgedNode(2, device.BridgedDeviceInfo{UniqueID: "bridged-light-0001", NodeLabel: "Desk"}, device.OnOffLightDeviceType)
	if err != nil {
		t.Fatal(err)
	}
	light := registerLight(t, node.Endpoint)
	if err := node.Complete(); err != nil {
		t.Fatal(err)
	}
	chipTool.pair(t, d.nodeID, chipToolPasscode, d.discriminator)
	n := nodeArg(d.nodeID)

	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"descriptor", "read", "parts-list", n, "0"}, []string{"PartsList: 2 entries"}},
		{[]string{"descriptor", "read", "parts-list", n, "1"}, []string{"PartsList: 1 entries", "[1]: 2"}},
		{[]string{"descriptor", "read", "device-type-list", n, "2"}, []string{"DeviceTypeList: 2 entries", "DeviceType: 19", "DeviceType: 256"}},
		{[]string{"bridgeddevicebasicinformation", "read", "unique-id", n, "2"}, []string{"UniqueID: bridged-light-0001"}},
		{[]string{"bridgeddevicebasicinformation", "read", "reachable", n, "2"}, []string{"Reachable: TRUE"}},
	} {
		out, err := chipTool.run(t, tc.args...)
		if err != nil {
			t.Fatalf("chip-tool %s: %v", strings.Join(tc.args, " "), err)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("chip-tool %s: no %q", strings.Join(tc.args, " "), w)
			}
		}
	}
	if _, err := chipTool.run(t, "onoff", "on", n, "2"); err != nil {
		t.Fatalf("chip-tool onoff on: %v", err)
	}
	if !light.On() {
		t.Fatal("chip-tool did not turn the bridged light on")
	}
	if err := node.SetReachable(false); err != nil {
		t.Fatal(err)
	}
	if out, err := chipTool.run(t, "bridgeddevicebasicinformation", "read", "reachable", n, "2"); err != nil || !strings.Contains(out, "Reachable: FALSE") {
		t.Fatalf("chip-tool read reachable after SetReachable(false): %v", err)
	}

	// A bridged device added while the bridge runs, and removed.
	id, err := d.dev.NewEndpointID()
	if err != nil {
		t.Fatal(err)
	}
	added, err := agg.AddBridgedNode(id, device.BridgedDeviceInfo{UniqueID: "bridged-light-0002"}, device.OnOffLightDeviceType)
	if err != nil {
		t.Fatal(err)
	}
	registerLight(t, added.Endpoint)
	if out, err := chipTool.run(t, "descriptor", "read", "parts-list", n, "1"); err != nil || !strings.Contains(out, "PartsList: 2 entries") {
		t.Fatalf("chip-tool read parts-list after adding endpoint %d: %v", id, err)
	}
	if _, err := chipTool.run(t, "onoff", "toggle", n, strconv.Itoa(int(id))); err != nil {
		t.Fatalf("chip-tool onoff toggle of the added light: %v", err)
	}
	if err := d.dev.RemoveEndpoint(id); err != nil {
		t.Fatal(err)
	}
	if out, err := chipTool.run(t, "descriptor", "read", "parts-list", n, "1"); err != nil || !strings.Contains(out, "PartsList: 1 entries") {
		t.Fatalf("chip-tool read parts-list after removing endpoint %d: %v", id, err)
	}
}
