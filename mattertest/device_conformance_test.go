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
	"testing"

	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/device/cluster"
)

// TestOnOffLightConforms builds the On/Off Light of examples/onofflight,
// with the clusters of matter/device/cluster, and checks it against the
// On/Off Light device type of the catalog (Matter Device Library 4.1):
// it lacks nothing, and has nothing the device type does not.
func TestOnOffLightConforms(t *testing.T) {
	dev, err := device.New(device.WithPasscode(deviceCommissioningPasscode), device.WithDiscriminator(3001))
	if err != nil {
		t.Fatal(err)
	}
	ep, err := dev.AddEndpoint(1, device.OnOffLightDeviceType)
	if err != nil {
		t.Fatal(err)
	}
	identify := cluster.NewIdentify(cluster.IdentifyTypeLightOutput)
	light := cluster.NewOnOff()
	scenes := cluster.NewScenes()
	scenes.AddSceneHandler(cluster.OnOffClusterID, light)
	for _, register := range []func() error{
		func() error { return identify.Register(ep) },
		func() error { return light.Register(ep) },
		func() error { return scenes.Register(ep) },
		func() error {
			return cluster.NewGroups(cluster.WithGroupsIdentify(identify), cluster.WithGroupsRemovedHandler(scenes.RemoveGroups)).Register(ep)
		},
	} {
		if err := register(); err != nil {
			t.Fatal(err)
		}
	}
	// The clusters serve what they compute or read with a handler, such as
	// IdentifyTime and FabricSceneInfo, without Complete; Complete then has
	// nothing to add.
	for _, step := range []string{"as registered", "completed"} {
		if step == "completed" {
			if err := ep.Complete(); err != nil {
				t.Fatal(err)
			}
		}
		problems, err := ep.Problems()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range problems {
			t.Errorf("the On/Off Light %s: %v", step, p)
		}
	}
}

// TestBridgedTemperatureSensorConforms builds the Temperature Sensor of
// examples/bridge: a Bridged Node under an Aggregator, built from its
// device type by name, whose reading is set.
func TestBridgedTemperatureSensorConforms(t *testing.T) {
	dev, err := device.New(device.WithPasscode(deviceCommissioningPasscode), device.WithDiscriminator(3002))
	if err != nil {
		t.Fatal(err)
	}
	agg, err := dev.AddAggregator(1)
	if err != nil {
		t.Fatal(err)
	}
	sensorType, err := dev.DeviceTypeByName("Temperature Sensor")
	if err != nil {
		t.Fatal(err)
	}
	node, err := agg.AddBridgedNode(2, device.BridgedDeviceInfo{UniqueID: "bridged-temperature-0001"}, sensorType)
	if err != nil {
		t.Fatal(err)
	}
	if err := cluster.NewIdentify(cluster.IdentifyTypeNone).Register(node.Endpoint); err != nil {
		t.Fatal(err)
	}
	if err := node.Complete(); err != nil {
		t.Fatal(err)
	}
	c, ok := node.ClusterByID(0x0402)
	if !ok {
		t.Fatal("no Temperature Measurement")
	}
	if err := c.Set("MeasuredValue", 2150); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Get("MeasuredValue"); err != nil || v != int64(2150) {
		t.Errorf("MeasuredValue = %v (%v), want 2150", v, err)
	}
	for _, ep := range []*device.Endpoint{agg, node.Endpoint} {
		problems, err := ep.Problems()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range problems {
			t.Errorf("endpoint %d: %v", ep.ID(), p)
		}
	}
}
