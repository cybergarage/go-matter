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
	"strings"
	"testing"
	"time"

	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/device/cluster"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// dimmableLight is a Dimmable Light's clusters.
type dimmableLight struct {
	onOff *cluster.OnOff
	level *cluster.LevelControl
}

// addDimmableLight serves a Dimmable Light (Matter Device Library 4.2) on
// a new endpoint of dev.
func addDimmableLight(t *testing.T, dev *device.Device, id im.EndpointID) (*device.Endpoint, dimmableLight) {
	t.Helper()
	dimmable, err := dev.DeviceTypeByName("Dimmable Light")
	if err != nil {
		t.Fatal(err)
	}
	ep, err := dev.AddEndpoint(id, dimmable)
	if err != nil {
		t.Fatal(err)
	}
	identify := cluster.NewIdentify(cluster.IdentifyTypeLightOutput)
	onOff := cluster.NewOnOff()
	level := cluster.NewLevelControl(cluster.WithLevelOnOff(onOff))
	scenes := cluster.NewScenes()
	scenes.AddSceneHandler(cluster.OnOffClusterID, onOff)
	scenes.AddSceneHandler(cluster.LevelControlClusterID, level)
	for _, register := range []func() error{
		func() error { return identify.Register(ep) },
		func() error { return onOff.Register(ep) },
		func() error { return level.Register(ep) },
		func() error { return scenes.Register(ep) },
		func() error {
			return cluster.NewGroups(cluster.WithGroupsIdentify(identify), cluster.WithGroupsRemovedHandler(scenes.RemoveGroups)).Register(ep)
		},
	} {
		if err := register(); err != nil {
			t.Fatal(err)
		}
	}
	return ep, dimmableLight{onOff: onOff, level: level}
}

// TestDimmableLightConforms checks the Dimmable Light of
// matter/device/cluster against its device type.
func TestDimmableLightConforms(t *testing.T) {
	dev, err := device.New(device.WithPasscode(deviceCommissioningPasscode), device.WithDiscriminator(3003))
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := addDimmableLight(t, dev, 1)
	problems, err := ep.Problems()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Errorf("the Dimmable Light: %v", p)
	}
}

// TestChipToolDimsLight has chip-tool move a Dimmable Light's level, with
// and without On/Off and over a transition time, and read it.
func TestChipToolDimsLight(t *testing.T) {
	chipTool := lookupChipTool(t)
	d := startChipToolDevice(t)
	_, light := addDimmableLight(t, d.dev, lightEndpoint)
	chipTool.pair(t, d.nodeID, chipToolPasscode, d.discriminator)
	node := nodeArg(d.nodeID)
	ep := "1"

	readLevel := func(want string) {
		t.Helper()
		out, err := chipTool.run(t, "levelcontrol", "read", "current-level", node, ep)
		if err != nil || !strings.Contains(out, "CurrentLevel: "+want+"\n") {
			t.Fatalf("chip-tool levelcontrol read current-level: %v, want %s", err, want)
		}
	}
	if _, err := chipTool.run(t, "levelcontrol", "move-to-level-with-on-off", "128", "0", "0", "0", node, ep); err != nil {
		t.Fatalf("chip-tool levelcontrol move-to-level-with-on-off: %v", err)
	}
	if !light.onOff.On() || light.level.Level() != 128 {
		t.Fatalf("after move-to-level-with-on-off 128: on %v, level %d", light.onOff.On(), light.level.Level())
	}
	readLevel("128")

	// One second.
	if _, err := chipTool.run(t, "levelcontrol", "move-to-level", "50", "10", "0", "0", node, ep); err != nil {
		t.Fatalf("chip-tool levelcontrol move-to-level: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for light.level.Level() != 50 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	readLevel("50")

	if _, err := chipTool.run(t, "levelcontrol", "step-with-on-off", "1", "254", "0", "0", "0", node, ep); err != nil {
		t.Fatalf("chip-tool levelcontrol step-with-on-off: %v", err)
	}
	if light.onOff.On() {
		t.Fatal("step-with-on-off down to the lowest level left the light on")
	}
	out, err := chipTool.run(t, "onoff", "read", "on-off", node, ep)
	if err != nil || !strings.Contains(out, "OnOff: FALSE") {
		t.Fatalf("chip-tool onoff read on-off: %v", err)
	}
}
