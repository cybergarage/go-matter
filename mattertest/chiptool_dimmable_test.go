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
	onOff  *cluster.OnOff
	level  *cluster.LevelControl
	scenes *cluster.Scenes
}

// addDimmableLight serves the clusters of a Dimmable Light (Matter Device
// Library 4.2) on a new endpoint of dev of a device type by name.
func addDimmableLight(t *testing.T, dev *device.Device, id im.EndpointID, deviceType string) (*device.Endpoint, dimmableLight) {
	t.Helper()
	dimmable, err := dev.DeviceTypeByName(deviceType)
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
	return ep, dimmableLight{onOff: onOff, level: level, scenes: scenes}
}

// TestDimmableLightConforms checks the Dimmable Light of
// matter/device/cluster against its device type.
func TestDimmableLightConforms(t *testing.T) {
	dev, err := device.New(device.WithPasscode(deviceCommissioningPasscode), device.WithDiscriminator(3003))
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := addDimmableLight(t, dev, 1, "Dimmable Light")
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
	_, light := addDimmableLight(t, d.dev, lightEndpoint, "Dimmable Light")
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

// addColorLight serves a light with Level Control and Color Control, of
// a device type by name, on a new endpoint of dev.
func addColorLight(t *testing.T, dev *device.Device, id im.EndpointID, deviceType string, opts ...cluster.ColorControlOption) (*device.Endpoint, *cluster.ColorControl) {
	t.Helper()
	ep, light := addDimmableLight(t, dev, id, deviceType)
	color := cluster.NewColorControl(append([]cluster.ColorControlOption{cluster.WithColorOnOff(light.onOff)}, opts...)...)
	if err := color.Register(ep); err != nil {
		t.Fatal(err)
	}
	light.scenes.AddSceneHandler(cluster.ColorControlClusterID, color)
	return ep, color
}

// TestColorLightsConform checks the Color Temperature Light and the
// Extended Color Light of matter/device/cluster against their device
// types.
func TestColorLightsConform(t *testing.T) {
	dev, err := device.New(device.WithPasscode(deviceCommissioningPasscode), device.WithDiscriminator(3004))
	if err != nil {
		t.Fatal(err)
	}
	temperature, _ := addColorLight(t, dev, 1, "Color Temperature Light")
	extended, _ := addColorLight(t, dev, 2, "Extended Color Light", cluster.WithXY(), cluster.WithHueSaturation())
	for _, ep := range []*device.Endpoint{temperature, extended} {
		problems, err := ep.Problems()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range problems {
			t.Errorf("endpoint %d: %v", ep.ID(), p)
		}
	}
}

// TestChipToolColorsLight has chip-tool change an Extended Color Light's
// color temperature and color, and read them.
func TestChipToolColorsLight(t *testing.T) {
	chipTool := lookupChipTool(t)
	d := startChipToolDevice(t)
	_, color := addColorLight(t, d.dev, lightEndpoint, "Extended Color Light", cluster.WithXY(), cluster.WithHueSaturation())
	chipTool.pair(t, d.nodeID, chipToolPasscode, d.discriminator)
	node := nodeArg(d.nodeID)
	ep := "1"

	if _, err := chipTool.run(t, "onoff", "on", node, ep); err != nil {
		t.Fatalf("chip-tool onoff on: %v", err)
	}
	if _, err := chipTool.run(t, "colorcontrol", "move-to-color-temperature", "300", "0", "0", "0", node, ep); err != nil {
		t.Fatalf("chip-tool colorcontrol move-to-color-temperature: %v", err)
	}
	out, err := chipTool.run(t, "colorcontrol", "read", "color-temperature-mireds", node, ep)
	if err != nil || !strings.Contains(out, "ColorTemperatureMireds: 300\n") {
		t.Fatalf("chip-tool colorcontrol read color-temperature-mireds: %v", err)
	}
	if _, err := chipTool.run(t, "colorcontrol", "move-to-color", "20000", "25000", "5", "0", "0", node, ep); err != nil {
		t.Fatalf("chip-tool colorcontrol move-to-color: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for c := color.Color(); (c.X != 20000 || c.Y != 25000) && time.Now().Before(deadline); c = color.Color() {
		time.Sleep(50 * time.Millisecond)
	}
	out, err = chipTool.run(t, "colorcontrol", "read", "current-x", node, ep)
	if err != nil || !strings.Contains(out, "CurrentX: 20000\n") {
		t.Fatalf("chip-tool colorcontrol read current-x: %v", err)
	}
	out, err = chipTool.run(t, "colorcontrol", "read", "color-mode", node, ep)
	if err != nil || !strings.Contains(out, "ColorMode: 1\n") {
		t.Fatalf("chip-tool colorcontrol read color-mode: %v", err)
	}
}
