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

package main

import (
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/device/cluster"
)

// ledLight drives the LED matrix as the Extended Color Light: every LED in
// the light's color, at its level, or off.
type ledLight struct {
	mutex sync.Mutex
	hat   hat
	on    bool
	level uint8
	color cluster.Color
}

func (l *ledLight) setOn(on bool) {
	l.mutex.Lock()
	l.on = on
	l.mutex.Unlock()
	l.show()
}

func (l *ledLight) setLevel(level uint8) {
	l.mutex.Lock()
	l.level = level
	l.mutex.Unlock()
	l.show()
}

func (l *ledLight) setColor(color cluster.Color) {
	l.mutex.Lock()
	l.color = color
	l.mutex.Unlock()
	l.show()
}

// show lights the LEDs as the light is.
func (l *ledLight) show() {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	var r, g, b uint8
	if l.on {
		// The level goes from 1 to 254 (Matter Application Cluster
		// 1.6.6.1).
		k := float64(l.level) / 254
		fr, fg, fb := rgb(l.color)
		channel := func(v float64) uint8 { return uint8(math.Round(min(max(v*k, 0), 1) * 255)) }
		r, g, b = channel(fr), channel(fg), channel(fb)
	}
	if err := l.hat.Fill(r, g, b); err != nil {
		fmt.Printf("led: %v\n", err)
	}
}

// addLight serves the Extended Color Light (Matter Device Library 4.4) on
// its endpoint: Identify, On/Off, Level Control coupled to it, Color
// Control with XY and hue and saturation, and Scenes Management storing
// and recalling them, with Groups.
func addLight(dev *device.Device, h hat) error {
	deviceType, err := dev.DeviceTypeByName("Extended Color Light")
	if err != nil {
		return err
	}
	ep, err := dev.AddEndpoint(lightEndpoint, deviceType)
	if err != nil {
		return err
	}
	l := &ledLight{mutex: sync.Mutex{}, hat: h, on: false, level: 0, color: cluster.Color{}}
	identify := cluster.NewIdentify(cluster.IdentifyTypeLightOutput, cluster.WithIdentifyHandler(func(identifying bool) {
		fmt.Printf("light: identify %v\n", identifying)
	}))
	onOff := cluster.NewOnOff(cluster.WithOnOffHandler(l.setOn))
	level := cluster.NewLevelControl(cluster.WithLevelOnOff(onOff), cluster.WithLevelHandler(l.setLevel))
	color := cluster.NewColorControl(cluster.WithColorOnOff(onOff), cluster.WithColorHandler(l.setColor),
		cluster.WithXY(), cluster.WithHueSaturation())
	scenes := cluster.NewScenes()
	scenes.AddSceneHandler(cluster.OnOffClusterID, onOff)
	scenes.AddSceneHandler(cluster.LevelControlClusterID, level)
	scenes.AddSceneHandler(cluster.ColorControlClusterID, color)
	groups := cluster.NewGroups(cluster.WithGroupsIdentify(identify), cluster.WithGroupsRemovedHandler(scenes.RemoveGroups))
	for _, register := range []func() error{
		func() error { return identify.Register(ep) },
		func() error { return onOff.Register(ep) },
		func() error { return level.Register(ep) },
		func() error { return color.Register(ep) },
		func() error { return scenes.Register(ep) },
		func() error { return groups.Register(ep) },
	} {
		if err := register(); err != nil {
			return err
		}
	}
	// The LEDs show the state the light starts with, which the store may
	// have kept.
	l.on, l.level, l.color = onOff.On(), level.Level(), color.Color()
	l.show()
	return checkEndpoint(ep, "the light")
}

// checkEndpoint fails when an endpoint lacks what its device type needs.
func checkEndpoint(ep *device.Endpoint, what string) error {
	problems, err := ep.Problems()
	if err != nil {
		return err
	}
	for _, p := range problems {
		err = errors.Join(err, fmt.Errorf("%s: %v", what, p))
	}
	return err
}
