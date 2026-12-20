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

// light is a Matter light built with go-matter, which dims and, as -type
// says, changes its color temperature or its color (Matter Device Library
// 4.2 to 4.4):
//
//	dimmable     Dimmable Light (0x0101): On/Off and Level Control
//	temperature  Color Temperature Light (0x010C): and Color Control's
//	             color temperature
//	color        Extended Color Light (0x010D): and Color Control's color
//	             temperature, XY and hue and saturation
//
// The light is on endpoint 1, with Identify, Groups and Scenes Management.
// It prints what it would drive the lamp to, at every step of a
// transition. It attests with the public test credentials of the Matter
// SDK, so a commissioner accepts it only in development mode:
//
//	light -type color -passcode 20202021 -discriminator 3840
//	chip-tool pairing onnetwork-long 1 20202021 3840
//	chip-tool onoff on 1 1
//	chip-tool levelcontrol move-to-level 128 10 0 0 1 1
//	chip-tool colorcontrol move-to-color-temperature 370 10 0 0 1 1
//	chip-tool colorcontrol move-to-hue-and-saturation 170 254 10 0 0 1 1
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/credentials/testcreds"
	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/device/cluster"
	"github.com/cybergarage/go-matter/matter/store"
	"github.com/cybergarage/go-matter/matter/types"
)

// lightEndpoint is the endpoint of the light.
const lightEndpoint = 1

// lightType is a kind of light: its device type and its Color Control
// features, if it has the cluster.
type lightType struct {
	deviceType string
	// id is the device type's ID, which the node advertises over mDNS.
	id       uint32
	color    []cluster.ColorControlOption
	hasColor bool
}

// lightTypes are the values of -type.
var lightTypes = map[string]lightType{
	"dimmable":    {deviceType: "Dimmable Light", id: 0x0101, color: nil, hasColor: false},
	"temperature": {deviceType: "Color Temperature Light", id: 0x010C, color: nil, hasColor: true},
	"color":       {deviceType: "Extended Color Light", id: 0x010D, color: []cluster.ColorControlOption{cluster.WithXY(), cluster.WithHueSaturation()}, hasColor: true},
}

func typeNames() string {
	names := make([]string, 0, len(lightTypes))
	for name := range lightTypes {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func main() {
	kind := flag.String("type", "color", "kind of light: "+typeNames())
	passcode := flag.Uint("passcode", 20202021, "setup passcode")
	discriminator := flag.Uint("discriminator", 3840, "12-bit discriminator")
	address := flag.String("address", device.DefaultAddress, "UDP address to listen on")
	storeDir := flag.String("store", "", "directory keeping the fabrics, the light's state and its scenes across restarts (in memory if empty)")
	debug := flag.Bool("debug", false, "log debug messages")
	flag.Parse()

	if *debug {
		log.EnableStdoutDebug(true)
	}
	t, ok := lightTypes[*kind]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown -type %q: one of %s\n", *kind, typeNames())
		os.Exit(2)
	}
	if device.MaxDiscriminator < *discriminator {
		fmt.Fprintf(os.Stderr, "discriminator %d exceeds 12 bits\n", *discriminator)
		os.Exit(2)
	}
	if err := serve(t, *passcode, *discriminator, *address, *storeDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// serve runs the light until it is interrupted.
func serve(t lightType, passcode, discriminator uint, address, storeDir string) error {
	attestation, err := testcreds.AttestationProvider()
	if err != nil {
		return err
	}
	opts := []device.Option{
		device.WithPasscode(types.Passcode(passcode)),
		device.WithDiscriminator(uint16(discriminator)),
		device.WithAddress(address),
		device.WithVendorID(testcreds.VendorID),
		device.WithProductID(testcreds.ProductID),
		device.WithDeviceType(t.id),
		device.WithDeviceName(t.deviceType),
		device.WithAttestationProvider(attestation),
	}
	if storeDir != "" {
		kv, err := store.NewFileKVStore(storeDir)
		if err != nil {
			return err
		}
		opts = append(opts, device.WithDeviceStore(store.NewDeviceStore(kv)))
	}
	dev, err := device.New(opts...)
	if err != nil {
		return err
	}
	lamp, err := addLight(dev, t)
	if err != nil {
		return err
	}

	if err := dev.Start(); err != nil {
		return err
	}
	fmt.Printf("%s on endpoint %d, port %d, discriminator %d, passcode %d\n",
		t.deviceType, lightEndpoint, dev.CommissionableService().Port, discriminator, passcode)
	if dev.IsCommissioningWindowOpen() {
		fmt.Printf("commission it with: chip-tool pairing onnetwork-long <node-id> %d %d\n", passcode, discriminator)
	}
	lamp.print()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return dev.Stop()
}

// addLight serves the light on its endpoint: Identify, On/Off, Level
// Control, Color Control if it has it, then Scenes Management, which
// stores and recalls their state, and Groups.
func addLight(dev *device.Device, t lightType) (*lamp, error) {
	deviceType, err := dev.DeviceTypeByName(t.deviceType)
	if err != nil {
		return nil, err
	}
	ep, err := dev.AddEndpoint(lightEndpoint, deviceType)
	if err != nil {
		return nil, err
	}
	l := &lamp{mutex: sync.Mutex{}, on: false, level: 0, color: nil}

	identify := cluster.NewIdentify(cluster.IdentifyTypeLightOutput, cluster.WithIdentifyHandler(func(identifying bool) {
		fmt.Printf("identify: %v\n", identifying)
	}))
	onOff := cluster.NewOnOff(cluster.WithOnOffHandler(l.setOn))
	// The level follows On/Off: the "with On/Off" commands turn the light
	// on and off, and On moves to OnLevel when it is set.
	level := cluster.NewLevelControl(cluster.WithLevelOnOff(onOff), cluster.WithLevelHandler(l.setLevel))
	scenes := cluster.NewScenes()
	scenes.AddSceneHandler(cluster.OnOffClusterID, onOff)
	scenes.AddSceneHandler(cluster.LevelControlClusterID, level)
	registers := []func() error{
		func() error { return identify.Register(ep) },
		func() error { return onOff.Register(ep) },
		func() error { return level.Register(ep) },
	}
	var color *cluster.ColorControl
	if t.hasColor {
		color = cluster.NewColorControl(append([]cluster.ColorControlOption{
			cluster.WithColorOnOff(onOff),
			cluster.WithColorHandler(l.setColor),
		}, t.color...)...)
		scenes.AddSceneHandler(cluster.ColorControlClusterID, color)
		registers = append(registers, func() error { return color.Register(ep) })
	}
	// A group's scenes go when the light leaves the group.
	groups := cluster.NewGroups(cluster.WithGroupsIdentify(identify), cluster.WithGroupsRemovedHandler(scenes.RemoveGroups))
	registers = append(registers,
		func() error { return scenes.Register(ep) },
		func() error { return groups.Register(ep) })
	for _, register := range registers {
		if err := register(); err != nil {
			return nil, err
		}
	}
	// The state the light starts with, which the store may have kept.
	l.on, l.level = onOff.On(), level.Level()
	if color != nil {
		c := color.Color()
		l.color = &c
	}

	// What the device type needs and is missing, if anything.
	problems, err := ep.Problems()
	if err != nil {
		return nil, err
	}
	for _, p := range problems {
		err = errors.Join(err, fmt.Errorf("%s: %v", t.deviceType, p))
	}
	return l, err
}

// lamp is what the light would drive its lamp to, printed at each change.
type lamp struct {
	mutex sync.Mutex
	on    bool
	level uint8
	color *cluster.Color
}

func (l *lamp) setOn(on bool) {
	l.mutex.Lock()
	l.on = on
	l.mutex.Unlock()
	l.print()
}

func (l *lamp) setLevel(level uint8) {
	l.mutex.Lock()
	l.level = level
	l.mutex.Unlock()
	l.print()
}

func (l *lamp) setColor(color cluster.Color) {
	l.mutex.Lock()
	l.color = &color
	l.mutex.Unlock()
	l.print()
}

// print prints the lamp's state, such as
// "light: ON  50% (128)  4000 K (250 mireds)".
func (l *lamp) print() {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	state := "OFF"
	if l.on {
		state = "ON "
	}
	// The level goes from 1 to 254 (Matter Application Cluster 1.6.6.1).
	line := fmt.Sprintf("light: %s %3d%% (%d)", state, int(math.Round(float64(l.level)*100/254)), l.level)
	if l.color != nil {
		line += "  " + colorText(*l.color)
	}
	fmt.Println(line)
}

// colorText tells a color in its mode (Matter Application Cluster 3.2).
func colorText(c cluster.Color) string {
	switch c.Mode {
	case cluster.ColorModeHueSaturation:
		// The hue goes around in 255 steps; the saturation to 254.
		return fmt.Sprintf("hue %d° saturation %d%%", int(math.Round(float64(c.Hue)*360/255)), int(math.Round(float64(c.Saturation)*100/254)))
	case cluster.ColorModeXY:
		// x and y are CIE 1931 coordinates in units of 1/65536.
		return fmt.Sprintf("x %.4f y %.4f", float64(c.X)/65536, float64(c.Y)/65536)
	case cluster.ColorModeTemperature:
		kelvin := 0
		if c.Mireds != 0 {
			kelvin = int(math.Round(1e6 / float64(c.Mireds)))
		}
		return fmt.Sprintf("%d K (%d mireds)", kelvin, c.Mireds)
	}
	return ""
}
