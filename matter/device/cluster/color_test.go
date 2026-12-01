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

package cluster

import (
	"sync"
	"testing"
	"time"

	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/store"
)

type colorLight struct {
	onOff *OnOff
	color *ColorControl
	ep    *fakeEndpoint
	mutex sync.Mutex
	steps int
}

func newColorLight(t *testing.T, attributes store.AttributeStore, opts ...ColorControlOption) *colorLight {
	t.Helper()
	l := &colorLight{}
	l.ep = newFakeEndpoint()
	if attributes != nil {
		l.ep.attributes = attributes
	}
	l.onOff = NewOnOff(WithInitialOnOff(true))
	if err := l.onOff.Register(l.ep); err != nil {
		t.Fatal(err)
	}
	opts = append([]ColorControlOption{WithColorOnOff(l.onOff), WithColorHandler(func(Color) {
		l.mutex.Lock()
		defer l.mutex.Unlock()
		l.steps++
	})}, opts...)
	l.color = NewColorControl(opts...)
	if err := l.color.Register(l.ep); err != nil {
		t.Fatal(err)
	}
	l.ep.takeChanged()
	return l
}

// signedFields are the context tags of the signed fields of the Color
// Control commands, by command.
var signedFields = map[im.CommandID]map[uint8]bool{
	MoveColorCommandID: {0: true, 1: true},
	StepColorCommandID: {0: true, 1: true},
}

// invokeColor calls a Color Control command with fields by context tag.
func (l *colorLight) invokeColor(t *testing.T, cmd im.CommandID, fields map[uint8]int) im.Status {
	t.Helper()
	r := l.ep.invokeWith(t, ColorControlClusterID, cmd, func(enc tlv.Encoder) {
		for tag, v := range fields {
			var err error
			if signedFields[cmd][tag] {
				err = enc.PutSigned(tlv.NewContextTag(tag), int64(v))
			} else {
				err = enc.PutUnsigned(tlv.NewContextTag(tag), uint64(v))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	return r.Status
}

func (l *colorLight) waitFor(t *testing.T, what string, done func(Color) bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !done(l.color.Color()) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if color := l.color.Color(); !done(color) {
		t.Fatalf("%s: color %+v", what, color)
	}
}

func TestColorControlTemperature(t *testing.T) {
	l := newColorLight(t, nil, WithColorTemperatureRange(150, 450))
	ep := l.ep
	for _, tc := range []struct {
		attribute im.AttributeID
		want      uint64
	}{
		{featureMapAttributeID, uint64(ColorControlFeatureColorTemperature)},
		{ColorCapabilitiesAttributeID, uint64(ColorControlFeatureColorTemperature)},
		{ColorModeAttributeID, uint64(ColorModeTemperature)},
		{ColorTemperatureMiredsAttributeID, 250},
		{ColorTempPhysicalMinMiredsAttributeID, 150},
		{ColorTempPhysicalMaxMiredsAttributeID, 450},
		{ColorRemainingTimeAttributeID, 0},
	} {
		if v := unsignedOf(ep.read(t, ColorControlClusterID, tc.attribute)); v != tc.want {
			t.Fatalf("attribute 0x%04X = %d, want %d", tc.attribute, v, tc.want)
		}
	}

	// At once, within the physical range.
	if s := l.invokeColor(t, MoveToColorTemperatureCommandID, map[uint8]int{0: 500, 1: 0, 2: 0, 3: 0}); s != im.StatusSuccess {
		t.Fatalf("MoveToColorTemperature: status %#x", uint8(s))
	}
	if v := unsignedOf(ep.read(t, ColorControlClusterID, ColorTemperatureMiredsAttributeID)); v != 450 {
		t.Fatalf("ColorTemperatureMireds = %d, want the maximum 450", v)
	}
	// Over half a second.
	l.invokeColor(t, MoveToColorTemperatureCommandID, map[uint8]int{0: 200, 1: 5, 2: 0, 3: 0})
	if v := unsignedOf(ep.read(t, ColorControlClusterID, ColorRemainingTimeAttributeID)); v == 0 || 5 < v {
		t.Fatalf("RemainingTime = %d, want 1 to 5", v)
	}
	l.waitFor(t, "MoveToColorTemperature 200", func(c Color) bool { return c.Mireds == 200 })
	// Step within the command's limits.
	l.invokeColor(t, StepColorTemperatureCommandID, map[uint8]int{0: colorMoveDown, 1: 100, 2: 0, 3: 180, 4: 0, 5: 0, 6: 0})
	if c := l.color.Color(); c.Mireds != 180 {
		t.Fatalf("StepColorTemperature down 100 to at least 180: %d", c.Mireds)
	}
	// Move up until stopped.
	if s := l.invokeColor(t, MoveColorTemperatureCommandID, map[uint8]int{0: colorMoveUp, 1: 0, 2: 0, 3: 0, 4: 0, 5: 0}); s != im.StatusInvalidCommand {
		t.Fatalf("MoveColorTemperature rate 0: status %#x, want INVALID_COMMAND", uint8(s))
	}
	l.invokeColor(t, MoveColorTemperatureCommandID, map[uint8]int{0: colorMoveUp, 1: 100, 2: 0, 3: 0, 4: 0, 5: 0})
	time.Sleep(350 * time.Millisecond)
	l.invokeColor(t, StopMoveStepCommandID, map[uint8]int{0: 0, 1: 0})
	stopped := l.color.Color().Mireds
	if stopped <= 180 || 450 <= stopped {
		t.Fatalf("MoveColorTemperature up then StopMoveStep: %d", stopped)
	}
	time.Sleep(250 * time.Millisecond)
	if l.color.Color().Mireds != stopped {
		t.Fatal("the color temperature moves after StopMoveStep")
	}

	// A step of 0 is INVALID_COMMAND, even while the light is off.
	l.onOff.Set(false)
	for _, step := range []struct {
		cmd    im.CommandID
		fields map[uint8]int
	}{
		{StepColorTemperatureCommandID, map[uint8]int{0: colorMoveUp, 1: 0, 2: 0, 3: 0, 4: 0, 5: 0, 6: 0}},
	} {
		if s := l.invokeColor(t, step.cmd, step.fields); s != im.StatusInvalidCommand {
			t.Fatalf("command 0x%02X with a step of 0: status %#x, want INVALID_COMMAND", step.cmd, uint8(s))
		}
	}

	// Off, a command does nothing unless ExecuteIfOff.
	l.invokeColor(t, MoveToColorTemperatureCommandID, map[uint8]int{0: 300, 1: 0, 2: 0, 3: 0})
	if l.color.Color().Mireds != stopped {
		t.Fatal("MoveToColorTemperature changed a light which is off")
	}
	l.invokeColor(t, MoveToColorTemperatureCommandID, map[uint8]int{0: 300, 1: 0, 2: 1, 3: 1})
	if l.color.Color().Mireds != 300 {
		t.Fatal("MoveToColorTemperature with ExecuteIfOff did nothing")
	}
}

func TestColorControlXYAndHue(t *testing.T) {
	l := newColorLight(t, nil, WithXY(), WithHueSaturation())
	ep := l.ep
	if v := unsignedOf(ep.read(t, ColorControlClusterID, ColorCapabilitiesAttributeID)); v != 0x19 {
		t.Fatalf("ColorCapabilities = %#x, want HS, XY and CT", v)
	}
	ep.takeChanged()
	l.invokeColor(t, MoveToColorCommandID, map[uint8]int{0: 30000, 1: 20000, 2: 0, 3: 0, 4: 0})
	if c := l.color.Color(); c.Mode != ColorModeXY || c.X != 30000 || c.Y != 20000 {
		t.Fatalf("MoveToColor: %+v", c)
	}
	if v := unsignedOf(ep.read(t, ColorControlClusterID, EnhancedColorModeAttributeID)); v != uint64(ColorModeXY) {
		t.Fatalf("EnhancedColorMode = %d, want XY", v)
	}
	if s := l.invokeColor(t, StepColorCommandID, map[uint8]int{0: -1000, 1: 500, 2: 0, 3: 0, 4: 0}); s != im.StatusSuccess {
		t.Fatalf("StepColor: status %#x", uint8(s))
	}
	if c := l.color.Color(); c.X != 29000 || c.Y != 20500 {
		t.Fatalf("StepColor: %+v", c)
	}
	// MoveColor goes until an axis reaches its limit: x at 0.
	l.invokeColor(t, MoveColorCommandID, map[uint8]int{0: -30000, 1: 1000, 2: 0, 3: 0})
	l.waitFor(t, "MoveColor to x 0", func(c Color) bool { return c.X == 0 && c.Y > 20500 })

	for cmd, fields := range map[im.CommandID]map[uint8]int{
		StepColorCommandID:      {0: 0, 1: 0, 2: 0, 3: 0, 4: 0},
		StepHueCommandID:        {0: colorMoveDown, 1: 0, 2: 0, 3: 0, 4: 0},
		StepSaturationCommandID: {0: colorMoveDown, 1: 0, 2: 0, 3: 0, 4: 0},
		MoveSaturationCommandID: {0: colorMoveUp, 1: 0, 2: 0, 3: 0},
	} {
		if s := l.invokeColor(t, cmd, fields); s != im.StatusInvalidCommand {
			t.Fatalf("command 0x%02X with a step or rate of 0: status %#x, want INVALID_COMMAND", cmd, uint8(s))
		}
	}

	// The hue goes around: up from 250 to 5 is 10 steps.
	l.invokeColor(t, MoveToHueAndSaturationCommandID, map[uint8]int{0: 250, 1: 100, 2: 0, 3: 0, 4: 0})
	if c := l.color.Color(); c.Mode != ColorModeHueSaturation || c.Hue != 250 || c.Saturation != 100 {
		t.Fatalf("MoveToHueAndSaturation: %+v", c)
	}
	l.invokeColor(t, MoveToHueCommandID, map[uint8]int{0: 5, 1: directionUp, 2: 5, 3: 0, 4: 0})
	l.waitFor(t, "MoveToHue up to 5", func(c Color) bool { return c.Hue == 5 })
	l.invokeColor(t, StepSaturationCommandID, map[uint8]int{0: colorMoveDown, 1: 200, 2: 0, 3: 0, 4: 0})
	if c := l.color.Color(); c.Saturation != 0 {
		t.Fatalf("StepSaturation down 200 from 100: %d", c.Saturation)
	}
	// MoveHue goes on until stopped.
	l.invokeColor(t, MoveHueCommandID, map[uint8]int{0: colorMoveUp, 1: 100, 2: 0, 3: 0})
	time.Sleep(300 * time.Millisecond)
	l.invokeColor(t, MoveHueCommandID, map[uint8]int{0: colorMoveStop, 1: 0, 2: 0, 3: 0})
	stopped := l.color.Color().Hue
	if stopped == 5 {
		t.Fatal("MoveHue did not move")
	}
	time.Sleep(250 * time.Millisecond)
	if l.color.Color().Hue != stopped {
		t.Fatal("the hue moves after MoveHue stop")
	}
	if v := unsignedOf(ep.read(t, ColorControlClusterID, CurrentHueAttributeID)); v != uint64(stopped) {
		t.Fatalf("CurrentHue = %d, want %d", v, stopped)
	}
}

func TestHueDistance(t *testing.T) {
	for _, tc := range []struct {
		from, to, direction, want int
	}{
		{250, 5, directionShortest, 10},
		{250, 5, directionLongest, -245},
		{250, 5, directionDown, -245},
		{5, 250, directionShortest, -10},
		{5, 250, directionUp, 245},
		{10, 10, directionUp, 0},
	} {
		if got := hueDistance(tc.from, tc.to, tc.direction); got != tc.want {
			t.Errorf("hueDistance(%d, %d, %d) = %d, want %d", tc.from, tc.to, tc.direction, got, tc.want)
		}
	}
}

func TestColorControlStartUpAndScenes(t *testing.T) {
	attributes := store.NewMemDeviceStore().(store.AttributeStore)
	l := newColorLight(t, attributes, WithXY())
	l.color.Set(Color{Mode: ColorModeXY, X: 10000, Y: 12000, Mireds: 250})
	if l = newColorLight(t, attributes, WithXY()); l.color.Color() != (Color{Mode: ColorModeXY, X: 10000, Y: 12000, Mireds: 250}) {
		t.Fatalf("restarts with %+v", l.color.Color())
	}
	if s := l.ep.write(t, ColorControlClusterID, StartUpColorTemperatureMiredsAttributeID, func(enc tlv.Encoder, tag tlv.Tag) { enc.PutUnsigned2(tag, 370) }); s != im.StatusSuccess {
		t.Fatalf("write StartUpColorTemperatureMireds: status %#x", uint8(s))
	}
	if l = newColorLight(t, attributes, WithXY()); l.color.Color().Mode != ColorModeTemperature || l.color.Color().Mireds != 370 {
		t.Fatalf("StartUpColorTemperatureMireds 370 restarts with %+v", l.color.Color())
	}

	scenes := NewScenes()
	scenes.AddSceneHandler(ColorControlClusterID, l.color)
	if err := scenes.Register(l.ep); err != nil {
		t.Fatal(err)
	}
	l.color.Set(Color{Mode: ColorModeXY, X: 20000, Y: 21000, Mireds: 250})
	if s := responseStatus(t, l.ep.invoke(t, ScenesManagementClusterID, StoreSceneCommandID, map[uint8]uint64{0: 0, 1: 4})); s != im.StatusSuccess {
		t.Fatalf("StoreScene: status %#x", uint8(s))
	}
	l.color.Set(Color{Mode: ColorModeTemperature, X: 20000, Y: 21000, Mireds: 200})
	l.ep.invoke(t, ScenesManagementClusterID, RecallSceneCommandID, map[uint8]uint64{0: 0, 1: 4, 2: 300})
	// The color temperature, of another mode, is recalled too.
	l.color.Set(Color{Mode: ColorModeXY, X: 1000, Y: 2000, Mireds: 200})
	l.ep.invoke(t, ScenesManagementClusterID, RecallSceneCommandID, map[uint8]uint64{0: 0, 1: 4, 2: 300})
	l.waitFor(t, "the recalled scene", func(c Color) bool { return c.Mode == ColorModeXY && c.X == 20000 && c.Y == 21000 && c.Mireds == 250 })
	if valid, _ := sceneInfo(t, l.ep)[3].Bool(); !valid {
		t.Fatal("the scene recalled over a transition is not valid")
	}
}

// TestColorControlModeChange switches to a mode whose values are already
// the target's, which is still a change of the color.
func TestColorControlModeChange(t *testing.T) {
	l := newColorLight(t, nil, WithXY(), WithColorTemperatureRange(153, 500))
	l.color.Set(Color{Mode: ColorModeXY, X: 100, Y: 200, Mireds: 300})
	l.mutex.Lock()
	l.steps = 0
	l.mutex.Unlock()
	l.invokeColor(t, MoveToColorTemperatureCommandID, map[uint8]int{0: 300, 1: 0, 2: 0, 3: 0})
	if c := l.color.Color(); c.Mode != ColorModeTemperature {
		t.Fatalf("MoveToColorTemperature to the same temperature: mode %d", c.Mode)
	}
	l.mutex.Lock()
	steps := l.steps
	l.mutex.Unlock()
	if steps != 1 {
		t.Fatalf("the handler was told %d times of the change of mode, want once", steps)
	}
	// A command's minimum above the physical maximum stays within it.
	l.invokeColor(t, MoveColorTemperatureCommandID, map[uint8]int{0: colorMoveUp, 1: 1000, 2: 600, 3: 0, 4: 0, 5: 0})
	l.waitFor(t, "MoveColorTemperature with a minimum of 600", func(c Color) bool { return c.Mireds == 500 })
}
