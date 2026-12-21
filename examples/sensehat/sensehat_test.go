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
	"math"
	"sync"
	"testing"

	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/device/cluster"
	"github.com/cybergarage/go-matter/matter/types"
)

func near(a, b, tolerance float64) bool {
	return math.Abs(a-b) <= tolerance
}

func TestHTS221Calibration(t *testing.T) {
	// H0 32 %, H1 64 %, T0 20 °C, T1 25 °C, at outputs 0 and 1000, 0 and
	// 500; T0 and T1 above 255/8 °C need the MSBs of 0x35.
	b := make([]byte, 16)
	b[0x00], b[0x01], b[0x02], b[0x03] = 64, 128, 160, 200
	b[0x0A], b[0x0B] = 0xE8, 0x03 // H1_T0_OUT 1000
	b[0x0E], b[0x0F] = 0xF4, 0x01 // T1_OUT 500
	c := parseHTS221Calibration(b)
	if got := c.celsius(250); !near(got, 22.5, 1e-9) {
		t.Errorf("celsius(250) = %v, want 22.5", got)
	}
	if got := c.humidity(500); !near(got, 48, 1e-9) {
		t.Errorf("humidity(500) = %v, want 48", got)
	}
	if got := c.humidity(5000); got != 100 {
		t.Errorf("humidity(5000) = %v, want 100 at most", got)
	}
	b[0x05], b[0x02] = 0x04, 0x10 // T1.msb 1: T1 = (256+200)/8 = 57 °C
	if got := parseHTS221Calibration(b).t1Deg; got != 57 {
		t.Errorf("T1 with its MSB = %v, want 57", got)
	}
}

func TestLPS25HPressure(t *testing.T) {
	// 1013.25 hPa is 4150272, 0x3F5400.
	if got := lps25hHPa(0x00, 0x54, 0x3F); !near(got, 1013.25, 1e-9) {
		t.Errorf("lps25hHPa = %v, want 1013.25", got)
	}
	// The 24 bits are two's complement.
	if got := lps25hHPa(0x00, 0xF0, 0xFF); got >= 0 {
		t.Errorf("lps25hHPa of a negative reading = %v", got)
	}
}

func TestMatterValues(t *testing.T) {
	for _, tc := range []struct {
		name      string
		got, want int64
	}{
		{"temperature 21.456 °C", temperatureValue(21.456), 2146},
		{"humidity 120 %", humidityValue(120), 10000},
		{"pressure 1013.25 hPa", pressureValue(1013.25), 1013},
		{"illuminance 0.5 lx", illuminanceValue(0.5), 0},
		{"illuminance 1 lx", illuminanceValue(1), 1},
		{"illuminance 10 lx", illuminanceValue(10), 10001},
		{"illuminance 1e9 lx", illuminanceValue(1e9), 0xFFFE},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, tc.got, tc.want)
		}
	}
	if lux := rgbcLux(400, 600, 300, 1200, 153.6, 4); lux <= 0 {
		t.Errorf("rgbcLux of an indoor reading = %v", lux)
	}
}

func TestColors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		color   cluster.Color
		r, g, b float64
	}{
		{"hue 0, saturation 254", cluster.Color{Mode: cluster.ColorModeHueSaturation, Hue: 0, Saturation: 254}, 1, 0, 0},
		{"hue 170 (240°), saturation 254", cluster.Color{Mode: cluster.ColorModeHueSaturation, Hue: 170, Saturation: 254}, 0, 0, 1},
		{"x y of D65", cluster.Color{Mode: cluster.ColorModeXY, X: 20493, Y: 21561}, 1, 1, 1},
		{"6500 K", cluster.Color{Mode: cluster.ColorModeTemperature, Mireds: 154}, 1, 1, 1},
	} {
		r, g, b := rgb(tc.color)
		if !near(r, tc.r, 0.05) || !near(g, tc.g, 0.05) || !near(b, tc.b, 0.05) {
			t.Errorf("%s: %.3f %.3f %.3f, want %.0f %.0f %.0f", tc.name, r, g, b, tc.r, tc.g, tc.b)
		}
	}
	// 2700 K is warm: more red than blue.
	if r, _, b := rgb(cluster.Color{Mode: cluster.ColorModeTemperature, Mireds: 370}); r <= b {
		t.Errorf("2700 K: red %.2f, blue %.2f", r, b)
	}
	if got := rgb565(0xFF, 0x80, 0x08); got != 0xFC01 {
		t.Errorf("rgb565 = %#04x, want 0xfc01", got)
	}
}

// recordingHAT is the simulated HAT, keeping the LEDs' colors.
type recordingHAT struct {
	*simHAT
	mutex sync.Mutex
	fills [][3]uint8
}

func (h *recordingHAT) Fill(r, g, b uint8) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	h.fills = append(h.fills, [3]uint8{r, g, b})
	return nil
}

// TestNodeWithSimulatedHAT builds the node on the simulated HAT: every
// endpoint conforms to its device type, the readings reach the
// measurements, and the joystick's events are emitted.
func TestNodeWithSimulatedHAT(t *testing.T) {
	h := &recordingHAT{simHAT: newSimHAT(), mutex: sync.Mutex{}, fills: nil}
	dev, err := device.New(device.WithPasscode(types.Passcode(20202021)), device.WithDiscriminator(3841))
	if err != nil {
		t.Fatal(err)
	}
	if err := addLight(dev, h); err != nil {
		t.Fatal(err)
	}
	sens, next, err := addSensors(dev, h, lightEndpoint+1, -1)
	if err != nil {
		t.Fatal(err)
	}
	if next != lightEndpoint+5 {
		t.Fatalf("the switches begin at endpoint %d, want %d", next, lightEndpoint+5)
	}
	buttons, err := addButtons(dev, next)
	if err != nil {
		t.Fatal(err)
	}
	// The light starts off: the LEDs are dark.
	if len(h.fills) == 0 || h.fills[len(h.fills)-1] != [3]uint8{} {
		t.Fatalf("the LEDs at start: %v", h.fills)
	}

	sens.read()
	for _, c := range []*device.Cluster{sens.temperature, sens.humidity, sens.pressure, sens.illuminance} {
		v, err := c.Get("MeasuredValue")
		if err != nil || v == nil {
			t.Errorf("MeasuredValue of cluster %v: %v, %v", c, v, err)
		}
	}
	if v, _ := sens.pressure.Get("MeasuredValue"); v.(int64) < 1000 || 1030 < v.(int64) {
		t.Errorf("pressure %v hPa", v)
	}

	b := buttons[keyPress]
	b.press()
	if v, _ := b.c.Get("CurrentPosition"); v != uint64(1) {
		t.Errorf("CurrentPosition pressed = %v, want 1", v)
	}
	b.release()
	if v, _ := b.c.Get("CurrentPosition"); v != uint64(0) {
		t.Errorf("CurrentPosition released = %v, want 0", v)
	}
}
