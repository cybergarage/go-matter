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

	"github.com/cybergarage/go-matter/matter/device/cluster"
)

// rgb returns the color of a Color Control in sRGB, each channel 0 to 1,
// at full brightness.
func rgb(c cluster.Color) (float64, float64, float64) {
	switch c.Mode {
	case cluster.ColorModeHueSaturation:
		// The hue goes around in 255 steps, the saturation to 254
		// (Matter Application Cluster 3.2.7.1, 3.2.7.2).
		return hsv(float64(c.Hue)*360/255, float64(c.Saturation)/254, 1)
	case cluster.ColorModeXY:
		// CIE 1931 x and y in units of 1/65536 (3.2.7.4, 3.2.7.5).
		return xyToRGB(float64(c.X)/65536, float64(c.Y)/65536)
	default:
		if c.Mireds == 0 {
			return 1, 1, 1
		}
		return kelvinToRGB(1e6 / float64(c.Mireds))
	}
}

// hsv converts a hue in degrees, a saturation and a value to RGB.
func hsv(h, s, v float64) (float64, float64, float64) {
	c := v * s
	x := c * (1 - math.Abs(math.Mod(h/60, 2)-1))
	m := v - c
	var r, g, b float64
	switch {
	case h < 60:
		r, g, b = c, x, 0
	case h < 120:
		r, g, b = x, c, 0
	case h < 180:
		r, g, b = 0, c, x
	case h < 240:
		r, g, b = 0, x, c
	case h < 300:
		r, g, b = x, 0, c
	default:
		r, g, b = c, 0, x
	}
	return r + m, g + m, b + m
}

// xyToRGB converts CIE 1931 chromaticity to sRGB at full brightness:
// xyY with Y = 1 to XYZ to linear sRGB (IEC 61966-2-1), scaled so that the
// brightest channel is 1, then gamma-encoded.
func xyToRGB(x, y float64) (float64, float64, float64) {
	if y <= 0 {
		return 0, 0, 0
	}
	X := x / y
	Z := (1 - x - y) / y
	r := 3.2406*X - 1.5372 - 0.4986*Z
	g := -0.9689*X + 1.8758 + 0.0415*Z
	b := 0.0557*X - 0.2040 + 1.0570*Z
	r, g, b = max(r, 0), max(g, 0), max(b, 0)
	if m := max(r, g, b); m > 0 {
		r, g, b = r/m, g/m, b/m
	}
	return gamma(r), gamma(g), gamma(b)
}

// gamma encodes a linear sRGB channel.
func gamma(v float64) float64 {
	if v <= 0.0031308 {
		return 12.92 * v
	}
	return 1.055*math.Pow(v, 1/2.4) - 0.055
}

// kelvinToRGB approximates the color of a black body, after Tanner
// Helland's fit, for 1000 K to 40000 K.
func kelvinToRGB(kelvin float64) (float64, float64, float64) {
	t := min(max(kelvin, 1000), 40000) / 100
	var r, g, b float64
	if t <= 66 {
		r = 255
		g = 99.4708025861*math.Log(t) - 161.1195681661
	} else {
		r = 329.698727446 * math.Pow(t-60, -0.1332047592)
		g = 288.1221695283 * math.Pow(t-60, -0.0755148492)
	}
	switch {
	case t >= 66:
		b = 255
	case t <= 19:
		b = 0
	default:
		b = 138.5177312231*math.Log(t-10) - 305.0447927307
	}
	clamp := func(v float64) float64 { return min(max(v, 0), 255) / 255 }
	return clamp(r), clamp(g), clamp(b)
}

// rgb565 packs a color as the Sense HAT's LED frame buffer holds it.
func rgb565(r, g, b uint8) uint16 {
	return uint16(r>>3)<<11 | uint16(g>>2)<<5 | uint16(b>>3)
}
