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
	"encoding/binary"
	"math"
)

// The calibration and the conversions of the Sense HAT's sensors, from
// their datasheets: the ST HTS221 (humidity and temperature), the ST
// LPS25H (pressure) and the ams TCS34725 or TCS3400 (color, Sense HAT v2).

// hts221Calibration is the calibration an HTS221 holds in its registers
// 0x30 to 0x3F (HTS221 datasheet, 7.12; TN1218).
type hts221Calibration struct {
	h0RH, h1RH   float64 // humidity points, % rH
	t0Deg, t1Deg float64 // temperature points, °C
	h0Out, h1Out int16
	t0Out, t1Out int16
}

// hts221CalibrationReg is the first register of the HTS221's calibration.
const hts221CalibrationReg = 0x30

// parseHTS221Calibration parses the 16 bytes of the registers 0x30 to
// 0x3F.
func parseHTS221Calibration(b []byte) hts221Calibration {
	at := func(reg int) byte { return b[reg-hts221CalibrationReg] }
	le := func(reg int) int16 { //nolint:gosec // two's complement
		return int16(binary.LittleEndian.Uint16(b[reg-hts221CalibrationReg:]))
	}
	msb := at(0x35)
	return hts221Calibration{
		h0RH:  float64(at(0x30)) / 2,
		h1RH:  float64(at(0x31)) / 2,
		t0Deg: float64(int(msb&0x03)<<8|int(at(0x32))) / 8,
		t1Deg: float64(int(msb&0x0C)<<6|int(at(0x33))) / 8,
		h0Out: le(0x36),
		h1Out: le(0x3A),
		t0Out: le(0x3C),
		t1Out: le(0x3E),
	}
}

// interpolate maps raw between the points (x0, y0) and (x1, y1).
func interpolate(raw, x0, x1 int16, y0, y1 float64) float64 {
	if x1 == x0 {
		return y0
	}
	return y0 + float64(int(raw)-int(x0))*(y1-y0)/float64(int(x1)-int(x0))
}

// celsius converts a TEMP_OUT reading.
func (c hts221Calibration) celsius(raw int16) float64 {
	return interpolate(raw, c.t0Out, c.t1Out, c.t0Deg, c.t1Deg)
}

// humidity converts a HUMIDITY_OUT reading, between 0 and 100 %.
func (c hts221Calibration) humidity(raw int16) float64 {
	return min(max(interpolate(raw, c.h0Out, c.h1Out, c.h0RH, c.h1RH), 0), 100)
}

// lps25hHPa converts the 24-bit PRESS_OUT reading: 4096 LSB/hPa (LPS25H
// datasheet, 4.1).
func lps25hHPa(xl, l, h byte) float64 {
	raw := int32(uint32(h)<<24|uint32(l)<<16|uint32(xl)<<8) >> 8 //nolint:gosec // sign extension
	return float64(raw) / 4096
}

// rgbcLux estimates the illuminance from the color sensor's channels, as
// ams' DN40 does for the TCS34725: the infrared, which every channel
// sees, is taken out, and the counts per lux follow the integration time
// and the gain. It is an estimate: the coefficients are those of the
// TCS34725 under open air, not calibrated for the Sense HAT.
func rgbcLux(r, g, b, c uint16, integrationMs, gain float64) float64 {
	const (
		rCoef = 0.136
		gCoef = 1.0
		bCoef = -0.444
		df    = 310 // device factor
	)
	ir := (float64(r) + float64(g) + float64(b) - float64(c)) / 2
	y := rCoef*(float64(r)-ir) + gCoef*(float64(g)-ir) + bCoef*(float64(b)-ir)
	cpl := integrationMs * gain / df
	if cpl <= 0 || y <= 0 {
		return 0
	}
	return y / cpl
}

// The Matter values of the readings (Matter Application Cluster 2.3,
// 2.4, 2.6, 2.2).

// temperatureValue is Temperature Measurement's MeasuredValue, in
// 0.01 °C.
func temperatureValue(celsius float64) int64 {
	return int64(math.Round(min(max(celsius, -273.15), 327.67) * 100))
}

// humidityValue is Relative Humidity Measurement's MeasuredValue, in
// 0.01 %.
func humidityValue(percent float64) int64 {
	return int64(math.Round(min(max(percent, 0), 100) * 100))
}

// pressureValue is Pressure Measurement's MeasuredValue, in kPa * 10,
// which is hPa.
func pressureValue(hPa float64) int64 {
	return int64(math.Round(min(max(hPa, -32767), 32767)))
}

// illuminanceValue is Illuminance Measurement's MeasuredValue:
// 10000 * log10(lux) + 1, 0 for too little light to measure, at most
// 0xFFFE.
func illuminanceValue(lux float64) int64 {
	if lux < 1 {
		return 0
	}
	return int64(min(math.Round(10000*math.Log10(lux)+1), 0xFFFE))
}
