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
	"errors"
	"math"
	"sync"
	"time"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// Color Control cluster (Matter Application Cluster 3.2).
const (
	ColorControlClusterID im.ClusterID = 0x0300

	CurrentHueAttributeID                    im.AttributeID = 0x0000
	CurrentSaturationAttributeID             im.AttributeID = 0x0001
	ColorRemainingTimeAttributeID            im.AttributeID = 0x0002
	CurrentXAttributeID                      im.AttributeID = 0x0003
	CurrentYAttributeID                      im.AttributeID = 0x0004
	ColorTemperatureMiredsAttributeID        im.AttributeID = 0x0007
	ColorModeAttributeID                     im.AttributeID = 0x0008
	ColorOptionsAttributeID                  im.AttributeID = 0x000F
	EnhancedCurrentHueAttributeID            im.AttributeID = 0x4000
	EnhancedColorModeAttributeID             im.AttributeID = 0x4001
	ColorCapabilitiesAttributeID             im.AttributeID = 0x400A
	ColorTempPhysicalMinMiredsAttributeID    im.AttributeID = 0x400B
	ColorTempPhysicalMaxMiredsAttributeID    im.AttributeID = 0x400C
	StartUpColorTemperatureMiredsAttributeID im.AttributeID = 0x4010

	MoveToHueCommandID              im.CommandID = 0x00
	MoveHueCommandID                im.CommandID = 0x01
	StepHueCommandID                im.CommandID = 0x02
	MoveToSaturationCommandID       im.CommandID = 0x03
	MoveSaturationCommandID         im.CommandID = 0x04
	StepSaturationCommandID         im.CommandID = 0x05
	MoveToHueAndSaturationCommandID im.CommandID = 0x06
	MoveToColorCommandID            im.CommandID = 0x07
	MoveColorCommandID              im.CommandID = 0x08
	StepColorCommandID              im.CommandID = 0x09
	MoveToColorTemperatureCommandID im.CommandID = 0x0A
	StopMoveStepCommandID           im.CommandID = 0x47
	MoveColorTemperatureCommandID   im.CommandID = 0x4B
	StepColorTemperatureCommandID   im.CommandID = 0x4C

	// ColorControlFeatureHueSaturation, ColorControlFeatureXY and
	// ColorControlFeatureColorTemperature are the features of Color
	// Control and their ColorCapabilities bits (3.2.4, 3.2.7.18).
	ColorControlFeatureHueSaturation    uint32 = 0x01
	ColorControlFeatureXY               uint32 = 0x08
	ColorControlFeatureColorTemperature uint32 = 0x10

	// The limits of the attributes (3.2.7).
	maxHue        = 254
	maxSaturation = 254
	maxXY         = 0xFEFF

	// The default physical color temperature range, from 6500 K to
	// 2000 K, and the D65 white point (0.3127, 0.3290).
	defaultMinMireds uint16 = 153
	defaultMaxMireds uint16 = 500
	defaultMireds    uint16 = 250
	whiteX           uint16 = 20493
	whiteY           uint16 = 21561

	// 3.2.6. MoveModeEnum, StepModeEnum and DirectionEnum.
	colorMoveStop     = 0
	colorMoveUp       = 1
	colorMoveDown     = 3
	directionShortest = 0
	directionLongest  = 1
	directionUp       = 2
	directionDown     = 3
)

// The names of the attributes of the color.
const (
	colorModeName         = "ColorMode"
	enhancedColorModeName = "EnhancedColorMode"
	colorTemperatureName  = "ColorTemperatureMireds"
)

// ColorMode is how a Color Control's color is given (3.2.6.4).
type ColorMode uint8

const (
	// ColorModeHueSaturation is CurrentHue and CurrentSaturation.
	ColorModeHueSaturation ColorMode = 0
	// ColorModeXY is CurrentX and CurrentY.
	ColorModeXY ColorMode = 1
	// ColorModeTemperature is ColorTemperatureMireds.
	ColorModeTemperature ColorMode = 2
)

// Color is the color of a Color Control: the attributes of its Mode are
// the color, the others what they were when it was last in their mode.
type Color struct {
	Mode       ColorMode
	Hue        uint8
	Saturation uint8
	X, Y       uint16
	Mireds     uint16
}

// colorStep returns the color of a transition elapsed into it, and true at
// its end.
type colorStep func(from Color, elapsed time.Duration) (Color, bool)

// ColorControl is the server of the Color Control cluster of a light,
// with the ColorTemperature feature and, as options say, XY and
// HueSaturation: it keeps the color, which the commands move over their
// transition times in steps of a tenth of a second, and calls the
// application's handler at every step. It is built on a device.Cluster,
// which checks the commands and writes against the catalog; the color
// and StartUpColorTemperatureMireds are nonvolatile, and the color
// temperature starts as StartUpColorTemperatureMireds says (3.2.7.20).
//
// With an OnOff (WithColorOnOff), the commands do nothing while the light
// is off unless the Options say so (3.2.7.9). The coupling of the color
// temperature to the level (Level Control's CoupleColorTempToLevel), the
// enhanced hue and the color loop are not supported.
type ColorControl struct {
	mutex sync.Mutex
	// commit orders a transition's start after the end of the one it
	// replaces.
	commit          sync.Mutex
	cluster         *device.Cluster
	onOff           *OnOff
	features        uint32
	color           Color
	minMireds       uint16
	maxMireds       uint16
	running         bool
	remaining       uint16
	generation      uint64
	reported        time.Time
	invalidateScene func()
	onChange        func(color Color)
}

// ColorControlOption configures a ColorControl.
type ColorControlOption func(*ColorControl)

// WithColorHandler sets the function called whenever the color changes,
// with the new color: at every step of a transition.
func WithColorHandler(h func(color Color)) ColorControlOption {
	return func(c *ColorControl) {
		c.onChange = h
	}
}

// WithColorTemperatureRange sets the color temperatures the hardware
// supports, in mireds: ColorTempPhysicalMinMireds and
// ColorTempPhysicalMaxMireds.
func WithColorTemperatureRange(minMireds, maxMireds uint16) ColorControlOption {
	return func(c *ColorControl) {
		c.minMireds = min(max(minMireds, 1), maxXY)
		c.maxMireds = min(max(maxMireds, c.minMireds), maxXY)
	}
}

// WithXY adds the XY feature, which an Extended Color Light has.
func WithXY() ColorControlOption {
	return func(c *ColorControl) {
		c.features |= ColorControlFeatureXY
	}
}

// WithHueSaturation adds the HueSaturation feature.
func WithHueSaturation() ColorControlOption {
	return func(c *ColorControl) {
		c.features |= ColorControlFeatureHueSaturation
	}
}

// WithInitialColor sets the color the light starts with the first time,
// when the device's store holds none yet.
func WithInitialColor(color Color) ColorControlOption {
	return func(c *ColorControl) {
		c.color = color
	}
}

// WithColorOnOff couples the color to the light's On/Off cluster, for the
// Options' ExecuteIfOff.
func WithColorOnOff(onOff *OnOff) ColorControlOption {
	return func(c *ColorControl) {
		c.onOff = onOff
	}
}

// NewColorControl returns a Color Control cluster server.
func NewColorControl(opts ...ColorControlOption) *ColorControl {
	c := &ColorControl{
		mutex:     sync.Mutex{},
		commit:    sync.Mutex{},
		cluster:   nil,
		onOff:     nil,
		features:  ColorControlFeatureColorTemperature,
		color:     Color{Mode: ColorModeTemperature, Hue: 0, Saturation: 0, X: whiteX, Y: whiteY, Mireds: defaultMireds},
		minMireds: defaultMinMireds,
		maxMireds: defaultMaxMireds,
		running:   false,
		remaining: 0,
		reported:  time.Time{},
	}
	for _, opt := range opts {
		opt(c)
	}
	c.color = c.valid(c.color)
	return c
}

func (c *ColorControl) has(feature uint32) bool {
	return c.features&feature != 0
}

// valid returns a color within the limits, in a mode the features have.
func (c *ColorControl) valid(color Color) Color {
	color.Hue = min(color.Hue, maxHue)
	color.Saturation = min(color.Saturation, maxSaturation)
	color.X = min(color.X, maxXY)
	color.Y = min(color.Y, maxXY)
	color.Mireds = c.clampMireds(int(color.Mireds))
	switch {
	case color.Mode == ColorModeHueSaturation && c.has(ColorControlFeatureHueSaturation),
		color.Mode == ColorModeXY && c.has(ColorControlFeatureXY):
	default:
		color.Mode = ColorModeTemperature
	}
	return color
}

func (c *ColorControl) clampMireds(mireds int) uint16 {
	return uint16(min(max(mireds, int(c.minMireds)), int(c.maxMireds))) //nolint:gosec // within the range
}

// Register serves the cluster on ep. The color then has the value it
// starts with, which Color tells; the handler is not called for it.
func (c *ColorControl) Register(ep Endpoint) error {
	features := []string{"ColorTemperature"}
	if c.has(ColorControlFeatureHueSaturation) {
		features = append(features, "HueAndSaturation")
	}
	if c.has(ColorControlFeatureXY) {
		features = append(features, "XY")
	}
	dc, err := ep.AddCluster("Color Control", device.WithFeatures(features...))
	if err != nil {
		return err
	}
	c.mutex.Lock()
	c.cluster = dc
	initial := c.color
	c.mutex.Unlock()
	color, err := c.startUp(dc, initial)
	if err != nil {
		return err
	}
	c.mutex.Lock()
	c.color = color
	c.mutex.Unlock()
	values := []struct {
		name  string
		value any
	}{
		{colorModeName, uint8(color.Mode)},
		{enhancedColorModeName, uint8(color.Mode)},
		{"Options", 0},
		{"NumberOfPrimaries", nil},
		{"ColorCapabilities", c.features},
		{"ColorTempPhysicalMinMireds", c.minMireds},
		{"ColorTempPhysicalMaxMireds", c.maxMireds},
		{"CoupleColorTempToLevelMinMireds", c.minMireds},
	}
	for _, v := range values {
		if err := dc.Set(v.name, v.value); err != nil {
			return err
		}
	}
	// The values while a transition runs, reported as reportInterval
	// says.
	computed := map[string]func(Color) any{
		colorTemperatureName: func(color Color) any { return color.Mireds },
	}
	if c.has(ColorControlFeatureHueSaturation) {
		computed["CurrentHue"] = func(color Color) any { return color.Hue }
		computed["CurrentSaturation"] = func(color Color) any { return color.Saturation }
	}
	if c.has(ColorControlFeatureXY) {
		computed["CurrentX"] = func(color Color) any { return color.X }
		computed["CurrentY"] = func(color Color) any { return color.Y }
	}
	var errs []error
	for name, value := range computed {
		errs = append(errs, dc.Compute(name, func() any { return value(c.Color()) }))
	}
	errs = append(errs, dc.Compute("RemainingTime", func() any {
		c.mutex.Lock()
		defer c.mutex.Unlock()
		return c.remaining
	}))
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return c.handleCommands(dc)
}

// colorAttributes are the nonvolatile attributes of the color.
func (c *ColorControl) colorAttributes(color Color) map[string]any {
	values := map[string]any{
		colorTemperatureName:  color.Mireds,
		colorModeName:         uint8(color.Mode),
		enhancedColorModeName: uint8(color.Mode),
	}
	if c.has(ColorControlFeatureHueSaturation) {
		values["CurrentHue"] = color.Hue
		values["CurrentSaturation"] = color.Saturation
	}
	if c.has(ColorControlFeatureXY) {
		values["CurrentX"] = color.X
		values["CurrentY"] = color.Y
	}
	return values
}

// startUp returns the color the light starts with: the stored one, with
// the color temperature StartUpColorTemperatureMireds sets (3.2.7.20).
func (c *ColorControl) startUp(dc *device.Cluster, initial Color) (Color, error) {
	if err := dc.SetPersistent("StartUpColorTemperatureMireds", nil); err != nil {
		return initial, err
	}
	color := initial
	stored := map[string]any{}
	for name, v := range c.colorAttributes(initial) {
		if err := dc.SetPersistent(name, v); err != nil {
			return initial, err
		}
		stored[name], _ = dc.Get(name)
	}
	n := func(name string) uint64 {
		v, _ := stored[name].(uint64)
		return v
	}
	color.Mireds = uint16(n(colorTemperatureName)) //nolint:gosec // checked against int16u
	color.Mode = ColorMode(n(colorModeName))       //nolint:gosec // checked against the enum
	if c.has(ColorControlFeatureHueSaturation) {
		color.Hue = uint8(n("CurrentHue"))               //nolint:gosec // checked against int8u
		color.Saturation = uint8(n("CurrentSaturation")) //nolint:gosec // checked against int8u
	}
	if c.has(ColorControlFeatureXY) {
		color.X = uint16(n("CurrentX")) //nolint:gosec // checked against int16u
		color.Y = uint16(n("CurrentY")) //nolint:gosec // checked against int16u
	}
	if v, _ := dc.Get("StartUpColorTemperatureMireds"); v != nil {
		if mireds, ok := v.(uint64); ok {
			color.Mireds = uint16(mireds) //nolint:gosec // checked against int16u
			color.Mode = ColorModeTemperature
		}
	}
	return c.valid(color), nil
}

func (c *ColorControl) handleCommands(dc *device.Cluster) error {
	type command struct {
		name    string
		feature uint32
		handler func(*device.CommandRequest) im.CommandResult
	}
	// The fields are checked before the light being off is: a command
	// which could not run is INVALID_COMMAND either way (3.2.8).
	valid := map[string]func(*device.CommandRequest) bool{
		"MoveHue":              validMove("Rate"),
		"MoveSaturation":       validMove("Rate"),
		"MoveColorTemperature": validMove("Rate"),
		"StepHue":              validStep,
		"StepSaturation":       validStep,
		"StepColorTemperature": validStep,
		"StepColor": func(req *device.CommandRequest) bool {
			return intField(req, "StepX") != 0 || intField(req, "StepY") != 0
		},
	}
	commands := []command{
		{"MoveToColorTemperature", ColorControlFeatureColorTemperature, c.moveToColorTemperature},
		{"MoveColorTemperature", ColorControlFeatureColorTemperature, c.moveColorTemperature},
		{"StepColorTemperature", ColorControlFeatureColorTemperature, c.stepColorTemperature},
		{"StopMoveStep", ColorControlFeatureColorTemperature, c.stopMoveStep},
		{"MoveToColor", ColorControlFeatureXY, c.moveToColor},
		{"MoveColor", ColorControlFeatureXY, c.moveColor},
		{"StepColor", ColorControlFeatureXY, c.stepColor},
		{"MoveToHue", ColorControlFeatureHueSaturation, c.moveToHue},
		{"MoveHue", ColorControlFeatureHueSaturation, c.moveHue},
		{"StepHue", ColorControlFeatureHueSaturation, c.stepHue},
		{"MoveToSaturation", ColorControlFeatureHueSaturation, c.moveToSaturation},
		{"MoveSaturation", ColorControlFeatureHueSaturation, c.moveSaturation},
		{"StepSaturation", ColorControlFeatureHueSaturation, c.stepSaturation},
		{"MoveToHueAndSaturation", ColorControlFeatureHueSaturation, c.moveToHueAndSaturation},
	}
	var errs []error
	for _, cmd := range commands {
		if !c.has(cmd.feature) {
			continue
		}
		handler, check := cmd.handler, valid[cmd.name]
		errs = append(errs, dc.HandleCommand(cmd.name, func(req *device.CommandRequest) im.CommandResult {
			if check != nil && !check(req) {
				return im.CommandStatus(im.StatusInvalidCommand)
			}
			if !c.executes(req) {
				return im.CommandStatus(im.StatusSuccess)
			}
			return handler(req)
		}))
	}
	return errors.Join(errs...)
}

// validMove checks a move: stop, or up or down at a rate other than 0.
func validMove(rate string) func(*device.CommandRequest) bool {
	return func(req *device.CommandRequest) bool {
		switch intField(req, "MoveMode") {
		case colorMoveStop:
			return true
		case colorMoveUp, colorMoveDown:
			return intField(req, rate) != 0
		}
		return false
	}
}

// validStep checks a step: up or down by a size other than 0.
func validStep(req *device.CommandRequest) bool {
	mode := intField(req, "StepMode")
	return (mode == colorMoveUp || mode == colorMoveDown) && intField(req, "StepSize") != 0
}

// executes tells whether a command runs: always while the light is on,
// and while it is off when the Options, as the command's mask and
// override change them, have ExecuteIfOff (3.2.7.9).
func (c *ColorControl) executes(req *device.CommandRequest) bool {
	if c.onOff == nil || c.onOff.On() {
		return true
	}
	c.mutex.Lock()
	dc := c.cluster
	c.mutex.Unlock()
	v, _ := dc.Get("Options")
	options, _ := v.(uint64)
	mask, _ := uintField(req, "OptionsMask")
	override, _ := uintField(req, "OptionsOverride")
	options = options&^mask | override&mask
	return options&levelOptionExecuteIfOff != 0
}

func intField(req *device.CommandRequest, name string) int {
	switch v := req.Fields[name].(type) {
	case uint64:
		return int(v) //nolint:gosec // the fields are at most 16 bits
	case int64:
		return int(v)
	}
	return 0
}

// tenths returns a command's TransitionTime.
func tenths(req *device.CommandRequest) time.Duration {
	return time.Duration(intField(req, "TransitionTime")) * transitionTick
}

func success() im.CommandResult {
	return im.CommandStatus(im.StatusSuccess)
}

// linear returns the value between from and to at elapsed of d.
func linear(from, to int, elapsed, d time.Duration) int {
	if d <= 0 || elapsed >= d {
		return to
	}
	return from + (to-from)*int(elapsed)/int(d)
}

// rateDuration returns how long a move of distance takes at rate a
// second.
func rateDuration(distance, rate int) time.Duration {
	if rate == 0 {
		return 0
	}
	return time.Duration(abs(distance)) * time.Second / time.Duration(abs(rate))
}

// 3.2.8.21. MoveToColorTemperature.
func (c *ColorControl) moveToColorTemperature(req *device.CommandRequest) im.CommandResult {
	target := c.clampMireds(intField(req, colorTemperatureName))
	c.moveTemperature(target, tenths(req))
	return success()
}

func (c *ColorControl) moveTemperature(target uint16, d time.Duration) {
	c.start(ColorModeTemperature, d, false, func(from Color, elapsed time.Duration) (Color, bool) {
		from.Mireds = uint16(linear(int(from.Mireds), int(target), elapsed, d)) //nolint:gosec // between the two
		return from, elapsed >= d
	})
}

// temperatureLimits returns the limits a command's minimum and maximum
// set, within the physical ones; 0 is the physical limit (3.2.8.22).
func (c *ColorControl) temperatureLimits(req *device.CommandRequest) (int, int) {
	lowest, highest := int(c.minMireds), int(c.maxMireds)
	if v := intField(req, "ColorTemperatureMinimumMireds"); v != 0 {
		lowest = int(c.clampMireds(v))
	}
	if v := intField(req, "ColorTemperatureMaximumMireds"); v != 0 {
		highest = int(c.clampMireds(v))
	}
	return lowest, max(lowest, highest)
}

// 3.2.8.22. MoveColorTemperature.
func (c *ColorControl) moveColorTemperature(req *device.CommandRequest) im.CommandResult {
	mode := intField(req, "MoveMode")
	if mode == colorMoveStop {
		c.Stop()
		return success()
	}
	rate := intField(req, "Rate")
	if rate == 0 || (mode != colorMoveUp && mode != colorMoveDown) {
		return im.CommandStatus(im.StatusInvalidCommand)
	}
	lowest, highest := c.temperatureLimits(req)
	target := highest
	if mode == colorMoveDown {
		target = lowest
	}
	from := int(c.Color().Mireds)
	c.moveTemperature(uint16(min(max(target, 1), maxXY)), rateDuration(target-from, rate)) //nolint:gosec // within the range
	return success()
}

// 3.2.8.23. StepColorTemperature.
func (c *ColorControl) stepColorTemperature(req *device.CommandRequest) im.CommandResult {
	mode := intField(req, "StepMode")
	if mode != colorMoveUp && mode != colorMoveDown {
		return im.CommandStatus(im.StatusInvalidCommand)
	}
	size := intField(req, "StepSize")
	if mode == colorMoveDown {
		size = -size
	}
	lowest, highest := c.temperatureLimits(req)
	target := min(max(int(c.Color().Mireds)+size, lowest), highest)
	c.moveTemperature(uint16(target), tenths(req)) //nolint:gosec // within the range
	return success()
}

// 3.2.8.20. StopMoveStep.
func (c *ColorControl) stopMoveStep(*device.CommandRequest) im.CommandResult {
	c.Stop()
	return success()
}

// 3.2.8.11. MoveToColor.
func (c *ColorControl) moveToColor(req *device.CommandRequest) im.CommandResult {
	x := min(intField(req, "ColorX"), maxXY)
	y := min(intField(req, "ColorY"), maxXY)
	c.moveXY(x, y, tenths(req))
	return success()
}

func (c *ColorControl) moveXY(x, y int, d time.Duration) {
	c.start(ColorModeXY, d, false, func(from Color, elapsed time.Duration) (Color, bool) {
		from.X = uint16(linear(int(from.X), x, elapsed, d)) //nolint:gosec // between the two
		from.Y = uint16(linear(int(from.Y), y, elapsed, d)) //nolint:gosec // between the two
		return from, elapsed >= d
	})
}

// 3.2.8.12. MoveColor: until an axis reaches its limit.
func (c *ColorControl) moveColor(req *device.CommandRequest) im.CommandResult {
	rateX, rateY := intField(req, "RateX"), intField(req, "RateY")
	if rateX == 0 && rateY == 0 {
		c.Stop()
		return success()
	}
	from := c.Color()
	limit := func(v, rate int) time.Duration {
		switch {
		case rate > 0:
			return rateDuration(maxXY-v, rate)
		case rate < 0:
			return rateDuration(v, rate)
		}
		return time.Duration(math.MaxInt64)
	}
	dx, dy := limit(int(from.X), rateX), limit(int(from.Y), rateY)
	d := min(dx, dy)
	// The axis which reaches its limit first ends there.
	target := func(v, rate int, limited time.Duration) int {
		if limited == d {
			if rate > 0 {
				return maxXY
			}
			return 0
		}
		return min(max(v+int(int64(rate)*int64(d)/int64(time.Second)), 0), maxXY)
	}
	c.moveXY(target(int(from.X), rateX, dx), target(int(from.Y), rateY, dy), d)
	return success()
}

// 3.2.8.13. StepColor.
func (c *ColorControl) stepColor(req *device.CommandRequest) im.CommandResult {
	from := c.Color()
	x := min(max(int(from.X)+intField(req, "StepX"), 0), maxXY)
	y := min(max(int(from.Y)+intField(req, "StepY"), 0), maxXY)
	c.moveXY(x, y, tenths(req))
	return success()
}

// hueDistance returns how far a hue moves from from to to in a direction:
// the hues wrap around from 254 to 0 (3.2.8.4).
func hueDistance(from, to, direction int) int {
	const hues = maxHue + 1
	up := ((to-from)%hues + hues) % hues
	down := up - hues
	if up == 0 {
		down = 0
	}
	switch direction {
	case directionUp:
		return up
	case directionDown:
		return down
	case directionLongest:
		if up >= -down {
			return up
		}
		return down
	}
	if up <= -down {
		return up
	}
	return down
}

func wrapHue(hue int) uint8 {
	const hues = maxHue + 1
	return uint8((hue%hues + hues) % hues) //nolint:gosec // between 0 and 254
}

// 3.2.8.4. MoveToHue.
func (c *ColorControl) moveToHue(req *device.CommandRequest) im.CommandResult {
	c.moveHueTo(min(intField(req, "Hue"), maxHue), intField(req, "Direction"), -1, tenths(req))
	return success()
}

// moveHueTo moves the hue to hue in a direction, and the saturation to
// saturation, or leaves it when it is negative, over d.
func (c *ColorControl) moveHueTo(hue, direction, saturation int, d time.Duration) {
	c.start(ColorModeHueSaturation, d, false, func(from Color, elapsed time.Duration) (Color, bool) {
		distance := hueDistance(int(from.Hue), hue, direction)
		from.Hue = wrapHue(int(from.Hue) + linear(0, distance, elapsed, d))
		if saturation >= 0 {
			from.Saturation = uint8(linear(int(from.Saturation), saturation, elapsed, d)) //nolint:gosec // between the two
		}
		return from, elapsed >= d
	})
}

// moveHS moves the hue by distance and the saturation to saturation, or
// leaves it when it is negative, over d.
func (c *ColorControl) moveHS(distance, saturation int, d time.Duration) {
	c.start(ColorModeHueSaturation, d, false, func(from Color, elapsed time.Duration) (Color, bool) {
		from.Hue = wrapHue(int(from.Hue) + linear(0, distance, elapsed, d))
		if saturation >= 0 {
			from.Saturation = uint8(linear(int(from.Saturation), saturation, elapsed, d)) //nolint:gosec // between the two
		}
		return from, elapsed >= d
	})
}

// 3.2.8.5. MoveHue: on until stopped, around the hues.
func (c *ColorControl) moveHue(req *device.CommandRequest) im.CommandResult {
	mode := intField(req, "MoveMode")
	if mode == colorMoveStop {
		c.Stop()
		return success()
	}
	rate := intField(req, "Rate")
	if rate == 0 || (mode != colorMoveUp && mode != colorMoveDown) {
		return im.CommandStatus(im.StatusInvalidCommand)
	}
	if mode == colorMoveDown {
		rate = -rate
	}
	c.start(ColorModeHueSaturation, 0, true, func(from Color, elapsed time.Duration) (Color, bool) {
		from.Hue = wrapHue(int(from.Hue) + int(int64(rate)*int64(elapsed)/int64(time.Second)))
		return from, false
	})
	return success()
}

// 3.2.8.6. StepHue.
func (c *ColorControl) stepHue(req *device.CommandRequest) im.CommandResult {
	mode := intField(req, "StepMode")
	if mode != colorMoveUp && mode != colorMoveDown {
		return im.CommandStatus(im.StatusInvalidCommand)
	}
	distance := intField(req, "StepSize")
	if mode == colorMoveDown {
		distance = -distance
	}
	c.moveHS(distance, -1, tenths(req))
	return success()
}

// 3.2.8.7. MoveToSaturation.
func (c *ColorControl) moveToSaturation(req *device.CommandRequest) im.CommandResult {
	c.moveHS(0, min(intField(req, "Saturation"), maxSaturation), tenths(req))
	return success()
}

// 3.2.8.8. MoveSaturation: until it reaches its limit.
func (c *ColorControl) moveSaturation(req *device.CommandRequest) im.CommandResult {
	mode := intField(req, "MoveMode")
	if mode == colorMoveStop {
		c.Stop()
		return success()
	}
	rate := intField(req, "Rate")
	if rate == 0 || (mode != colorMoveUp && mode != colorMoveDown) {
		return im.CommandStatus(im.StatusInvalidCommand)
	}
	target := maxSaturation
	if mode == colorMoveDown {
		target = 0
	}
	c.moveHS(0, target, rateDuration(target-int(c.Color().Saturation), rate))
	return success()
}

// 3.2.8.9. StepSaturation.
func (c *ColorControl) stepSaturation(req *device.CommandRequest) im.CommandResult {
	mode := intField(req, "StepMode")
	if mode != colorMoveUp && mode != colorMoveDown {
		return im.CommandStatus(im.StatusInvalidCommand)
	}
	size := intField(req, "StepSize")
	if mode == colorMoveDown {
		size = -size
	}
	c.moveHS(0, min(max(int(c.Color().Saturation)+size, 0), maxSaturation), tenths(req))
	return success()
}

// 3.2.8.10. MoveToHueAndSaturation, the shortest way around the hues.
func (c *ColorControl) moveToHueAndSaturation(req *device.CommandRequest) im.CommandResult {
	c.moveHueTo(min(intField(req, "Hue"), maxHue), directionShortest, min(intField(req, "Saturation"), maxSaturation), tenths(req))
	return success()
}

// Color returns the color.
func (c *ColorControl) Color() Color {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.color
}

// Set sets the color at once, stopping a transition; an application calls
// it when the hardware changes by itself.
func (c *ColorControl) Set(color Color) {
	c.MoveTo(color, 0)
}

// MoveTo moves the color to color, in its mode, over d; the attributes of
// the other modes are set at once.
func (c *ColorControl) MoveTo(color Color, d time.Duration) {
	c.moveTo(color, d, false)
}

func (c *ColorControl) moveTo(color Color, d time.Duration, recall bool) {
	target := c.valid(color)
	c.startTransition(target.Mode, d, false, recall, func(from Color, elapsed time.Duration) (Color, bool) {
		next := target
		switch target.Mode {
		case ColorModeHueSaturation:
			distance := hueDistance(int(from.Hue), int(target.Hue), directionShortest)
			next.Hue = wrapHue(int(from.Hue) + linear(0, distance, elapsed, d))
			next.Saturation = uint8(linear(int(from.Saturation), int(target.Saturation), elapsed, d)) //nolint:gosec // between the two
		case ColorModeXY:
			next.X = uint16(linear(int(from.X), int(target.X), elapsed, d)) //nolint:gosec // between the two
			next.Y = uint16(linear(int(from.Y), int(target.Y), elapsed, d)) //nolint:gosec // between the two
		case ColorModeTemperature:
			next.Mireds = uint16(linear(int(from.Mireds), int(target.Mireds), elapsed, d)) //nolint:gosec // between the two
		}
		return next, elapsed >= d
	})
}

// Stop stops a transition where it is.
func (c *ColorControl) Stop() {
	c.commit.Lock()
	defer c.commit.Unlock()
	c.mutex.Lock()
	c.generation++
	running := c.running
	c.running = false
	c.remaining = 0
	c.mutex.Unlock()
	if running {
		c.store()
	}
}

// start starts a transition in a mode over d, or on until it ends by
// itself when endless, which replaces the one running. A scene's recall
// leaves the scene valid.
func (c *ColorControl) start(mode ColorMode, d time.Duration, endless bool, step colorStep) {
	c.startTransition(mode, d, endless, false, step)
}

func (c *ColorControl) startTransition(mode ColorMode, d time.Duration, endless, recall bool, step colorStep) {
	c.commit.Lock()
	c.mutex.Lock()
	c.generation++
	generation := c.generation
	from := c.color
	immediate := !endless && d < transitionTick
	c.running = !immediate
	c.remaining = 0
	if !immediate && !endless {
		c.remaining = remainingTime(d)
	}
	c.reported = time.Time{}
	modeChanged := c.color.Mode != mode
	from.Mode = mode
	c.mutex.Unlock()
	// The mode is published in the order of the transitions; the color,
	// with its mode, at the first step.
	if modeChanged {
		c.setMode(mode)
	}
	c.commit.Unlock()
	if immediate {
		next, _ := step(from, d)
		c.stepTo(generation, next, recall)
		c.end(generation)
		return
	}
	c.report(true)
	go c.run(generation, from, d, endless, recall, step)
}

func (c *ColorControl) run(generation uint64, from Color, d time.Duration, endless, recall bool, step colorStep) {
	began := time.Now()
	ticker := time.NewTicker(transitionTick)
	defer ticker.Stop()
	for range ticker.C {
		elapsed := time.Since(began)
		if !endless {
			elapsed = min(elapsed, d)
		}
		next, done := step(from, elapsed)
		c.mutex.Lock()
		if c.generation != generation {
			c.mutex.Unlock()
			return
		}
		if !endless {
			c.remaining = remainingTime(d - elapsed)
		}
		c.mutex.Unlock()
		c.stepTo(generation, next, recall)
		if done {
			c.end(generation)
			return
		}
		c.report(false)
	}
}

// stepTo sets the color of a transition still running, and tells the
// application.
func (c *ColorControl) stepTo(generation uint64, color Color, recall bool) {
	c.mutex.Lock()
	if c.generation != generation || c.color == color {
		c.mutex.Unlock()
		return
	}
	c.color = color
	handler := c.onChange
	invalidate := c.invalidateScene
	c.mutex.Unlock()
	if handler != nil {
		handler(color)
	}
	if invalidate != nil && !recall {
		invalidate()
	}
}

// end ends a transition unless another replaced it.
func (c *ColorControl) end(generation uint64) {
	c.commit.Lock()
	defer c.commit.Unlock()
	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		return
	}
	c.running = false
	c.remaining = 0
	c.mutex.Unlock()
	c.store()
}

// store stores and reports the color, and reports RemainingTime.
func (c *ColorControl) store() {
	c.mutex.Lock()
	dc := c.cluster
	color := c.color
	c.mutex.Unlock()
	if dc == nil {
		return
	}
	for name, v := range c.colorAttributes(color) {
		if err := dc.Set(name, v); err != nil {
			log.Warnf("cluster: Color Control %s: %v", name, err)
		}
	}
	_ = dc.Changed("RemainingTime")
}

func (c *ColorControl) setMode(mode ColorMode) {
	c.mutex.Lock()
	dc := c.cluster
	c.mutex.Unlock()
	if dc == nil {
		return
	}
	for _, name := range []string{colorModeName, enhancedColorModeName} {
		if err := dc.Set(name, uint8(mode)); err != nil {
			log.Warnf("cluster: Color Control %s: %v", name, err)
		}
	}
}

// report reports the color while it changes, at most once every
// reportInterval, and RemainingTime when a transition starts.
func (c *ColorControl) report(start bool) {
	c.mutex.Lock()
	dc := c.cluster
	mode := c.color.Mode
	due := time.Since(c.reported) >= reportInterval
	if due {
		c.reported = time.Now()
	}
	c.mutex.Unlock()
	if dc == nil {
		return
	}
	if due {
		names := map[ColorMode][]string{
			ColorModeHueSaturation: {"CurrentHue", "CurrentSaturation"},
			ColorModeXY:            {"CurrentX", "CurrentY"},
			ColorModeTemperature:   {colorTemperatureName},
		}
		for _, name := range names[mode] {
			_ = dc.Changed(name)
		}
	}
	if start {
		_ = dc.Changed("RemainingTime")
	}
}

// SceneValues returns the attributes of the color a scene stores (3.2.9):
// CurrentX and CurrentY, EnhancedCurrentHue and CurrentSaturation, as the
// features have them, ColorTemperatureMireds and EnhancedColorMode.
func (c *ColorControl) SceneValues() []SceneAttributeValue {
	color := c.Color()
	var values []SceneAttributeValue
	if c.has(ColorControlFeatureXY) {
		values = append(values,
			SceneAttributeValue{Attribute: CurrentXAttributeID, Value: uint64(color.X), Signed: false, Bits: 16},
			SceneAttributeValue{Attribute: CurrentYAttributeID, Value: uint64(color.Y), Signed: false, Bits: 16})
	}
	if c.has(ColorControlFeatureHueSaturation) {
		values = append(values,
			SceneAttributeValue{Attribute: EnhancedCurrentHueAttributeID, Value: uint64(color.Hue) << 8, Signed: false, Bits: 16},
			SceneAttributeValue{Attribute: CurrentSaturationAttributeID, Value: uint64(color.Saturation), Signed: false, Bits: 8})
	}
	return append(values,
		SceneAttributeValue{Attribute: ColorTemperatureMiredsAttributeID, Value: uint64(color.Mireds), Signed: false, Bits: 16},
		SceneAttributeValue{Attribute: EnhancedColorModeAttributeID, Value: uint64(color.Mode), Signed: false, Bits: 8})
}

// RecallScene moves the color to the one a scene stores, in its mode,
// over transition; the attributes of the other modes are set at once.
func (c *ColorControl) RecallScene(values []SceneAttributeValue, d time.Duration) {
	color := c.Color()
	for _, v := range values {
		switch v.Attribute {
		case CurrentXAttributeID:
			color.X = uint16(min(v.Value, maxXY))
		case CurrentYAttributeID:
			color.Y = uint16(min(v.Value, maxXY))
		case EnhancedCurrentHueAttributeID:
			color.Hue = uint8(min(v.Value>>8, maxHue))
		case CurrentSaturationAttributeID:
			color.Saturation = uint8(min(v.Value, maxSaturation))
		case ColorTemperatureMiredsAttributeID:
			color.Mireds = uint16(min(v.Value, maxXY))
		case EnhancedColorModeAttributeID:
			// 3: Enhanced hue and saturation, kept as hue and saturation.
			mode := min(v.Value, uint64(ColorModeTemperature))
			if v.Value == 3 {
				mode = uint64(ColorModeHueSaturation)
			}
			color.Mode = ColorMode(mode) //nolint:gosec // at most 2
		}
	}
	c.moveTo(color, d, true)
}

func (c *ColorControl) setSceneInvalidator(invalidate func()) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.invalidateScene = invalidate
}
