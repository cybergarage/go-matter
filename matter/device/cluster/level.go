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
	"sync"
	"time"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// Level Control cluster (Matter Application Cluster 1.6).
const (
	LevelControlClusterID im.ClusterID = 0x0008

	CurrentLevelAttributeID        im.AttributeID = 0x0000
	RemainingTimeAttributeID       im.AttributeID = 0x0001
	MinLevelAttributeID            im.AttributeID = 0x0002
	MaxLevelAttributeID            im.AttributeID = 0x0003
	OptionsAttributeID             im.AttributeID = 0x000F
	OnOffTransitionTimeAttributeID im.AttributeID = 0x0010
	OnLevelAttributeID             im.AttributeID = 0x0011
	OnTransitionTimeAttributeID    im.AttributeID = 0x0012
	OffTransitionTimeAttributeID   im.AttributeID = 0x0013
	DefaultMoveRateAttributeID     im.AttributeID = 0x0014
	StartUpCurrentLevelAttributeID im.AttributeID = 0x4000

	MoveToLevelCommandID          im.CommandID = 0x00
	MoveCommandID                 im.CommandID = 0x01
	StepCommandID                 im.CommandID = 0x02
	StopCommandID                 im.CommandID = 0x03
	MoveToLevelWithOnOffCommandID im.CommandID = 0x04
	MoveWithOnOffCommandID        im.CommandID = 0x05
	StepWithOnOffCommandID        im.CommandID = 0x06
	StopWithOnOffCommandID        im.CommandID = 0x07

	// LevelControlFeatureOnOff and LevelControlFeatureLighting are the
	// features a light's Level Control has (1.6.4).
	LevelControlFeatureOnOff    uint32 = 0x01
	LevelControlFeatureLighting uint32 = 0x02

	// 1.6.5.1. OptionsBitmap.
	levelOptionExecuteIfOff uint64 = 0x01

	// The levels of the Lighting feature (1.6.6.3, 1.6.6.4).
	lightingMinLevel uint8 = 1
	maxLevel         uint8 = 254

	moveModeDown = 1
	stepModeDown = 1
)

// transitionTick is the resolution of the transitions: the times are in
// tenths of a second (1.6.6.2).
const transitionTick = 100 * time.Millisecond

// reportInterval is how often CurrentLevel is reported while it changes:
// it has the Q quality, reported at most once a second, at the start and
// at the end of a transition (Matter Core 7.7.10).
const reportInterval = time.Second

// LevelControl is the server of the Level Control cluster of a light, with
// the OnOff and Lighting features: it keeps CurrentLevel, which the
// commands move over their transition times in steps of a tenth of a
// second, and calls the application's handler at every step so it can
// drive the hardware. It is built on a device.Cluster, which checks the
// commands and writes against the catalog; CurrentLevel and
// StartUpCurrentLevel are nonvolatile, and CurrentLevel starts as
// StartUpCurrentLevel says (1.6.6.15).
//
// With an OnOff (WithLevelOnOff), the commands do nothing while the light
// is off unless the Options say so, the "with On/Off" commands turn it on
// and off, and On moves to OnLevel when set (1.6.4.1). Off leaves
// CurrentLevel as it is: the dimming to off and the level restored on On
// are the hardware's.
type LevelControl struct {
	mutex sync.Mutex
	// commit orders a transition's start after the end of the one it
	// replaces, so the end of a replaced one changes nothing.
	commit          sync.Mutex
	cluster         *device.Cluster
	onOff           *OnOff
	level           uint8
	minLevel        uint8
	maxLevel        uint8
	remaining       uint16
	generation      uint64
	reported        time.Time
	invalidateScene func()
	onChange        func(level uint8)
}

// LevelControlOption configures a LevelControl.
type LevelControlOption func(*LevelControl)

// WithLevelHandler sets the function called whenever the level changes,
// with its new value: at every step of a transition.
func WithLevelHandler(h func(level uint8)) LevelControlOption {
	return func(c *LevelControl) {
		c.onChange = h
	}
}

// WithInitialLevel sets the level the light starts with the first time,
// when the device's store holds none yet; the maximum otherwise.
func WithInitialLevel(level uint8) LevelControlOption {
	return func(c *LevelControl) {
		c.level = level
	}
}

// WithLevelRange sets MinLevel and MaxLevel, the lowest and the highest
// levels the hardware supports, between 1 and 254, which the commands
// reach.
func WithLevelRange(lowest, highest uint8) LevelControlOption {
	return func(c *LevelControl) {
		c.minLevel = min(max(lowest, lightingMinLevel), maxLevel)
		c.maxLevel = min(max(highest, c.minLevel), maxLevel)
	}
}

// WithLevelOnOff couples the level to the light's On/Off cluster
// (1.6.4.1).
func WithLevelOnOff(onOff *OnOff) LevelControlOption {
	return func(c *LevelControl) {
		c.onOff = onOff
	}
}

// NewLevelControl returns a Level Control cluster server.
func NewLevelControl(opts ...LevelControlOption) *LevelControl {
	c := &LevelControl{
		mutex:           sync.Mutex{},
		commit:          sync.Mutex{},
		cluster:         nil,
		onOff:           nil,
		level:           maxLevel,
		minLevel:        lightingMinLevel,
		maxLevel:        maxLevel,
		remaining:       0,
		generation:      0,
		reported:        time.Time{},
		invalidateScene: nil,
		onChange:        nil,
	}
	for _, opt := range opts {
		opt(c)
	}
	c.level = c.clamp(c.level)
	return c
}

// Register serves the cluster on ep. CurrentLevel then has the value it
// starts with, which Level tells; the handler is not called for it.
func (c *LevelControl) Register(ep Endpoint) error {
	// MinLevel too, which the SDK 1.6.1's XML disallows with Lighting but
	// its lighting-app serves and the certification tests read.
	dc, err := ep.AddCluster("Level Control", device.WithFeatures("OnOff", "Lighting"), device.WithAllowed("MinLevel"))
	if err != nil {
		return err
	}
	c.mutex.Lock()
	c.cluster = dc
	initial := c.level
	c.mutex.Unlock()
	if err := dc.SetPersistent("StartUpCurrentLevel", nil); err != nil {
		return err
	}
	if err := dc.SetPersistent("CurrentLevel", initial); err != nil {
		return err
	}
	level := c.startUpLevel(dc)
	c.mutex.Lock()
	c.level = level
	c.mutex.Unlock()
	for _, v := range []struct {
		name  string
		value any
	}{
		{"CurrentLevel", level},
		{"MinLevel", c.minLevel},
		{"MaxLevel", c.maxLevel},
		{"Options", 0},
		{"OnOffTransitionTime", 0},
		{"OnLevel", nil},
		{"OnTransitionTime", nil},
		{"OffTransitionTime", nil},
		{"DefaultMoveRate", nil},
	} {
		if err := dc.Set(v.name, v.value); err != nil {
			return err
		}
	}
	// The values while a transition runs, reported as reportInterval
	// says.
	if err := errors.Join(
		dc.Compute("CurrentLevel", func() any { return c.Level() }),
		dc.Compute("RemainingTime", func() any {
			c.mutex.Lock()
			defer c.mutex.Unlock()
			return c.remaining
		}),
	); err != nil {
		return err
	}
	if c.onOff != nil {
		c.onOff.addListener(c.onOffChanged)
	}
	return c.handleCommands(dc)
}

// startUpLevel returns the level the light starts with: the stored one,
// as StartUpCurrentLevel changes it (1.6.6.15).
func (c *LevelControl) startUpLevel(dc *device.Cluster) uint8 {
	previous, _ := dc.Get("CurrentLevel")
	level := c.level
	if n, ok := previous.(uint64); ok {
		level = uint8(n) //nolint:gosec // checked against int8u
	}
	switch startUp, _ := dc.Get("StartUpCurrentLevel"); n := startUp.(type) {
	case uint64:
		if n == 0 {
			return c.minLevel
		}
		level = uint8(n) //nolint:gosec // checked against int8u
	}
	return c.clamp(level)
}

func (c *LevelControl) clamp(level uint8) uint8 {
	return min(max(level, c.minLevel), c.maxLevel)
}

func (c *LevelControl) handleCommands(dc *device.Cluster) error {
	return errors.Join(
		dc.HandleCommand("MoveToLevel", func(req *device.CommandRequest) im.CommandResult { return c.moveToLevel(req, false) }),
		dc.HandleCommand("MoveToLevelWithOnOff", func(req *device.CommandRequest) im.CommandResult { return c.moveToLevel(req, true) }),
		dc.HandleCommand("Move", func(req *device.CommandRequest) im.CommandResult { return c.move(req, false) }),
		dc.HandleCommand("MoveWithOnOff", func(req *device.CommandRequest) im.CommandResult { return c.move(req, true) }),
		dc.HandleCommand("Step", func(req *device.CommandRequest) im.CommandResult { return c.step(req, false) }),
		dc.HandleCommand("StepWithOnOff", func(req *device.CommandRequest) im.CommandResult { return c.step(req, true) }),
		dc.HandleCommand("Stop", func(req *device.CommandRequest) im.CommandResult { return c.stop(req, false) }),
		dc.HandleCommand("StopWithOnOff", func(req *device.CommandRequest) im.CommandResult { return c.stop(req, true) }),
	)
}

func uintField(req *device.CommandRequest, name string) (uint64, bool) {
	v, ok := req.Fields[name].(uint64)
	return v, ok
}

// executes tells whether a command without On/Off runs: always while the
// light is on, and while it is off when the Options, as the command's
// mask and override change them, have ExecuteIfOff (1.6.6.9).
func (c *LevelControl) executes(req *device.CommandRequest, withOnOff bool) bool {
	if withOnOff || c.onOff == nil || c.onOff.On() {
		return true
	}
	options := c.attribute("Options")
	mask, _ := uintField(req, "OptionsMask")
	override, _ := uintField(req, "OptionsOverride")
	options = options&^mask | override&mask
	return options&levelOptionExecuteIfOff != 0
}

// attribute returns an unsigned attribute, or 0 when it is null.
func (c *LevelControl) attribute(name string) uint64 {
	c.mutex.Lock()
	dc := c.cluster
	c.mutex.Unlock()
	if dc == nil {
		return 0
	}
	v, _ := dc.Get(name)
	n, _ := v.(uint64)
	return n
}

// nullableAttribute returns an unsigned attribute, and false when it is
// null.
func (c *LevelControl) nullableAttribute(name string) (uint64, bool) {
	c.mutex.Lock()
	dc := c.cluster
	c.mutex.Unlock()
	if dc == nil {
		return 0, false
	}
	v, _ := dc.Get(name)
	n, ok := v.(uint64)
	return n, ok
}

// transitionTime returns a command's TransitionTime, or OnOffTransitionTime
// when it is null (1.6.7.1.2).
func (c *LevelControl) transitionTime(req *device.CommandRequest) time.Duration {
	tenths, ok := uintField(req, "TransitionTime")
	if !ok {
		tenths = c.attribute("OnOffTransitionTime")
	}
	return time.Duration(tenths) * transitionTick
}

// 1.6.7.1. MoveToLevel.
func (c *LevelControl) moveToLevel(req *device.CommandRequest, withOnOff bool) im.CommandResult {
	if !c.executes(req, withOnOff) {
		return im.CommandStatus(im.StatusSuccess)
	}
	level, _ := uintField(req, "Level")
	target := c.clamp(uint8(level)) //nolint:gosec // checked against int8u
	// To a level above the lowest, the light turns on (1.6.4.1.1).
	c.moveTo(transition{target: target, duration: c.transitionTime(req), on: withOnOff && target > c.minLevel, off: withOnOff, recall: false})
	return im.CommandStatus(im.StatusSuccess)
}

// 1.6.7.2. Move.
func (c *LevelControl) move(req *device.CommandRequest, withOnOff bool) im.CommandResult {
	rate, ok := uintField(req, "Rate")
	if !ok {
		rate, ok = c.nullableAttribute("DefaultMoveRate")
	}
	if ok && rate == 0 {
		return im.CommandStatus(im.StatusInvalidCommand)
	}
	if !c.executes(req, withOnOff) {
		return im.CommandStatus(im.StatusSuccess)
	}
	mode, _ := uintField(req, "MoveMode")
	target := c.maxLevel
	if mode == moveModeDown {
		target = c.minLevel
	}
	// Without a rate, as fast as possible.
	var d time.Duration
	if ok {
		distance := int(target) - int(c.Level())
		d = time.Duration(abs(distance)) * time.Second / time.Duration(rate)
	}
	up := mode != moveModeDown
	c.moveTo(transition{target: target, duration: d, on: withOnOff && up, off: withOnOff, recall: false})
	return im.CommandStatus(im.StatusSuccess)
}

// 1.6.7.3. Step.
func (c *LevelControl) step(req *device.CommandRequest, withOnOff bool) im.CommandResult {
	if !c.executes(req, withOnOff) {
		return im.CommandStatus(im.StatusSuccess)
	}
	mode, _ := uintField(req, "StepMode")
	size, _ := uintField(req, "StepSize")
	level := int(c.Level())
	up := mode != stepModeDown
	if up {
		level += int(size)
	} else {
		level -= int(size)
	}
	target := uint8(min(max(level, int(c.minLevel)), int(c.maxLevel))) //nolint:gosec // between 1 and 254
	c.moveTo(transition{target: target, duration: c.transitionTime(req), on: withOnOff && up, off: withOnOff, recall: false})
	return im.CommandStatus(im.StatusSuccess)
}

// 1.6.7.4. Stop.
func (c *LevelControl) stop(req *device.CommandRequest, withOnOff bool) im.CommandResult {
	if !c.executes(req, withOnOff) {
		return im.CommandStatus(im.StatusSuccess)
	}
	c.Stop()
	return im.CommandStatus(im.StatusSuccess)
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// Level returns CurrentLevel.
func (c *LevelControl) Level() uint8 {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.level
}

// Set sets CurrentLevel at once, stopping a transition; an application
// calls it when the hardware changes by itself.
func (c *LevelControl) Set(level uint8) {
	c.MoveTo(level, 0)
}

// MoveTo moves CurrentLevel to level over d, as MoveToLevel does.
func (c *LevelControl) MoveTo(level uint8, d time.Duration) {
	c.moveTo(transition{target: level, duration: d})
}

// Stop stops a transition where it is.
func (c *LevelControl) Stop() {
	c.commit.Lock()
	defer c.commit.Unlock()
	c.mutex.Lock()
	c.generation++
	running := c.remaining != 0
	c.remaining = 0
	c.mutex.Unlock()
	if running {
		c.store()
	}
}

// transition is a move of CurrentLevel.
type transition struct {
	target   uint8
	duration time.Duration
	// on turns the light on before the move, and off turns it off when
	// the move ends at the lowest level: a command with On/Off (1.6.4.1.1).
	on, off bool
	// recall is a scene's recall, which leaves the scene valid.
	recall bool
}

// remainingTime returns RemainingTime for d, in tenths of a second.
func remainingTime(d time.Duration) uint16 {
	return uint16(min((d+transitionTick-1)/transitionTick, 0xFFFE)) //nolint:gosec // bounded
}

// moveTo starts a transition, which replaces the one running.
func (c *LevelControl) moveTo(t transition) {
	t.target = c.clamp(t.target)
	c.commit.Lock()
	c.mutex.Lock()
	c.generation++
	generation := c.generation
	start := c.level
	immediate := t.duration < transitionTick || start == t.target
	if immediate {
		c.remaining = 0
	} else {
		c.remaining = remainingTime(t.duration)
		c.reported = time.Time{}
	}
	c.mutex.Unlock()
	c.commit.Unlock()
	// Outside the commit lock, which the On/Off cluster's telling may
	// need, but only while this transition is the current one.
	if t.on {
		c.setOnOff(true, generation)
	}
	if immediate {
		c.stepTo(generation, t.target, t.recall)
		c.end(generation, t)
		return
	}
	c.report(true)
	go c.run(generation, start, t)
}

// run steps a transition every tick until it ends or another replaces
// it.
func (c *LevelControl) run(generation uint64, start uint8, t transition) {
	began := time.Now()
	ticker := time.NewTicker(transitionTick)
	defer ticker.Stop()
	for range ticker.C {
		elapsed := min(time.Since(began), t.duration)
		level := int(start) + (int(t.target)-int(start))*int(elapsed)/int(t.duration)
		c.mutex.Lock()
		if c.generation != generation {
			c.mutex.Unlock()
			return
		}
		c.remaining = remainingTime(t.duration - elapsed)
		c.mutex.Unlock()
		c.stepTo(generation, uint8(level), t.recall) //nolint:gosec // between start and target
		if elapsed == t.duration {
			c.end(generation, t)
			return
		}
		c.report(false)
	}
}

// stepTo sets the level of a transition still running, and tells the
// application.
func (c *LevelControl) stepTo(generation uint64, level uint8, recall bool) {
	c.mutex.Lock()
	if c.generation != generation || c.level == level {
		c.mutex.Unlock()
		return
	}
	c.level = level
	handler := c.onChange
	invalidate := c.invalidateScene
	c.mutex.Unlock()
	if handler != nil {
		handler(level)
	}
	if invalidate != nil && !recall {
		invalidate()
	}
}

// end ends a transition unless another replaced it: it stores and reports
// the level, and turns the light off for a command with On/Off which
// reached the lowest level. A transition started meanwhile waits for it.
func (c *LevelControl) end(generation uint64, t transition) {
	c.commit.Lock()
	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		c.commit.Unlock()
		return
	}
	c.remaining = 0
	off := t.off && c.level == c.minLevel
	c.mutex.Unlock()
	c.store()
	c.commit.Unlock()
	// Outside the commit lock, as moveTo turns it on; a transition started
	// meanwhile keeps the light as it set it.
	if off {
		c.setOnOff(false, generation)
	}
}

// store stores and reports CurrentLevel, and reports RemainingTime.
func (c *LevelControl) store() {
	c.mutex.Lock()
	dc := c.cluster
	level := c.level
	c.mutex.Unlock()
	if dc == nil {
		return
	}
	// Set stores it, and reports it as the computed value is.
	if err := dc.Set("CurrentLevel", level); err != nil {
		log.Warnf("cluster: Level Control CurrentLevel: %v", err)
	}
	_ = dc.Changed("RemainingTime")
}

// report reports CurrentLevel while it changes, at most once every
// reportInterval, and RemainingTime when a transition starts.
func (c *LevelControl) report(start bool) {
	c.mutex.Lock()
	dc := c.cluster
	due := time.Since(c.reported) >= reportInterval
	if due {
		c.reported = time.Now()
	}
	c.mutex.Unlock()
	if dc == nil {
		return
	}
	if due {
		_ = dc.Changed("CurrentLevel")
	}
	if start {
		_ = dc.Changed("RemainingTime")
	}
}

// setOnOff turns the light on or off for a command with On/Off, if the
// transition of generation is still the current one when the On/Off
// cluster changes.
func (c *LevelControl) setOnOff(on bool, generation uint64) {
	if c.onOff == nil {
		return
	}
	// The change is this cluster's: it does not move to OnLevel.
	c.onOff.setFrom(c, on, func() bool {
		c.mutex.Lock()
		defer c.mutex.Unlock()
		return c.generation == generation
	})
}

// onOffChanged moves to OnLevel, when set, over OnTransitionTime or
// OnOffTransitionTime when the light turns on other than by a command of
// this cluster (1.6.6.11).
func (c *LevelControl) onOffChanged(on bool, origin any) {
	if !on || origin == c {
		return
	}
	level, ok := c.nullableAttribute("OnLevel")
	if !ok {
		return
	}
	tenths, ok := c.nullableAttribute("OnTransitionTime")
	if !ok {
		tenths = c.attribute("OnOffTransitionTime")
	}
	c.moveTo(transition{target: uint8(level), duration: time.Duration(tenths) * transitionTick}) //nolint:gosec // checked against int8u
}

// SceneValues returns CurrentLevel, which a scene stores.
func (c *LevelControl) SceneValues() []SceneAttributeValue {
	return []SceneAttributeValue{{Attribute: CurrentLevelAttributeID, Value: uint64(c.Level()), Signed: false, Bits: 8}}
}

// RecallScene moves CurrentLevel to the level a scene stores over
// transition.
func (c *LevelControl) RecallScene(values []SceneAttributeValue, d time.Duration) {
	for _, v := range values {
		if v.Attribute == CurrentLevelAttributeID && v.Value <= uint64(maxLevel) {
			c.moveTo(transition{target: uint8(v.Value), duration: d, recall: true})
		}
	}
}

func (c *LevelControl) setSceneInvalidator(invalidate func()) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.invalidateScene = invalidate
}
