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
	"bytes"
	"errors"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// On/Off cluster (Matter Application Cluster 1.5).
const (
	OnOffClusterID im.ClusterID = 0x0006

	OnOffAttributeID              im.AttributeID = 0x0000
	GlobalSceneControlAttributeID im.AttributeID = 0x4000
	OnTimeAttributeID             im.AttributeID = 0x4001
	OffWaitTimeAttributeID        im.AttributeID = 0x4002
	StartUpOnOffAttributeID       im.AttributeID = 0x4003

	OffCommandID                     im.CommandID = 0x00
	OnCommandID                      im.CommandID = 0x01
	ToggleCommandID                  im.CommandID = 0x02
	OffWithEffectCommandID           im.CommandID = 0x40
	OnWithRecallGlobalSceneCommandID im.CommandID = 0x41
	OnWithTimedOffCommandID          im.CommandID = 0x42

	// OnOffFeatureLighting is the Lighting feature (LT) an On/Off Light
	// requires (1.5.4).
	OnOffFeatureLighting uint32 = 0x01

	featureMapAttributeID      im.AttributeID = 0xFFFC
	clusterRevisionAttributeID im.AttributeID = 0xFFFD
	onWithTimedOffAcceptOnlyOn                = 0x01
	startUpOnOffToggle                        = 0x02
)

// OnOff is the server of the On/Off cluster with the Lighting feature: it
// keeps the OnOff attribute, which the On, Off and Toggle commands and
// their Lighting variants change, and calls the application's handler on
// every change so it can drive the hardware. It is built on a
// device.Cluster, which checks the commands and writes against the
// catalog; StartUpOnOff and OnOff are nonvolatile, and OnOff starts as
// StartUpOnOff says (1.5.6.6).
type OnOff struct {
	mutex   sync.Mutex
	cluster *device.Cluster
	on      bool
	// onTime and offWaitTime count down in tenths of a second while the
	// light is on with a timed off, and off waiting (1.5.6.3).
	onTime       uint16
	offWaitTime  uint16
	timerRunning bool
	// timedOn is a timed on of OnWithTimedOff, which ends when OnTime is
	// 0.
	timedOn       bool
	timesReported time.Time
	// reported are OnTime and OffWaitTime as last reported.
	reported        [2]uint16
	invalidateScene func()
	onChange        func(on bool)
	// told is OnOff as last told, and origin the coupled cluster which
	// made its last change, if one did. tellMutex orders the telling;
	// teller is the goroutine telling, whose own updates, from a handler,
	// are told after the handler returns.
	told      bool
	origin    any
	tellMutex sync.Mutex
	teller    atomic.Int64
	// listeners are the clusters coupled to OnOff, such as Level Control.
	listeners []onOffListener
}

// OnOffOption configures an OnOff.
type OnOffOption func(*OnOff)

// WithOnOffHandler sets the function called whenever OnOff changes, with
// its new value.
func WithOnOffHandler(h func(on bool)) OnOffOption {
	return func(c *OnOff) {
		c.onChange = h
	}
}

// WithInitialOnOff sets the value OnOff starts with the first time, when
// the device's store holds none yet.
func WithInitialOnOff(on bool) OnOffOption {
	return func(c *OnOff) {
		c.on = on
	}
}

// NewOnOff returns an On/Off cluster server, off unless an option says
// otherwise.
func NewOnOff(opts ...OnOffOption) *OnOff {
	c := &OnOff{
		mutex:           sync.Mutex{},
		cluster:         nil,
		on:              false,
		onTime:          0,
		offWaitTime:     0,
		timerRunning:    false,
		timedOn:         false,
		timesReported:   time.Time{},
		reported:        [2]uint16{},
		invalidateScene: nil,
		onChange:        nil,
		told:            false,
		origin:          nil,
		tellMutex:       sync.Mutex{},
		teller:          atomic.Int64{},
		listeners:       nil,
	}
	for _, opt := range opts {
		opt(c)
	}
	c.told = c.on
	return c
}

// Register serves the cluster on ep. OnOff then has the value it starts
// with, which On tells; the handler is not called for it.
func (c *OnOff) Register(ep Endpoint) error {
	dc, err := ep.AddCluster("On/Off", device.WithFeatures("Lighting"))
	if err != nil {
		return err
	}
	c.mutex.Lock()
	c.cluster = dc
	initial := c.on
	c.mutex.Unlock()
	if err := dc.SetPersistent("StartUpOnOff", nil); err != nil {
		return err
	}
	if err := dc.SetPersistent("OnOff", initial); err != nil {
		return err
	}
	on := startUpOnOff(dc)
	c.mutex.Lock()
	c.on = on
	c.told = on
	c.mutex.Unlock()
	for name, v := range map[string]any{"OnOff": on, "GlobalSceneControl": true} {
		if err := dc.Set(name, v); err != nil {
			return err
		}
	}
	// OnTime and OffWaitTime count down once OnWithTimedOff starts the
	// timed on; a write sets where from.
	times := map[string]*uint16{"OnTime": &c.onTime, "OffWaitTime": &c.offWaitTime}
	for name, field := range times {
		if err := dc.Compute(name, func() any {
			c.mutex.Lock()
			defer c.mutex.Unlock()
			return *field
		}); err != nil {
			return err
		}
		if err := dc.HandleWrite(name, func(_ *im.AttributeWriteRequest, v any) im.Status {
			n, _ := v.(uint64)
			c.mutex.Lock()
			*field = uint16(n) //nolint:gosec // checked against int16u
			c.mutex.Unlock()
			return im.StatusSuccess
		}); err != nil {
			return err
		}
	}
	return c.handleCommands(dc)
}

// startUpOnOff returns the value OnOff starts with: the stored one, as
// StartUpOnOff changes it (1.5.6.6).
func startUpOnOff(dc *device.Cluster) bool {
	previous, _ := dc.Get("OnOff")
	on, _ := previous.(bool)
	startUp, _ := dc.Get("StartUpOnOff")
	switch startUp {
	case uint64(0):
		return false
	case uint64(1):
		return true
	case uint64(startUpOnOffToggle):
		return !on
	}
	return on
}

func (c *OnOff) handleCommands(dc *device.Cluster) error {
	status := func(h func()) device.ClusterCommandHandler {
		return func(*device.CommandRequest) im.CommandResult {
			h()
			return im.CommandStatus(im.StatusSuccess)
		}
	}
	return errors.Join(
		dc.HandleCommand("Off", status(func() { c.Set(false) })),
		dc.HandleCommand("On", status(func() { c.Set(true) })),
		dc.HandleCommand("Toggle", status(c.Toggle)),
		// The effect itself is the hardware's; the cluster turns off and
		// keeps the global scene control (1.5.7.4).
		dc.HandleCommand("OffWithEffect", status(func() {
			c.setAttribute("GlobalSceneControl", false)
			c.Set(false)
		})),
		dc.HandleCommand("OnWithRecallGlobalScene", status(func() {
			c.setAttribute("GlobalSceneControl", true)
			c.Set(true)
		})),
		dc.HandleCommand("OnWithTimedOff", c.onWithTimedOff),
	)
}

// setAttribute sets an attribute of the cluster, which reports it if it
// changed.
func (c *OnOff) setAttribute(name string, v any) {
	c.mutex.Lock()
	dc := c.cluster
	c.mutex.Unlock()
	if dc == nil {
		return
	}
	if old, err := dc.Get(name); err == nil && old == v {
		return
	}
	if err := dc.Set(name, v); err != nil {
		log.Warnf("cluster: On/Off %s: %v", name, err)
	}
}

// onWithTimedOff turns on for OnTime tenths of a second, then off; off
// waiting, it only shortens the wait (1.5.7.6).
func (c *OnOff) onWithTimedOff(req *device.CommandRequest) im.CommandResult {
	control, _ := req.Fields["OnOffControl"].(uint64)
	onTime, _ := req.Fields["OnTime"].(uint64)
	offWaitTime, _ := req.Fields["OffWaitTime"].(uint64)
	accepted := true
	c.update(func(on bool) bool {
		if control&onWithTimedOffAcceptOnlyOn != 0 && !on {
			accepted = false
			return on
		}
		if !on && c.offWaitTime > 0 {
			c.offWaitTime = min(c.offWaitTime, uint16(offWaitTime)) //nolint:gosec // checked against int16u
			return on
		}
		c.onTime = max(c.onTime, uint16(onTime)) //nolint:gosec // checked against int16u
		c.offWaitTime = uint16(offWaitTime)      //nolint:gosec // checked against int16u
		c.timedOn = c.onTime < 0xFFFF && c.offWaitTime < 0xFFFF
		return true
	})
	if accepted {
		c.reportTimes(true)
		c.startTimer()
	}
	return im.CommandStatus(im.StatusSuccess)
}

// countsDownLocked tells whether the timer has something to do: a timed
// on, which ends when OnTime is 0, or a wait off; 0xFFFF does not count
// down (1.5.6.3).
func (c *OnOff) countsDownLocked() bool {
	if c.on {
		return c.timedOn && c.onTime < 0xFFFF
	}
	return 0 < c.offWaitTime && c.offWaitTime < 0xFFFF
}

// tickLocked counts down one tenth of a second, and returns whether the
// light is on after: a timed on whose OnTime is 0, written so or counted
// down, ends.
func (c *OnOff) tickLocked(on bool) bool {
	switch {
	case !c.countsDownLocked():
	case on:
		if c.onTime > 0 {
			c.onTime--
		}
		if c.onTime == 0 {
			c.offWaitTime = 0
			c.timedOn = false
			return false
		}
	default:
		c.offWaitTime--
	}
	return on
}

// startTimer counts OnTime or OffWaitTime down every tenth of a second
// while one of them does, from an OnWithTimedOff on, as the SDK does: an
// Off then leaves OffWaitTime counting. The light turns off when OnTime
// reaches 0, in the same step as the count, so that a command between
// them is not undone.
func (c *OnOff) startTimer() {
	c.mutex.Lock()
	if c.timerRunning || !c.countsDownLocked() {
		c.mutex.Unlock()
		return
	}
	c.timerRunning = true
	c.mutex.Unlock()
	go func() {
		ticker := time.NewTicker(transitionTick)
		defer ticker.Stop()
		for range ticker.C {
			running := false
			c.update(func(on bool) bool {
				on = c.tickLocked(on)
				running = c.countsDownLocked()
				c.timerRunning = running
				return on
			})
			c.reportTimes(!running)
			if !running {
				return
			}
		}
	}()
}

// reportTimes reports OnTime and OffWaitTime which changed, at once, or
// at most every second while they count down.
func (c *OnOff) reportTimes(now bool) {
	c.mutex.Lock()
	dc := c.cluster
	due := now || time.Since(c.timesReported) >= reportInterval
	current := [2]uint16{c.onTime, c.offWaitTime}
	previous := c.reported
	if due {
		c.timesReported = time.Now()
		c.reported = current
	}
	c.mutex.Unlock()
	if dc == nil || !due {
		return
	}
	for i, name := range []string{"OnTime", "OffWaitTime"} {
		if current[i] != previous[i] {
			_ = dc.Changed(name)
		}
	}
}

// On returns the OnOff attribute.
func (c *OnOff) On() bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.on
}

// Set changes the OnOff attribute, as the On and Off commands do; an
// application calls it when the hardware changes by itself, such as by a
// wall switch. Off ends a timed on, leaving OffWaitTime to count down;
// On, when not timed, ends the wait (1.5.7.1, 1.5.7.2).
func (c *OnOff) Set(on bool) {
	c.setFrom(nil, on, nil)
}

// setFrom is Set by a coupled cluster, origin, which its listener then
// knows as the origin of the change, when still, if given, holds then,
// under the lock.
func (c *OnOff) setFrom(origin any, on bool, still func() bool) {
	c.updateFrom(origin, func(current bool) bool {
		if still != nil && !still() {
			return current
		}
		return c.switchLocked(on)
	})
	c.reportTimes(true)
}

// Toggle inverts the OnOff attribute, as On or Off does.
func (c *OnOff) Toggle() {
	c.update(func(on bool) bool { return c.switchLocked(!on) })
	c.reportTimes(true)
}

// switchLocked applies On or Off to the timer's attributes, and returns
// on.
func (c *OnOff) switchLocked(on bool) bool {
	if on && c.onTime == 0 {
		c.offWaitTime = 0
	}
	if !on {
		c.onTime = 0
		c.timedOn = false
	}
	return on
}

// update sets OnOff to next of its value, which next computes, with the
// timer's attributes, under the lock; then it tells the application, the
// scenes, the subscriptions and the coupled clusters if OnOff changed.
//
// Telling is serialized: one update tells at a time, the value OnOff has
// then, so the hardware and the served attribute follow OnOff in its
// order and end as it is even when updates run at once; an update whose
// value another already told returns. An update returns once its change
// is told, as a scene's recall needs, except when a handler of the
// telling makes it: that update returns at once, and the telling goes on
// with it after the handler, so a handler may call Set.
func (c *OnOff) update(next func(on bool) bool) {
	c.updateFrom(nil, next)
}

// onOffListener is told the changes of OnOff, and the coupled cluster
// which made the change, if one did.
type onOffListener func(on bool, origin any)

func (c *OnOff) updateFrom(origin any, next func(on bool) bool) {
	c.mutex.Lock()
	on := next(c.on)
	changed := c.on != on
	c.on = on
	if changed {
		c.origin = origin
	}
	c.mutex.Unlock()
	if !changed {
		return
	}
	id := goroutineID()
	if c.teller.Load() == id {
		return
	}
	c.tellMutex.Lock()
	defer c.tellMutex.Unlock()
	c.teller.Store(id)
	defer c.teller.Store(0)
	for {
		c.mutex.Lock()
		on, origin := c.on, c.origin
		if on == c.told {
			c.mutex.Unlock()
			return
		}
		c.told = on
		handler := c.onChange
		invalidateScene := c.invalidateScene
		listeners := c.listeners
		c.mutex.Unlock()
		c.tell(on, origin, handler, invalidateScene, listeners)
	}
}

// goroutineID returns the ID of the calling goroutine, which tells an
// update made by a handler of the telling from one made at the same
// time elsewhere.
func goroutineID() int64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	// "goroutine 123 [running]:..."
	fields := bytes.Fields(buf[:n])
	if len(fields) < 2 {
		return -1
	}
	id, err := strconv.ParseInt(string(fields[1]), 10, 64)
	if err != nil {
		return -1
	}
	return id
}

// tell tells a change of OnOff.
func (c *OnOff) tell(on bool, origin any, handler func(bool), invalidateScene func(), listeners []onOffListener) {
	if handler != nil {
		handler(on)
	}
	if invalidateScene != nil {
		invalidateScene()
	}
	c.setAttribute("OnOff", on)
	// With Lighting, turning on makes the global scene control valid
	// again (1.5.6.2).
	if on {
		c.setAttribute("GlobalSceneControl", true)
	}
	for _, l := range listeners {
		l(on, origin)
	}
}

// addListener calls l, after the application's handler, whenever OnOff
// changes.
func (c *OnOff) addListener(l onOffListener) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.listeners = append(c.listeners, l)
}

func unsignedField(req *im.CommandRequest, tag uint8) (uint64, bool) {
	elem, ok := req.Field(tag)
	if !ok {
		return 0, false
	}
	return elem.Unsigned()
}

// SceneValues returns the OnOff attribute, which a scene stores.
func (c *OnOff) SceneValues() []SceneAttributeValue {
	v := uint64(0)
	if c.On() {
		v = 1
	}
	return []SceneAttributeValue{{Attribute: OnOffAttributeID, Value: v, Signed: false, Bits: 8}}
}

// RecallScene sets the OnOff attribute a scene stores; the transition
// does not apply to switching on or off.
func (c *OnOff) RecallScene(values []SceneAttributeValue, _ time.Duration) {
	for _, v := range values {
		if v.Attribute == OnOffAttributeID {
			c.Set(v.Value != 0)
		}
	}
}

func (c *OnOff) setSceneInvalidator(invalidate func()) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.invalidateScene = invalidate
}
