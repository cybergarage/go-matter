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

	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// Identify cluster (Matter Application Cluster 1.2).
const (
	IdentifyClusterID im.ClusterID = 0x0003

	IdentifyTimeAttributeID im.AttributeID = 0x0000
	IdentifyTypeAttributeID im.AttributeID = 0x0001

	IdentifyCommandID      im.CommandID = 0x00
	TriggerEffectCommandID im.CommandID = 0x40
)

// IdentifyType is how an endpoint identifies itself (1.2.5.1).
type IdentifyType uint8

// Identify types.
const (
	IdentifyTypeNone             IdentifyType = 0x00
	IdentifyTypeLightOutput      IdentifyType = 0x01
	IdentifyTypeVisibleIndicator IdentifyType = 0x02
	IdentifyTypeAudibleBeep      IdentifyType = 0x03
	IdentifyTypeDisplay          IdentifyType = 0x04
	IdentifyTypeActuator         IdentifyType = 0x05
)

// Identify is the server of the Identify cluster: it counts IdentifyTime
// down to zero, and tells the application when identification starts
// and stops, and which effect TriggerEffect asks for.
type Identify struct {
	mutex        sync.Mutex
	cluster      *device.Cluster
	identifyType IdentifyType
	until        time.Time
	identifying  bool
	generation   uint64
	timer        *time.Timer
	onIdentify   func(identifying bool)
	onEffect     func(effect, variant uint8)
}

// IdentifyOption configures an Identify.
type IdentifyOption func(*Identify)

// WithIdentifyHandler sets the function called when identification starts
// and stops.
func WithIdentifyHandler(h func(identifying bool)) IdentifyOption {
	return func(c *Identify) {
		c.onIdentify = h
	}
}

// WithEffectHandler sets the function called for TriggerEffect with its
// effect identifier and variant (1.2.6.2).
func WithEffectHandler(h func(effect, variant uint8)) IdentifyOption {
	return func(c *Identify) {
		c.onEffect = h
	}
}

// NewIdentify returns an Identify cluster server of identifyType.
func NewIdentify(identifyType IdentifyType, opts ...IdentifyOption) *Identify {
	c := &Identify{
		mutex:        sync.Mutex{},
		cluster:      nil,
		identifyType: identifyType,
		until:        time.Time{},
		identifying:  false,
		generation:   0,
		timer:        nil,
		onIdentify:   nil,
		onEffect:     nil,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Register serves the cluster on ep.
func (c *Identify) Register(ep Endpoint) error {
	dc, err := ep.AddCluster("Identify")
	if err != nil {
		return err
	}
	c.mutex.Lock()
	c.cluster = dc
	c.mutex.Unlock()
	if err := dc.Set("IdentifyType", uint64(c.identifyType)); err != nil {
		return err
	}
	if err := dc.Compute("IdentifyTime", func() any { return uint64(c.IdentifyTime()) }); err != nil {
		return err
	}
	if err := dc.HandleWrite("IdentifyTime", func(_ *im.AttributeWriteRequest, v any) im.Status {
		n, _ := v.(uint64)
		c.start(uint16(n)) //nolint:gosec // checked against int16u
		return im.StatusSuccess
	}); err != nil {
		return err
	}
	return errors.Join(
		dc.HandleCommand("Identify", func(req *device.CommandRequest) im.CommandResult {
			n, _ := req.Fields["IdentifyTime"].(uint64)
			c.start(uint16(n)) //nolint:gosec // checked against int16u
			return im.CommandStatus(im.StatusSuccess)
		}),
		// EffectVariantEnum has the default variant only, which an unknown
		// variant is taken as (1.2.6.2); the constraint check of the enum
		// would refuse it.
		dc.HandleCommand("TriggerEffect", func(req *device.CommandRequest) im.CommandResult {
			effect, ok := req.Fields["EffectIdentifier"].(uint64)
			if !ok || !knownEffects[effect] {
				return im.CommandStatus(im.StatusConstraintError)
			}
			// A malformed variant, null or beyond enum8, is not one.
			if v, ok := req.Fields["EffectVariant"].(uint64); !ok || 0xFF < v {
				return im.CommandStatus(im.StatusConstraintError)
			}
			const variant = 0
			c.mutex.Lock()
			h := c.onEffect
			c.mutex.Unlock()
			if h != nil {
				h(uint8(effect), variant) //nolint:gosec // one of knownEffects
			}
			return im.CommandStatus(im.StatusSuccess)
		}, device.WithoutConstraintCheck()),
	)
}

// knownEffects are the values of EffectIdentifierEnum (1.2.5.2): Blink,
// Breathe, Okay, ChannelChange, FinishEffect and StopEffect.
var knownEffects = map[uint64]bool{0x00: true, 0x01: true, 0x02: true, 0x0B: true, 0xFE: true, 0xFF: true}

// IdentifyTime returns the seconds left of identification.
func (c *Identify) IdentifyTime() uint16 {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	left := time.Until(c.until)
	if left <= 0 {
		return 0
	}
	return uint16(min((left+time.Second-1)/time.Second, 0xFFFF)) // nolint: gosec // bounded above
}

// start identifies for seconds, or stops identifying for zero.
func (c *Identify) start(seconds uint16) {
	c.mutex.Lock()
	c.startLocked(seconds)
}

// expire stops the identification of generation, unless a later start
// replaced it.
func (c *Identify) expire(generation uint64) {
	c.mutex.Lock()
	if generation != c.generation {
		c.mutex.Unlock()
		return
	}
	c.startLocked(0)
}

// startLocked is start with the mutex held, which it releases.
func (c *Identify) startLocked(seconds uint16) {
	c.generation++
	generation := c.generation
	wasIdentifying := c.identifying
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	identifying := 0 < seconds
	if identifying {
		c.until = time.Now().Add(time.Duration(seconds) * time.Second)
		c.timer = time.AfterFunc(time.Duration(seconds)*time.Second, func() { c.expire(generation) })
	} else {
		c.until = time.Time{}
	}
	c.identifying = identifying
	dc := c.cluster
	h := c.onIdentify
	c.mutex.Unlock()
	if dc != nil {
		_ = dc.Changed("IdentifyTime")
	}
	if h != nil && identifying != wasIdentifying {
		h(identifying)
	}
}
