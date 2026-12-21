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
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/device/cluster"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// longPressDelay is how long the joystick is held for a long press.
const longPressDelay = time.Second

// switchCluster is the Switch cluster (Matter Application Cluster 1.13).
const switchCluster im.ClusterID = 0x003B

// button is a direction of the joystick as a Generic Switch (Matter Device
// Library 6.6): a momentary switch of two positions, 0 released and 1
// pressed, which emits InitialPress, then ShortRelease, or LongPress and
// LongRelease when held for longPressDelay.
type button struct {
	key   key
	c     *device.Cluster
	mutex sync.Mutex
	held  *time.Timer
	long  bool
}

// addButtons serves the joystick's directions as five Generic Switches,
// from endpoint first on.
func addButtons(dev *device.Device, first im.EndpointID) (map[key]*button, error) {
	deviceType, err := dev.DeviceTypeByName("Generic Switch")
	if err != nil {
		return nil, err
	}
	buttons := map[key]*button{}
	for i, k := range keys {
		ep, err := dev.AddEndpoint(first+im.EndpointID(i), deviceType)
		if err != nil {
			return nil, err
		}
		what := "joystick " + k.String()
		identify := cluster.NewIdentify(cluster.IdentifyTypeNone, cluster.WithIdentifyHandler(func(identifying bool) {
			fmt.Printf("%s: identify %v\n", what, identifying)
		}))
		if err := identify.Register(ep); err != nil {
			return nil, err
		}
		if err := ep.Complete(device.WithClusterFeatures("Switch",
			"MomentarySwitch", "MomentarySwitchRelease", "MomentarySwitchLongPress")); err != nil {
			return nil, err
		}
		c, ok := ep.ClusterByID(switchCluster)
		if !ok {
			return nil, fmt.Errorf("%s: no Switch cluster", what)
		}
		if err := errors.Join(c.Set("NumberOfPositions", 2), c.Set("CurrentPosition", 0)); err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		if err := checkEndpoint(ep, what); err != nil {
			return nil, err
		}
		buttons[k] = &button{key: k, c: c, mutex: sync.Mutex{}, held: nil, long: false}
	}
	return buttons, nil
}

// emit sets CurrentPosition and emits a Switch event.
func (b *button) emit(position int, event, field string) {
	err := b.c.Set("CurrentPosition", position)
	if err == nil {
		_, err = b.c.Emit(event, device.Fields{field: uint64(1)}) //nolint:mnd // the pressed position
	}
	if err != nil {
		fmt.Printf("joystick %s: %v\n", b.key, err)
		return
	}
	fmt.Printf("joystick %s: %s\n", b.key, event)
}

// press is the joystick pushed in the button's direction.
func (b *button) press() {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	if b.held != nil {
		return // a repeat of a held key
	}
	b.long = false
	b.emit(1, "InitialPress", "NewPosition")
	b.held = time.AfterFunc(longPressDelay, func() {
		b.mutex.Lock()
		defer b.mutex.Unlock()
		if b.held == nil {
			return
		}
		b.long = true
		b.emit(1, "LongPress", "NewPosition")
	})
}

// release is the joystick back to its rest.
func (b *button) release() {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	if b.held == nil {
		return
	}
	b.held.Stop()
	b.held = nil
	if b.long {
		b.emit(0, "LongRelease", "PreviousPosition")
	} else {
		b.emit(0, "ShortRelease", "PreviousPosition")
	}
}

// runButtons passes the joystick's events to the buttons until ctx is
// done.
func runButtons(ctx context.Context, h hat, buttons map[key]*button) {
	for ev := range h.Keys(ctx) {
		b, ok := buttons[ev.key]
		if !ok {
			continue
		}
		if ev.pressed {
			b.press()
		} else {
			b.release()
		}
	}
}
