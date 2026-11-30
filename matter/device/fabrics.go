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

package device

import (
	"errors"
	"fmt"
	"slices"

	"github.com/cybergarage/go-logger/log"
)

// ErrNoFabric is returned for a fabric the device is not on.
var ErrNoFabric = errors.New("device: no such fabric")

// Fabric is a fabric the device is on, as its Fabrics attribute tells it
// (11.18.5.3): an ecosystem which added it, such as Google Home or Alexa.
type Fabric struct {
	// Index is the fabric index on the device.
	Index uint8
	// VendorID is the vendor of the fabric's root, which identifies the
	// ecosystem: 0x6006 for Google, 0x1217 for Amazon, 0x1349 for Apple,
	// 0x110A for Samsung SmartThings, for instance.
	VendorID uint16
	FabricID uint64
	// NodeID is the device's node ID on the fabric.
	NodeID uint64
	// Label is the label the administrator gave the fabric; empty when it
	// gave none.
	Label string
}

// Fabrics returns the fabrics the device is on, by index.
func (d *Device) Fabrics() ([]Fabric, error) {
	recs, err := d.store.ListDeviceFabrics()
	if err != nil {
		return nil, err
	}
	fabrics := make([]Fabric, 0, len(recs))
	for _, r := range recs {
		fabrics = append(fabrics, Fabric{Index: r.FabricIndex, VendorID: r.VendorID, FabricID: r.FabricID, NodeID: r.NodeID, Label: r.Label})
	}
	slices.SortFunc(fabrics, func(a, b Fabric) int { return int(a.Index) - int(b.Index) })
	return fabrics, nil
}

// RemoveFabric removes the device from a fabric, as an administrator's
// RemoveFabric command does (11.18.6.12), for the device's own user to
// remove an ecosystem it no longer uses: the device emits Leave, forgets
// the fabric with its access control, groups and scenes, closes its
// sessions, and opens its commissioning window again when it is on no
// fabric any more. The ecosystem is not told; it finds the device gone.
func (d *Device) RemoveFabric(index uint8) error {
	oc := d.opCreds
	oc.mutex.Lock()
	if oc.armedLocked() != nil && oc.addedFabric == index {
		oc.mutex.Unlock()
		return fmt.Errorf("%w: fabric %d is being commissioned", ErrNoFabric, index)
	}
	if _, ok, err := oc.store.LoadDeviceFabric(index); err != nil {
		oc.mutex.Unlock()
		return err
	} else if !ok {
		oc.mutex.Unlock()
		return fmt.Errorf("%w: %d", ErrNoFabric, index)
	}
	emitLeave(oc.events, index)
	if err := oc.store.RemoveDeviceFabric(index); err != nil {
		oc.mutex.Unlock()
		return err
	}
	removed := oc.onFabricRemoved
	oc.mutex.Unlock()
	log.Infof("device: removed fabric %d", index)
	if removed != nil {
		removed(index)
	}
	return nil
}
