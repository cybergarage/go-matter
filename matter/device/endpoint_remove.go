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
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

var (
	// ErrNoEndpoint is returned for an endpoint the device does not have.
	ErrNoEndpoint = errors.New("device: no such endpoint")
	// ErrNoEndpointID is returned when NewEndpointID has no number left.
	ErrNoEndpointID = errors.New("device: no endpoint number is left")
)

const (
	// endpointIDCounter is the store counter of NewEndpointID.
	endpointIDCounter = "endpoint-id"
	// maxEndpointID is the greatest endpoint number (7.18.2.25: 0xFFFF is
	// the wildcard).
	maxEndpointID = 0xFFFE
)

// NewEndpointID returns an endpoint number never handed out before on the
// device, nor in use, for an endpoint added while the device runs, such as
// a bridged device's (9.12.4: a bridge does not reuse the number of a
// bridged device it removed, so that a client cannot take a new device for
// the old one). The numbers count up from the first not in use, across
// restarts, in the device's store.
func (d *Device) NewEndpointID() (im.EndpointID, error) {
	d.endpointIDMu.Lock()
	defer d.endpointIDMu.Unlock()
	if d.endpointIDs == nil {
		c, err := d.store.Counter(endpointIDCounter, 1, 1)
		if err != nil {
			return 0, err
		}
		d.endpointIDs = c
	}
	for {
		if maxEndpointID < d.endpointIDs.Peek() {
			return 0, ErrNoEndpointID
		}
		n, err := d.endpointIDs.Next()
		if err != nil {
			return 0, err
		}
		id := im.EndpointID(n)
		if !d.descriptors.has(id) {
			return id, nil
		}
	}
}

// RemoveEndpoint removes an endpoint, and the endpoints under it, while
// the device runs, as when a bridged device goes: their attributes,
// commands and events, their dynamic clusters and the values they keep,
// their groups and their scenes. The PartsLists which listed them report
// the change. Endpoint 0 is not removed.
func (d *Device) RemoveEndpoint(id im.EndpointID) error {
	if id == rootEndpoint {
		return ErrEndpointReserved
	}
	if !d.descriptors.has(id) {
		return fmt.Errorf("%w: %d", ErrNoEndpoint, id)
	}
	ancestors := d.descriptors.ancestors(id)
	removed := append(d.descriptors.descendants(id), id)
	var errs []error
	for _, ep := range removed {
		if err := d.removeEndpoint(ep); err != nil {
			errs = append(errs, err)
		}
	}
	for _, a := range ancestors {
		d.imServer.NotifyAttributeChanged(im.AttributePath{Endpoint: a, Cluster: DescriptorClusterID, Attribute: partsListAttributeID})
	}
	return errors.Join(errs...)
}

func (d *Device) removeEndpoint(id im.EndpointID) error {
	ep := &Endpoint{id: id, server: d.imServer, device: d}
	var errs []error
	// Its groups and scenes, on each fabric.
	fabrics, err := d.store.ListDeviceFabrics()
	if err != nil {
		errs = append(errs, err)
	}
	for _, f := range fabrics {
		ep.LeaveAllGroups(f.FabricIndex)
		if err := ep.SaveScenes(f.FabricIndex, nil); err != nil {
			errs = append(errs, err)
		}
	}
	// Its dynamic clusters, and the values they keep.
	d.mu.Lock()
	var clusters []*Cluster
	for key, c := range d.clusters {
		if key.endpoint == id {
			if c != nil {
				clusters = append(clusters, c)
			}
			delete(d.clusters, key)
		}
	}
	d.fabricRemovedHandlers = slices.DeleteFunc(d.fabricRemovedHandlers, func(h fabricRemovedHandler) bool { return h.endpoint == id })
	d.mu.Unlock()
	if s, ok := ep.AttributeStore(); ok {
		for _, c := range clusters {
			c.mu.Lock()
			for a := range c.persistent {
				if err := s.RemoveAttribute(uint16(id), uint32(c.def.ID), uint32(a)); err != nil {
					errs = append(errs, err)
				}
			}
			c.mu.Unlock()
		}
	}
	d.imServer.RemoveEndpoint(id)
	d.descriptors.remove(id)
	if len(errs) != 0 {
		log.Warnf("device: remove endpoint %d: %v", id, errors.Join(errs...))
	}
	return errors.Join(errs...)
}
