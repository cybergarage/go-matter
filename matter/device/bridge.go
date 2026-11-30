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
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// AggregatorDeviceType is the device type of an endpoint which collects
// the endpoints of the devices a bridge bridges (Matter Device Library
// 11.2); BridgedNodeDeviceType is the device type of each of them (11.3).
var (
	AggregatorDeviceType  = DeviceType{ID: 0x000E, Revision: 2}
	BridgedNodeDeviceType = DeviceType{ID: 0x0013, Revision: 3}
)

// composedInTree reports whether the device types of an endpoint compose
// it in the tree pattern (9.2.1): those whose definition says so, such as
// Refrigerator or Oven.
func (d *Device) composedInTree(types []DeviceType) bool {
	catalog, err := d.Catalog()
	if err != nil {
		return false
	}
	for _, t := range types {
		dt, ok := catalog.DeviceType(t.ID)
		if !ok {
			continue
		}
		for _, ec := range dt.Definition.NamedChildren("endpointComposition") {
			for _, ct := range ec.NamedChildren("compositionType") {
				if ct.Text == "tree" {
					return true
				}
			}
		}
	}
	return false
}

// AddEndpoint adds an endpoint as a child of this one, as a part of the
// device it is (9.2. Endpoint Composition): a Bridged Node of an
// Aggregator, say, or an endpoint of a composed device. Its ancestors'
// PartsLists list it.
func (ep *Endpoint) AddEndpoint(id im.EndpointID, deviceTypes ...DeviceType) (*Endpoint, error) {
	if id == ep.id {
		return nil, fmt.Errorf("%w: %d", ErrEndpointExists, id)
	}
	child, err := ep.device.AddEndpoint(id, deviceTypes...)
	if err != nil {
		return nil, err
	}
	ds := ep.device.descriptors
	if ep.id != rootEndpoint {
		ds.setParent(id, ep.id)
	}
	for _, a := range ds.ancestors(id) {
		if a != rootEndpoint {
			ep.server.NotifyAttributeChanged(im.AttributePath{Endpoint: a, Cluster: DescriptorClusterID, Attribute: partsListAttributeID})
		}
	}
	return child, nil
}

// Parent returns the endpoint's parent, which Endpoint.AddEndpoint added
// it under; an endpoint Device.AddEndpoint added has none.
func (ep *Endpoint) Parent() (im.EndpointID, bool) {
	ds := ep.device.descriptors
	ds.mutex.Lock()
	defer ds.mutex.Unlock()
	p, ok := ds.parents[ep.id]
	return p, ok
}

// AddAggregator adds an Aggregator endpoint, under which AddBridgedNode
// adds the devices a bridge bridges. Ecosystems look for it on endpoint 1
// (Alexa does).
func (d *Device) AddAggregator(id im.EndpointID) (*Endpoint, error) {
	return d.AddEndpoint(id, AggregatorDeviceType)
}

// BridgedDeviceInfo is what the Bridged Device Basic Information cluster
// tells of a bridged device (9.13): each field which is not empty, or not
// zero, is served. UniqueID identifies the device across bridges and
// ecosystems: a bridge passes on the device's own, such as the UniqueID of
// a Matter device's Basic Information; left empty, AddBridgedNode makes
// one and keeps it in the device's store.
type BridgedDeviceInfo struct {
	UniqueID              string
	NodeLabel             string
	VendorName            string
	VendorID              uint16
	ProductName           string
	ProductID             uint16
	HardwareVersion       uint16
	HardwareVersionString string
	SoftwareVersion       uint32
	SoftwareVersionString string
	ManufacturingDate     string
	PartNumber            string
	ProductURL            string
	ProductLabel          string
	SerialNumber          string
}

// BridgedNode is the endpoint of a bridged device, a Bridged Node under
// an Aggregator, with its Bridged Device Basic Information cluster.
type BridgedNode struct {
	*Endpoint
	// Info is the Bridged Device Basic Information cluster.
	Info *Cluster
}

// AddBridgedNode adds the endpoint of a bridged device under an
// Aggregator: of the Bridged Node device type and the device's own, such
// as On/Off Light, with a Bridged Device Basic Information cluster of
// info, and reachable. The device's own clusters are the application's to
// add, such as with Complete or AddEndpointFrom's shape; a composed
// device's other endpoints are added under it with Endpoint.AddEndpoint.
func (ep *Endpoint) AddBridgedNode(id im.EndpointID, info BridgedDeviceInfo, deviceTypes ...DeviceType) (*BridgedNode, error) {
	types := append([]DeviceType{BridgedNodeDeviceType}, deviceTypes...)
	node, err := ep.AddEndpoint(id, types...)
	if err != nil {
		return nil, err
	}
	c, err := node.AddCluster("Bridged Device Basic Information")
	if err != nil {
		return nil, err
	}
	if err := setBridgedDeviceInfo(c, info); err != nil {
		return nil, err
	}
	return &BridgedNode{Endpoint: node, Info: c}, nil
}

func setBridgedDeviceInfo(c *Cluster, info BridgedDeviceInfo) error {
	unique := info.UniqueID
	if unique == "" {
		// 9.13.5: the bridge makes a UniqueID for a device which has none,
		// and keeps it.
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		unique = hex.EncodeToString(b)
		if err := c.SetPersistent("UniqueID", unique); err != nil {
			return err
		}
	} else if err := c.Set("UniqueID", unique); err != nil {
		return err
	}
	for name, v := range map[string]string{
		"NodeLabel": info.NodeLabel, "VendorName": info.VendorName, "ProductName": info.ProductName,
		"HardwareVersionString": info.HardwareVersionString, "SoftwareVersionString": info.SoftwareVersionString,
		"ManufacturingDate": info.ManufacturingDate, "PartNumber": info.PartNumber, "ProductURL": info.ProductURL,
		"ProductLabel": info.ProductLabel, "SerialNumber": info.SerialNumber,
	} {
		if v == "" {
			continue
		}
		if err := c.Set(name, v); err != nil {
			return err
		}
	}
	for name, v := range map[string]uint64{
		"VendorID": uint64(info.VendorID), "ProductID": uint64(info.ProductID),
		"HardwareVersion": uint64(info.HardwareVersion), "SoftwareVersion": uint64(info.SoftwareVersion),
	} {
		if v == 0 {
			continue
		}
		if err := c.Set(name, v); err != nil {
			return err
		}
	}
	return c.Set("Reachable", true)
}

// Reachable reports whether the bridged device is reachable, as the
// Reachable attribute says.
func (n *BridgedNode) Reachable() bool {
	v, _ := n.Info.Get("Reachable")
	reachable, _ := v.(bool)
	return reachable
}

// SetReachable sets whether the bridged device is reachable by the bridge
// (9.13.6.15); a change is reported and emits the ReachableChanged event.
// The bridge tells it as well as it can: the spec allows it to be late or
// wrong at times.
func (n *BridgedNode) SetReachable(reachable bool) error {
	if n.Reachable() == reachable {
		return nil
	}
	if err := n.Info.Set("Reachable", reachable); err != nil {
		return err
	}
	_, err := n.Info.Emit("ReachableChanged", Fields{"ReachableNewValue": reachable})
	return err
}
