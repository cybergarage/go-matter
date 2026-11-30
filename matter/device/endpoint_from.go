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
	"fmt"
	"slices"

	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// EndpointDescription describes an endpoint of a node as reading it tells
// (9.5. Descriptor Cluster, 7.13. Global Elements), for AddEndpointFrom to
// build an endpoint of the same shape, as a bridge does for the devices
// it bridges.
type EndpointDescription struct {
	// DeviceTypes is the endpoint's DeviceTypeList.
	DeviceTypes []DeviceType
	// Clusters are the server clusters of its ServerList.
	Clusters []ClusterDescription
}

// ClusterDescription describes a server cluster of an endpoint by its
// global attributes.
type ClusterDescription struct {
	ID               im.ClusterID
	FeatureMap       uint32
	Attributes       []im.AttributeID
	AcceptedCommands []im.CommandID
}

// EndpointCommandHandler handles a command of a cluster of an endpoint
// AddEndpointFrom built, such as by relaying it to the device described.
type EndpointCommandHandler func(c *Cluster, req *CommandRequest) im.CommandResult

// Omission is an element of an EndpointDescription which AddEndpointFrom
// leaves out of the endpoint, with the reason: a cluster, an attribute or
// a command the catalog does not define (a vendor's own, say) or which
// the cluster's conformance does not allow.
type Omission struct {
	Cluster im.ClusterID
	// Element is "cluster", or the attribute or command, such as
	// "attribute 0x4000".
	Element string
	Reason  string
}

func (o Omission) String() string {
	return fmt.Sprintf("cluster 0x%04X %s: %s", uint32(o.Cluster), o.Element, o.Reason)
}

// AddEndpointFrom adds an endpoint of the shape desc describes: its device
// types, and each server cluster with its features, its attributes, with
// their defaults until the application sets their values (or from then,
// for those which have none, such as a list of at least one entry), and its
// accepted commands, which h handles. The cluster's events are declared
// as its features allow. Provisional elements are taken, as the device
// has them. The commands' fields are decoded, their constraints left to
// h, which a bridge relays to the device to answer. The Descriptor is
// the endpoint's own, and what the catalog does not define is returned as
// omitted.
func (d *Device) AddEndpointFrom(id im.EndpointID, desc EndpointDescription, h EndpointCommandHandler) (*Endpoint, []Omission, error) {
	ep, err := d.AddEndpoint(id, desc.DeviceTypes...)
	if err != nil {
		return nil, nil, err
	}
	omitted, err := ep.AddClustersFrom(desc.Clusters, h)
	if err != nil {
		return nil, nil, err
	}
	return ep, omitted, nil
}

// AddClustersFrom adds to the endpoint server clusters of the shape the
// descriptions give, as AddEndpointFrom does, such as a bridged device's
// clusters on its Bridged Node or on an endpoint under it. A description
// of a cluster the endpoint serves already, such as the Descriptor, is
// left out.
func (ep *Endpoint) AddClustersFrom(clusters []ClusterDescription, h EndpointCommandHandler) ([]Omission, error) {
	catalog, err := ep.device.Catalog()
	if err != nil {
		return nil, err
	}
	served := ep.server.Clusters(ep.id)
	var omitted []Omission
	omit := func(cluster im.ClusterID, element string, err error) {
		omitted = append(omitted, Omission{Cluster: cluster, Element: element, Reason: err.Error()})
	}
	for _, cd := range clusters {
		if cd.ID == DescriptorClusterID || slices.Contains(served, cd.ID) {
			continue
		}
		def, ok := catalog.Cluster(cd.ID)
		if !ok {
			omit(cd.ID, "cluster", ErrUnknownCluster)
			continue
		}
		known, err := definedFeatures(def)
		if err != nil {
			return nil, err
		}
		if unknown := cd.FeatureMap &^ known; unknown != 0 {
			omit(cd.ID, fmt.Sprintf("FeatureMap bits 0x%X", unknown), ErrUnknownFeature)
		}
		c, err := ep.AddClusterByID(cd.ID, WithFeatureMap(cd.FeatureMap&known), WithProvisional())
		if err != nil {
			omit(cd.ID, "cluster", err)
			continue
		}
		for _, aid := range cd.Attributes {
			if firstGlobalAttribute <= aid {
				continue
			}
			element := fmt.Sprintf("attribute 0x%04X", uint32(aid))
			a, err := c.attributeByID(aid)
			if err != nil {
				omit(cd.ID, element, err)
				continue
			}
			f, err := c.field(a)
			if err != nil {
				omit(cd.ID, element, err)
				continue
			}
			// One without a default its type takes, such as a list of at
			// least one entry, comes when the application sets it.
			_ = c.set(a, defaultValue(a.Definition, f))
		}
		for _, cid := range cd.AcceptedCommands {
			element := fmt.Sprintf("command 0x%02X", uint32(cid))
			cmd, ok := def.Command(cid, requestSource)
			if !ok {
				omit(cd.ID, element, ErrUnknownName)
				continue
			}
			if err := c.handle(cmd, func(req *CommandRequest) im.CommandResult { return h(c, req) }, WithoutConstraintCheck()); err != nil {
				omit(cd.ID, element, err)
			}
		}
	}
	return omitted, nil
}
