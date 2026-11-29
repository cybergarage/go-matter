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

package conformance

import (
	"fmt"

	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// ClusterRequirement is what a device type requires of one cluster
// (Matter Device Library): whether an endpoint of the type serves it,
// or is a client of it, and what the cluster must have.
type ClusterRequirement struct {
	Cluster datamodel.Cluster
	// Server and Client tell whether the device type has the cluster as a
	// server or as a client; ServerRequired and ClientRequired whether
	// it must (the SDK's serverLocked and clientLocked).
	Server, Client                 bool
	ServerRequired, ClientRequired bool
	// Features holds the conformance the device type gives the cluster's
	// features, by code, beyond the cluster's own.
	Features map[string]datamodel.Element
	// Attributes and Commands are the elements the device type requires
	// of the cluster.
	Attributes []im.AttributeID
	Commands   []im.CommandID
	// Unresolved holds the requirements which name no element of the
	// cluster: the SDK 1.6.1 still requires some by names of earlier
	// revisions, such as DEVICE_TYPE_LIST for Descriptor's DeviceTypeList
	// (DEVICE_LIST) and Identify's IdentifyQuery, which Matter removed.
	// They are kept, not checked.
	Unresolved []string
}

// Requirements returns what a device type requires of each cluster it
// includes. Every cluster is resolved in the catalog by its name.
func Requirements(catalog *datamodel.Catalog, dt datamodel.DeviceType) ([]ClusterRequirement, error) {
	group, ok := dt.Definition.Child("clusters")
	if !ok {
		return nil, nil
	}
	var reqs []ClusterRequirement
	for _, include := range group.NamedChildren("include") {
		name := include.Property("cluster")
		cl, ok := catalog.ClusterByName(name)
		if !ok {
			return nil, fmt.Errorf("%w: %s includes %q, which is not in the catalog", ErrUnsupported, dt.Name, name)
		}
		req := ClusterRequirement{
			Cluster:        cl,
			Server:         include.Property("server") == trueValue,
			Client:         include.Property("client") == trueValue,
			ServerRequired: include.Property("serverLocked") == trueValue,
			ClientRequired: include.Property("clientLocked") == trueValue,
			Features:       map[string]datamodel.Element{},
			Attributes:     nil,
			Commands:       nil,
			Unresolved:     nil,
		}
		if features, ok := include.Child("features"); ok {
			for _, f := range features.NamedChildren(featureTag) {
				req.Features[f.Property("code")] = f
			}
		}
		for _, ra := range include.NamedChildren("requireAttribute") {
			a, ok := attributeByDefine(cl, ra.Text)
			if !ok {
				req.Unresolved = append(req.Unresolved, "attribute "+ra.Text)
				continue
			}
			req.Attributes = append(req.Attributes, a.ID)
		}
		for _, rc := range include.NamedChildren("requireCommand") {
			c, ok := commandByName(cl, rc.Text)
			if !ok {
				req.Unresolved = append(req.Unresolved, "command "+rc.Text)
				continue
			}
			req.Commands = append(req.Commands, c.ID)
		}
		reqs = append(reqs, req)
	}
	return reqs, nil
}

// attributeByDefine returns the attribute of a cluster the device types
// name by its define, such as IDENTIFY_TIME, or by its name.
func attributeByDefine(cl datamodel.Cluster, define string) (datamodel.Attribute, bool) {
	for _, a := range cl.Attributes {
		if a.Definition.Property("define") == define || a.Name == define {
			return a, true
		}
	}
	return datamodel.Attribute{}, false
}

// commandByName returns a command of a cluster by name, a request or a
// response.
func commandByName(cl datamodel.Cluster, name string) (datamodel.Command, bool) {
	for _, c := range cl.Commands {
		if c.Name == name {
			return c, true
		}
	}
	return datamodel.Command{}, false
}

// FeatureConformance returns the conformance a device type requirement
// gives a feature, in ctx: the device type's when it gives one, the
// cluster's otherwise.
func (r ClusterRequirement) FeatureConformance(f Feature, ctx Context) (Result, error) {
	if def, ok := r.Features[f.Code]; ok {
		return Evaluate(def, ctx)
	}
	return Evaluate(f.Definition, ctx)
}
