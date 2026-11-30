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
	"strings"

	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/datamodel/conformance"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// ErrUnknownDeviceType is returned for a device type the catalog does not
// define.
var ErrUnknownDeviceType = errors.New("device: the device type is not in the catalog")

// DeviceTypeByName returns the device type the catalog names name, such
// as "Dimmable Light", at the revision the catalog defines.
func (d *Device) DeviceTypeByName(name string) (DeviceType, error) {
	catalog, err := d.Catalog()
	if err != nil {
		return DeviceType{}, err
	}
	for _, dt := range catalog.DeviceTypes {
		if strings.EqualFold(dt.Name, name) {
			return DeviceType{ID: dt.ID, Revision: dt.Revision}, nil
		}
	}
	return DeviceType{}, fmt.Errorf("%w: %q", ErrUnknownDeviceType, name)
}

// DeviceTypes returns the device types of the endpoint.
func (ep *Endpoint) DeviceTypes() []DeviceType {
	return ep.device.descriptors.types(ep.id)
}

// CompleteOption configures what Complete adds.
type CompleteOption func(*completeOptions)

type completeOptions struct {
	features    map[string][]string
	optional    []string
	provisional bool
}

// WithClusterFeatures gives the features of a cluster Complete adds,
// beyond those the device type and the cluster make mandatory, such as
// WithClusterFeatures("Color Control", "ColorTemperature").
func WithClusterFeatures(cluster string, features ...string) CompleteOption {
	return func(o *completeOptions) {
		o.features[strings.ToLower(cluster)] = append(o.features[strings.ToLower(cluster)], features...)
	}
}

// WithOptionalClusters has Complete add server clusters the device types
// allow but do not require, such as "Scenes Management" for a light.
func WithOptionalClusters(clusters ...string) CompleteOption {
	return func(o *completeOptions) {
		o.optional = append(o.optional, clusters...)
	}
}

// WithProvisionalClusters has Complete add provisional clusters and
// features, as WithProvisional does for one cluster.
func WithProvisionalClusters() CompleteOption {
	return func(o *completeOptions) {
		o.provisional = true
	}
}

// serverRequired reports whether a device type requires the server of a
// cluster: the SDK's server="true" with serverLocked.
func serverRequired(r conformance.ClusterRequirement) bool {
	return r.Server && r.ServerRequired
}

// serverAllowed reports whether a device type allows the server of a
// cluster: all but server="false" with serverLocked.
func serverAllowed(r conformance.ClusterRequirement) bool {
	return r.Server || !r.ServerRequired
}

// requirements returns the cluster requirements of the endpoint's device
// types.
func (ep *Endpoint) requirements(catalog *datamodel.Catalog) ([]datamodel.DeviceType, [][]conformance.ClusterRequirement, error) {
	var types []datamodel.DeviceType
	var reqs [][]conformance.ClusterRequirement
	for _, t := range ep.DeviceTypes() {
		dt, ok := catalog.DeviceType(t.ID)
		if !ok {
			return nil, nil, fmt.Errorf("%w: 0x%04X", ErrUnknownDeviceType, t.ID)
		}
		r, err := conformance.Requirements(catalog, dt)
		if err != nil {
			return nil, nil, err
		}
		types = append(types, dt)
		reqs = append(reqs, r)
	}
	return types, reqs, nil
}

// Complete adds to the endpoint the server clusters its device types
// require (Matter Device Library), and those WithOptionalClusters names,
// which it does not have yet (a required one even if provisional), with the features the device types and the
// clusters make mandatory and those WithClusterFeatures gives, and sets
// the mandatory attributes of every cluster of the endpoint which have no
// value to their defaults (SetDefaults). A cluster the endpoint serves
// already, such as one of matter/device/cluster or the Descriptor, is kept
// as it is. What it leaves for the
// application, such as attributes without a default, Problems tells.
func (ep *Endpoint) Complete(opts ...CompleteOption) error {
	o := completeOptions{features: map[string][]string{}, optional: nil, provisional: false}
	for _, opt := range opts {
		opt(&o)
	}
	catalog, err := ep.device.Catalog()
	if err != nil {
		return err
	}
	_, reqs, err := ep.requirements(catalog)
	if err != nil {
		return err
	}
	byCluster := map[im.ClusterID][]conformance.ClusterRequirement{}
	var order []im.ClusterID
	for _, rs := range reqs {
		for _, r := range rs {
			if !serverAllowed(r) {
				continue
			}
			wanted := serverRequired(r) || slices.ContainsFunc(o.optional, func(n string) bool { return strings.EqualFold(n, r.Cluster.Name) })
			if !wanted {
				continue
			}
			if _, ok := byCluster[r.Cluster.ID]; !ok {
				order = append(order, r.Cluster.ID)
			}
			byCluster[r.Cluster.ID] = append(byCluster[r.Cluster.ID], r)
		}
	}
	for _, name := range o.optional {
		cl, ok := catalog.ClusterByName(name)
		if !ok {
			return fmt.Errorf("%w: %q", ErrUnknownCluster, name)
		}
		if _, ok := byCluster[cl.ID]; !ok {
			return fmt.Errorf("%w: the device types of endpoint %d do not allow a %s server", ErrNotAllowed, ep.id, cl.Name)
		}
	}
	// The clusters the endpoint serves already are kept: the Descriptor,
	// which the device serves, and those of the application.
	served := ep.server.Clusters(ep.id)
	var errs []error
	for _, id := range order {
		if slices.Contains(served, id) {
			continue
		}
		rs := byCluster[id]
		features, err := mandatoryFeatures(rs, o.features[strings.ToLower(rs[0].Cluster.Name)])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		copts := []ClusterOption{WithFeatures(features...)}
		// A cluster a device type requires is added even if the SDK marks
		// it provisional, as it does Scenes Management.
		if o.provisional || slices.ContainsFunc(rs, serverRequired) {
			copts = append(copts, WithProvisional())
		}
		if _, err := ep.AddClusterByID(id, copts...); err != nil {
			errs = append(errs, err)
		}
	}
	for _, c := range ep.clusters() {
		if err := c.SetDefaults(); err != nil && !errors.Is(err, ErrNoDefault) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// mandatoryFeatures returns the features of a cluster: those given, and
// those the device types' requirements or the cluster's conformance make
// mandatory with them, until no more are.
func mandatoryFeatures(reqs []conformance.ClusterRequirement, given []string) ([]string, error) {
	cl := reqs[0].Cluster
	features, err := conformance.Features(cl)
	if err != nil {
		return nil, err
	}
	fm, err := featureMapOf(cl, given, true)
	if err != nil {
		return nil, err
	}
	for range len(features) + 1 {
		ctx, err := conformance.Instance{FeatureMap: fm, Attributes: nil, Commands: nil, Events: nil, Values: nil, Conditions: matterConditions()}.Context(cl)
		if err != nil {
			return nil, err
		}
		next := fm
		for _, f := range features {
			for _, r := range reqs {
				res, err := r.FeatureConformance(f, ctx)
				if err != nil {
					return nil, err
				}
				if res.Kind == conformance.Mandatory {
					next |= 1 << f.Bit
				}
			}
		}
		if next == fm {
			break
		}
		fm = next
	}
	var names []string
	for _, f := range features {
		if fm&(1<<f.Bit) != 0 {
			names = append(names, f.Code)
		}
	}
	return names, nil
}

// clusters returns the dynamic clusters of the endpoint, by ID.
func (ep *Endpoint) clusters() []*Cluster {
	ep.device.mu.Lock()
	defer ep.device.mu.Unlock()
	var cs []*Cluster
	for key, c := range ep.device.clusters {
		if c != nil && key.endpoint == ep.id {
			cs = append(cs, c)
		}
	}
	slices.SortFunc(cs, func(a, b *Cluster) int { return int(a.def.ID) - int(b.def.ID) })
	return cs
}

// EndpointProblem is how an endpoint does not conform to its device types
// or a cluster of it to its definition.
type EndpointProblem struct {
	// DeviceType names the device type a requirement of which is not met,
	// or is empty for a problem of a cluster's own conformance.
	DeviceType string
	// Cluster names the cluster.
	Cluster string
	// Problem says what is wrong.
	Problem string
}

func (p EndpointProblem) String() string {
	if p.DeviceType == "" {
		return p.Cluster + ": " + p.Problem
	}
	return p.DeviceType + ": " + p.Cluster + ": " + p.Problem
}

// Problems returns how the endpoint does not conform to its device types:
// a required server cluster it lacks, a feature, an attribute or a
// command a device type requires of a cluster it lacks, a server cluster
// none of its device types has (which an ecosystem may take for another
// kind of device), and how each of its dynamic clusters does not conform
// to its own definition (Cluster.Problems). The clusters the endpoint
// serves without a dynamic cluster are checked by presence only.
func (ep *Endpoint) Problems() ([]EndpointProblem, error) {
	catalog, err := ep.device.Catalog()
	if err != nil {
		return nil, err
	}
	types, reqs, err := ep.requirements(catalog)
	if err != nil {
		return nil, err
	}
	served := map[im.ClusterID]bool{}
	for _, id := range ep.server.Clusters(ep.id) {
		served[id] = true
	}
	allowed := map[im.ClusterID]bool{DescriptorClusterID: true}
	var problems []EndpointProblem
	for i, rs := range reqs {
		for _, r := range rs {
			if serverAllowed(r) {
				allowed[r.Cluster.ID] = true
			}
			if !served[r.Cluster.ID] && !serverRequired(r) || !serverAllowed(r) {
				continue
			}
			if !served[r.Cluster.ID] {
				problems = append(problems, EndpointProblem{DeviceType: types[i].Name, Cluster: r.Cluster.Name, Problem: "the required server cluster is missing"})
				continue
			}
			problems = append(problems, ep.requirementProblems(types[i].Name, r)...)
		}
	}
	for _, id := range ep.server.Clusters(ep.id) {
		if allowed[id] {
			continue
		}
		name := fmt.Sprintf("0x%04X", uint32(id))
		if cl, ok := catalog.Cluster(id); ok {
			name = cl.Name
		}
		problems = append(problems, EndpointProblem{DeviceType: "", Cluster: name, Problem: "no device type of the endpoint has this server cluster"})
	}
	for _, c := range ep.clusters() {
		ps, err := c.Problems()
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			problems = append(problems, EndpointProblem{DeviceType: "", Cluster: c.def.Name, Problem: strings.TrimPrefix(p.String(), c.def.Name+": ")})
		}
	}
	return problems, nil
}

// requirementProblems returns the features, attributes and commands a
// device type requires of a served cluster which it lacks.
func (ep *Endpoint) requirementProblems(deviceType string, r conformance.ClusterRequirement) []EndpointProblem {
	var problems []EndpointProblem
	add := func(format string, args ...any) {
		problems = append(problems, EndpointProblem{DeviceType: deviceType, Cluster: r.Cluster.Name, Problem: fmt.Sprintf(format, args...)})
	}
	attributes := map[im.AttributeID]bool{}
	for _, id := range ep.server.Attributes(ep.id, r.Cluster.ID) {
		attributes[id] = true
	}
	for _, id := range r.Attributes {
		if !attributes[id] {
			name := fmt.Sprintf("0x%04X", uint32(id))
			if a, ok := r.Cluster.Attribute(id); ok {
				name = a.Name
			}
			add("the required attribute %s is missing", name)
		}
	}
	accepted := ep.server.AcceptedCommands(ep.id, r.Cluster.ID)
	// A device type names a command and its response, which share an ID.
	commands := slices.Clone(r.Commands)
	slices.Sort(commands)
	for _, id := range slices.Compact(commands) {
		cmd, ok := r.Cluster.Command(id, requestSource)
		if ok && !slices.Contains(accepted, id) {
			add("the required command %s is missing", cmd.Name)
		}
	}
	c, ok := ep.ClusterByID(r.Cluster.ID)
	if !ok {
		return problems
	}
	features, err := conformance.Features(r.Cluster)
	if err != nil {
		add("%v", err)
		return problems
	}
	ctx, err := conformance.Instance{FeatureMap: c.featureMap, Attributes: nil, Commands: nil, Events: nil, Values: nil, Conditions: matterConditions()}.Context(r.Cluster)
	if err != nil {
		add("%v", err)
		return problems
	}
	for _, f := range features {
		res, err := r.FeatureConformance(f, ctx)
		if err != nil {
			add("%v", err)
			continue
		}
		has := c.featureMap&(1<<f.Bit) != 0
		switch {
		case res.Kind == conformance.Mandatory && !has:
			add("the required feature %s is missing", f.Name)
		case res.Kind == conformance.Disallowed && has:
			add("the feature %s is not allowed", f.Name)
		}
	}
	return problems
}
