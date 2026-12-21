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
	"strings"
	"sync"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/datamodel/command"
	"github.com/cybergarage/go-matter/matter/datamodel/conformance"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/store"
)

var (
	// ErrUnknownCluster is returned for a cluster the catalog does not
	// define.
	ErrUnknownCluster = errors.New("device: the cluster is not in the catalog")
	// ErrClusterExists is returned when a cluster is added to an endpoint
	// twice.
	ErrClusterExists = errors.New("device: the endpoint has the cluster already")
	// ErrUnknownFeature is returned for a feature the cluster does not
	// define.
	ErrUnknownFeature = errors.New("device: the cluster has no such feature")
	// ErrUnknownName is returned for an attribute, a command or an event
	// the cluster does not define.
	ErrUnknownName = errors.New("device: the cluster has no such element")
	// ErrNotAllowed is returned for an element the cluster's conformance
	// disallows with its features, or which is provisional.
	ErrNotAllowed = errors.New("device: the cluster's conformance does not allow the element")
	// ErrInvalidAttributeValue is returned when Set is given a value the
	// attribute's type does not take.
	ErrInvalidAttributeValue = errors.New("device: invalid attribute value")
	// ErrUnsupportedAttribute is returned for an attribute the dynamic
	// clusters do not serve: a global one, or a fabric-scoped structure
	// which is not in a list.
	ErrUnsupportedAttribute = errors.New("device: the attribute is not supported")
	// ErrNoDefault is returned by SetDefaults for a mandatory attribute
	// which has no default the catalog gives or its type has, such as a
	// list of at least one entry: the application sets it.
	ErrNoDefault = errors.New("device: the attribute has no default: the application sets it")
	// ErrNoValue is returned by Get for an attribute which has not been
	// set.
	ErrNoValue = errors.New("device: the attribute has no value")
)

const (
	featureMapAttribute      im.AttributeID = 0xFFFC
	clusterRevisionAttribute im.AttributeID = 0xFFFD
	firstGlobalAttribute     im.AttributeID = 0xF000
	provisionalMaturity                     = "provisional"
	requestSource                           = "client"
	responseSource                          = "server"
)

// Fields are the values of the fields of a command or an event, or of the
// members of a structure, by name.
type Fields = map[string]any

// ClusterOption configures a cluster AddCluster adds.
type ClusterOption func(*clusterOptions)

type clusterOptions struct {
	features    []string
	featureMap  uint32
	provisional bool
	allowed     []string
}

// WithFeatureMap gives the features of a cluster as its FeatureMap
// reports them, such as a real device's: each bit set names a feature the
// cluster defines.
func WithFeatureMap(featureMap uint32) ClusterOption {
	return func(o *clusterOptions) {
		o.featureMap |= featureMap
	}
}

// WithFeatures gives the features of a cluster, by name or by code, such
// as "Lighting" or "LT" for Level Control; the FeatureMap reports them.
func WithFeatures(features ...string) ClusterOption {
	return func(o *clusterOptions) {
		o.features = append(o.features, features...)
	}
}

// WithProvisional allows the provisional elements of a cluster, which the
// SDK marks provisional; without it, they are refused like disallowed
// ones, as is a provisional cluster.
func WithProvisional() ClusterOption {
	return func(o *clusterOptions) {
		o.provisional = true
	}
}

// WithAllowed serves elements of a cluster, by name, although its
// conformance disallows them with the cluster's features, and Problems
// does not report them. It is for where the data model is stricter than
// the devices and the certification tests: the SDK 1.6.1's XML disallows
// Level Control's MinLevel with the Lighting feature, which the SDK's
// lighting-app serves and TC-LVL-2.1, 4.1 and 9.1 read.
func WithAllowed(names ...string) ClusterOption {
	return func(o *clusterOptions) {
		o.allowed = append(o.allowed, names...)
	}
}

// WithCatalog gives the data model catalog the device's dynamic clusters
// are built from, instead of the one datamodel.Load decodes when the
// first is added.
func WithCatalog(c *datamodel.Catalog) Option {
	return func(d *Device) error {
		d.catalogOnce.Do(func() { d.catalog = c })
		return nil
	}
}

// Catalog returns the data model catalog the device builds its dynamic
// clusters from.
func (d *Device) Catalog() (*datamodel.Catalog, error) {
	d.catalogOnce.Do(func() {
		d.catalog, d.catalogErr = datamodel.Load()
	})
	return d.catalog, d.catalogErr
}

// Cluster is a server cluster of an endpoint, built at run time from the
// definition the data model catalog has of it (M4 of v1.1): its
// attributes are values the application sets, checked against their
// types, and its commands and events are named as the catalog names them.
// It serves FeatureMap and ClusterRevision; the server computes the
// other global attributes from what is registered.
//
// A value is given as command.Field's EncodeValue takes it, and returned
// as Decode returns it: a uint64 for an unsigned integer, an enumeration
// or a bitmap, an int64, a float64, a string, a []byte, a []any for a list
// and a Fields for a structure, nil for null.
type Cluster struct {
	ep          ClusterHost
	def         datamodel.Cluster
	catalog     *datamodel.Catalog
	featureMap  uint32
	provisional bool
	// allowed are the elements WithAllowed names, in lower case.
	allowed map[string]bool

	mu         sync.Mutex
	values     map[im.AttributeID]any
	fields     map[im.AttributeID]command.Field
	writers    map[im.AttributeID]WriteHandler
	registered map[im.AttributeID]bool
	persistent map[im.AttributeID]bool
	computed   map[im.AttributeID]func() any
	// fabricRemoval reports whether the cluster removes the entries of a
	// removed fabric from its fabric-scoped lists.
	fabricRemoval bool
}

type clusterKey struct {
	endpoint im.EndpointID
	cluster  im.ClusterID
}

// AddCluster adds the server cluster the catalog names name, such as
// "Level Control", to the endpoint.
func (ep *Endpoint) AddCluster(name string, opts ...ClusterOption) (*Cluster, error) {
	catalog, err := ep.device.Catalog()
	if err != nil {
		return nil, err
	}
	def, ok := catalog.ClusterByName(name)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownCluster, name)
	}
	return ep.addCluster(catalog, def, opts)
}

// AddClusterByID adds the server cluster with the ID to the endpoint.
func (ep *Endpoint) AddClusterByID(id im.ClusterID, opts ...ClusterOption) (*Cluster, error) {
	catalog, err := ep.device.Catalog()
	if err != nil {
		return nil, err
	}
	def, ok := catalog.Cluster(id)
	if !ok {
		return nil, fmt.Errorf("%w: 0x%04X", ErrUnknownCluster, uint32(id))
	}
	return ep.addCluster(catalog, def, opts)
}

// Cluster returns the cluster AddCluster added to the endpoint by name,
// as the catalog writes it, in any case.
func (ep *Endpoint) Cluster(name string) (*Cluster, bool) {
	ep.device.mu.Lock()
	defer ep.device.mu.Unlock()
	for key, c := range ep.device.clusters {
		if c != nil && key.endpoint == ep.id && strings.EqualFold(c.def.Name, name) {
			return c, true
		}
	}
	return nil, false
}

// ClusterByID returns the cluster AddCluster added to the endpoint by ID.
func (ep *Endpoint) ClusterByID(id im.ClusterID) (*Cluster, bool) {
	ep.device.mu.Lock()
	defer ep.device.mu.Unlock()
	c, ok := ep.device.clusters[clusterKey{endpoint: ep.id, cluster: id}]
	return c, ok && c != nil
}

// ClusterHost is where a Cluster serves its attributes, commands and
// events: an endpoint of a device, as *Endpoint is, or a test's stand-in
// for one.
type ClusterHost interface {
	// ID returns the endpoint's number.
	ID() im.EndpointID
	HandleAttribute(cluster im.ClusterID, attribute im.AttributeID, r im.AttributeReader, opts ...im.HandlerOption)
	HandleAttributeRead(cluster im.ClusterID, attribute im.AttributeID, h im.AttributeReadHandler, opts ...im.HandlerOption)
	HandleAttributeWrite(cluster im.ClusterID, attribute im.AttributeID, h im.AttributeWriteHandler, opts ...im.HandlerOption)
	HandleCommand(cluster im.ClusterID, command im.CommandID, h im.CommandHandler, opts ...im.HandlerOption)
	NotifyAttributeChanged(cluster im.ClusterID, attribute im.AttributeID)
	// HandleEvent declares an event of a cluster; EmitEvent emits one.
	HandleEvent(cluster im.ClusterID, event im.EventID, opts ...im.HandlerOption)
	EmitEvent(cluster im.ClusterID, event im.EventID, priority im.EventPriority, data im.EventWriter, opts ...im.EventOption) (uint64, error)
	// AcceptedCommands returns the commands registered for a cluster.
	AcceptedCommands(cluster im.ClusterID) []im.CommandID
	// AccessingFabric returns the fabric index a session accesses on.
	AccessingFabric(sess im.SecureSession) uint8
	// HandleFabricRemoved registers h for the fabrics RemoveFabric removes.
	HandleFabricRemoved(h func(fabricIndex uint8))
	// Catalog returns the catalog the cluster is defined in.
	Catalog() (*datamodel.Catalog, error)
	// AttributeStore returns the store of the nonvolatile attributes, if
	// there is one.
	AttributeStore() (store.AttributeStore, bool)
}

// NewCluster serves the cluster the catalog names name on host, as
// Endpoint.AddCluster does, without the endpoint knowing of it: for the
// cluster servers built on a Cluster, such as those of
// matter/device/cluster, whatever their host.
func NewCluster(host ClusterHost, name string, opts ...ClusterOption) (*Cluster, error) {
	catalog, err := host.Catalog()
	if err != nil {
		return nil, err
	}
	def, ok := catalog.ClusterByName(name)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownCluster, name)
	}
	return newCluster(host, catalog, def, opts)
}

func (ep *Endpoint) addCluster(catalog *datamodel.Catalog, def datamodel.Cluster, opts []ClusterOption) (*Cluster, error) {
	key := clusterKey{endpoint: ep.id, cluster: def.ID}
	d := ep.device
	d.mu.Lock()
	if _, ok := d.clusters[key]; ok {
		d.mu.Unlock()
		return nil, fmt.Errorf("%w: %s on endpoint %d", ErrClusterExists, def.Name, ep.id)
	}
	// Reserved, so that two AddCluster calls cannot both build it.
	d.clusters[key] = nil
	d.mu.Unlock()
	c, err := newCluster(ep, catalog, def, opts)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		delete(d.clusters, key)
		return nil, err
	}
	d.clusters[key] = c
	return c, nil
}

func newCluster(host ClusterHost, catalog *datamodel.Catalog, def datamodel.Cluster, opts []ClusterOption) (*Cluster, error) {
	var o clusterOptions
	for _, opt := range opts {
		opt(&o)
	}
	if def.Definition.Property("apiMaturity") == provisionalMaturity && !o.provisional {
		return nil, fmt.Errorf("%w: %s is provisional", ErrNotAllowed, def.Name)
	}
	featureMap, err := featureMapOf(def, o.features, o.provisional)
	if err != nil {
		return nil, err
	}
	if o.featureMap != 0 {
		known, err := definedFeatures(def)
		if err != nil {
			return nil, err
		}
		if unknown := o.featureMap &^ known; unknown != 0 {
			return nil, fmt.Errorf("%w: %s has no feature of FeatureMap bits 0x%X", ErrUnknownFeature, def.Name, unknown)
		}
		featureMap |= o.featureMap
	}
	c := &Cluster{
		ep:          host,
		def:         def,
		catalog:     catalog,
		featureMap:  featureMap,
		provisional: o.provisional,
		allowed:     map[string]bool{},
		mu:          sync.Mutex{},
		values:      map[im.AttributeID]any{},
		fields:      map[im.AttributeID]command.Field{},
		writers:     map[im.AttributeID]WriteHandler{},
		registered:  map[im.AttributeID]bool{},
		persistent:  map[im.AttributeID]bool{},
		computed:    map[im.AttributeID]func() any{},

		fabricRemoval: false,
	}
	for _, name := range o.allowed {
		c.allowed[strings.ToLower(name)] = true
	}
	if err := c.declareEvents(); err != nil {
		return nil, err
	}
	host.HandleAttribute(def.ID, featureMapAttribute, func(enc tlv.Encoder, tag tlv.Tag) im.Status {
		enc.PutUnsigned4(tag, c.featureMap)
		return im.StatusSuccess
	})
	host.HandleAttribute(def.ID, clusterRevisionAttribute, func(enc tlv.Encoder, tag tlv.Tag) im.Status {
		enc.PutUnsigned2(tag, def.Revision)
		return im.StatusSuccess
	})
	return c, nil
}

// featureMapOf returns the FeatureMap of the features, by name or code.
func featureMapOf(def datamodel.Cluster, names []string, provisional bool) (uint32, error) {
	features, err := conformance.Features(def)
	if err != nil {
		return 0, err
	}
	var fm uint32
	for _, name := range names {
		found := false
		for _, f := range features {
			if !sameName(f.Name, name) && !strings.EqualFold(f.Code, name) {
				continue
			}
			if f.Definition.Property("apiMaturity") == provisionalMaturity && !provisional {
				return 0, fmt.Errorf("%w: %s feature %s is provisional", ErrNotAllowed, def.Name, f.Name)
			}
			fm |= 1 << f.Bit
			found = true
		}
		if !found {
			return 0, fmt.Errorf("%w: %s has no feature %q", ErrUnknownFeature, def.Name, name)
		}
	}
	return fm, nil
}

// matterConditions are the conformance conditions of a Matter device: the
// Matter condition holds (Matter Core 7.3.2).
func matterConditions() map[string]bool {
	return map[string]bool{"Matter": true}
}

// definedFeatures returns the FeatureMap bits a cluster defines.
func definedFeatures(def datamodel.Cluster) (uint32, error) {
	features, err := conformance.Features(def)
	if err != nil {
		return 0, err
	}
	var fm uint32
	for _, f := range features {
		fm |= 1 << f.Bit
	}
	return fm, nil
}

// sameName reports whether two names are the same in any case, with or
// without spaces: "HueAndSaturation" names the feature "Hue And
// Saturation".
func sameName(a, b string) bool {
	return strings.EqualFold(strings.ReplaceAll(a, " ", ""), strings.ReplaceAll(b, " ", ""))
}

// ID returns the cluster's ID.
func (c *Cluster) ID() im.ClusterID {
	return c.def.ID
}

// Name returns the cluster's name, as the catalog writes it.
func (c *Cluster) Name() string {
	return c.def.Name
}

// Definition returns the catalog's definition of the cluster.
func (c *Cluster) Definition() datamodel.Cluster {
	return c.def
}

// FeatureMap returns the features of the cluster.
func (c *Cluster) FeatureMap() uint32 {
	return c.featureMap
}

// HasFeature reports whether the cluster has a feature, by name or code.
func (c *Cluster) HasFeature(name string) bool {
	fm, err := featureMapOf(c.def, []string{name}, true)
	return err == nil && c.featureMap&fm == fm
}

// allowedContext is the conformance context in which an element may be
// present: the cluster's features, with every element present, so that
// only the features disallow one.
func (c *Cluster) allowedContext() (conformance.Context, error) {
	all := map[uint32]bool{}
	for _, a := range c.def.Attributes {
		all[uint32(a.ID)] = true
	}
	commands := map[uint32]bool{}
	for _, cmd := range c.def.Commands {
		commands[uint32(cmd.ID)] = true
	}
	events := map[uint32]bool{}
	evs, err := conformance.Events(c.def)
	if err != nil {
		return conformance.Context{}, err
	}
	for _, e := range evs {
		events[e.ID] = true
	}
	in := conformance.Instance{FeatureMap: c.featureMap, Attributes: all, Commands: commands, Events: events, Values: nil, Conditions: matterConditions()}
	return in.Context(c.def)
}

// allow returns ErrNotAllowed when the conformance of the element def
// defines disallows it with the cluster's features, or it is provisional
// and the cluster was not added WithProvisional.
func (c *Cluster) allow(kind, name string, def datamodel.Element) error {
	ctx, err := c.allowedContext()
	if err != nil {
		return err
	}
	r, err := conformance.Evaluate(def, ctx)
	if err != nil {
		return err
	}
	provisional := r.Kind == conformance.Provisional || def.Property("apiMaturity") == provisionalMaturity
	switch {
	case r.Kind == conformance.Disallowed && c.allowed[strings.ToLower(name)]:
	case r.Kind == conformance.Disallowed:
		return fmt.Errorf("%w: %s %s %s", ErrNotAllowed, c.def.Name, kind, name)
	case provisional && !c.provisional:
		return fmt.Errorf("%w: %s %s %s is provisional", ErrNotAllowed, c.def.Name, kind, name)
	}
	return nil
}

func (c *Cluster) attribute(name string) (datamodel.Attribute, error) {
	for _, a := range c.def.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a, nil
		}
	}
	for _, g := range c.catalog.Globals {
		if strings.EqualFold(g.Name, name) {
			return datamodel.Attribute{}, fmt.Errorf("%w: %s is a global attribute", ErrUnsupportedAttribute, g.Name)
		}
	}
	return datamodel.Attribute{}, fmt.Errorf("%w: %s has no attribute %q", ErrUnknownName, c.def.Name, name)
}

func (c *Cluster) attributeByID(id im.AttributeID) (datamodel.Attribute, error) {
	if firstGlobalAttribute <= id {
		return datamodel.Attribute{}, fmt.Errorf("%w: 0x%04X is a global attribute", ErrUnsupportedAttribute, uint32(id))
	}
	a, ok := c.def.Attribute(id)
	if !ok {
		return a, fmt.Errorf("%w: %s has no attribute 0x%04X", ErrUnknownName, c.def.Name, uint32(id))
	}
	return a, nil
}

// field returns the field of an attribute, checking that the cluster may
// have it.
func (c *Cluster) field(a datamodel.Attribute) (command.Field, error) {
	c.mu.Lock()
	f, ok := c.fields[a.ID]
	c.mu.Unlock()
	if ok {
		return f, nil
	}
	if firstGlobalAttribute <= a.ID {
		return f, fmt.Errorf("%w: %s is a global attribute", ErrUnsupportedAttribute, a.Name)
	}
	if err := c.allow("attribute", a.Name, a.Definition); err != nil {
		return f, err
	}
	f, err := command.AttributeField(c.catalog, c.def.ID, a.ID)
	if err != nil {
		return f, err
	}
	if f.FabricScoped {
		return f, fmt.Errorf("%w: %s is a fabric-scoped structure, not a list of them", ErrUnsupportedAttribute, a.Name)
	}
	c.mu.Lock()
	c.fields[a.ID] = f
	c.mu.Unlock()
	return f, nil
}

// Set sets the value of an attribute, by name, and reports the change to
// the subscriptions. The first Set of an attribute adds it to the cluster
// (its AttributeList), writable if the catalog says it is.
func (c *Cluster) Set(name string, v any) error {
	a, err := c.attribute(name)
	if err != nil {
		return err
	}
	return c.set(a, v)
}

// SetByID sets the value of an attribute, by ID, as Set does.
func (c *Cluster) SetByID(id im.AttributeID, v any) error {
	a, err := c.attributeByID(id)
	if err != nil {
		return err
	}
	return c.set(a, v)
}

func (c *Cluster) set(a datamodel.Attribute, v any) error {
	f, err := c.field(a)
	if err != nil {
		return err
	}
	normalized, err := normalize(f, v)
	if err == nil && fabricScopedList(f) {
		err = checkFabricIndexes(normalized)
	}
	if err != nil {
		return fmt.Errorf("%w: %s %s: %w", ErrInvalidAttributeValue, c.def.Name, a.Name, err)
	}
	c.mu.Lock()
	c.values[a.ID] = normalized
	first := !c.registered[a.ID]
	c.registered[a.ID] = true
	persistent := c.persistent[a.ID]
	c.mu.Unlock()
	if first {
		c.register(a, f)
	}
	c.ep.NotifyAttributeChanged(c.def.ID, a.ID)
	if persistent {
		return c.save(a, f, normalized)
	}
	return nil
}

// normalize returns a value as Decode returns it, checking it against
// the field.
func normalize(f command.Field, v any) (any, error) {
	enc := tlv.NewEncoder()
	if err := f.EncodeValue(enc, tlv.NewAnonymousTag(), v); err != nil {
		return nil, err
	}
	dec := tlv.NewDecoderWithBytes(enc.Bytes())
	if !dec.Next() {
		return nil, dec.Error()
	}
	return f.Decode(dec, dec.Element())
}

// Get returns the value of an attribute, by name.
func (c *Cluster) Get(name string) (any, error) {
	a, err := c.attribute(name)
	if err != nil {
		return nil, err
	}
	return c.get(a)
}

// GetByID returns the value of an attribute, by ID.
func (c *Cluster) GetByID(id im.AttributeID) (any, error) {
	a, err := c.attributeByID(id)
	if err != nil {
		return nil, err
	}
	return c.get(a)
}

func (c *Cluster) get(a datamodel.Attribute) (any, error) {
	c.mu.Lock()
	compute := c.computed[a.ID]
	v, ok := c.values[a.ID]
	c.mu.Unlock()
	if compute != nil {
		return compute(), nil
	}
	if !ok {
		return nil, fmt.Errorf("%w: %s %s", ErrNoValue, c.def.Name, a.Name)
	}
	return v, nil
}

// register serves an attribute's reads, and its writes if it is
// writable.
func (c *Cluster) register(a datamodel.Attribute, f command.Field) {
	read := privilegeOf(a.Definition, "read", im.PrivilegeView)
	if fabricScopedList(f) {
		c.registerFabricScoped(a, f, read)
	} else {
		c.registerRead(a, f, read)
	}
	if !a.Writable {
		return
	}
	write := privilegeOf(a.Definition, "write", im.DefaultWritePrivilege)
	timed := a.Definition.Property("mustUseTimedWrite") == "true"
	c.ep.HandleAttributeWrite(c.def.ID, a.ID, func(req *im.AttributeWriteRequest) im.Status {
		return c.write(a, f, timed, req)
	}, im.WithPrivilege(write))
}

func (c *Cluster) registerRead(a datamodel.Attribute, f command.Field, read im.Privilege) {
	c.ep.HandleAttribute(c.def.ID, a.ID, func(enc tlv.Encoder, tag tlv.Tag) im.Status {
		c.mu.Lock()
		v, compute := c.values[a.ID], c.computed[a.ID]
		c.mu.Unlock()
		if compute != nil {
			v = compute()
		}
		if err := f.EncodeValue(enc, tag, v); err != nil {
			return im.StatusFailure
		}
		return im.StatusSuccess
	}, im.WithPrivilege(read))
}

// WriteHandler is told of a write of an attribute by a peer, with the
// value written as Get returns it, before it is stored; a status other
// than StatusSuccess refuses the write with that status.
type WriteHandler func(req *im.AttributeWriteRequest, value any) im.Status

// HandleWrite registers h for the writes of an attribute, by name, which
// is checked against the attribute's type and constraints first.
func (c *Cluster) HandleWrite(name string, h WriteHandler) error {
	a, err := c.attribute(name)
	if err != nil {
		return err
	}
	if !a.Writable {
		return fmt.Errorf("%w: %s %s is not writable", ErrNotAllowed, c.def.Name, a.Name)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writers[a.ID] = h
	return nil
}

func (c *Cluster) write(a datamodel.Attribute, f command.Field, timed bool, req *im.AttributeWriteRequest) im.Status {
	if timed && !req.Timed {
		return im.StatusNeedsTimedInteraction
	}
	dec, elem, err := req.Decoder()
	if err != nil {
		return im.StatusInvalidAction
	}
	written := f
	if req.Append {
		if f.Kind != command.KindList {
			return im.StatusInvalidAction
		}
		written = *f.Elem
	}
	v, err := written.Decode(dec, elem)
	if err != nil {
		return im.StatusInvalidDataType
	}
	c.mu.Lock()
	old := c.values[a.ID]
	persistent := c.persistent[a.ID]
	c.mu.Unlock()
	if fabricScopedList(f) {
		fabric := c.ep.AccessingFabric(req.Session)
		if fabric == 0 {
			return im.StatusUnsupportedAccess
		}
		v = withFabricEntries(old, v, fabric, req.Append)
	} else if req.Append {
		entries, _ := old.([]any)
		v = append(append([]any{}, entries...), v)
	}
	// Encoding checks the bounds Decode does not.
	v, err = normalize(f, v)
	if err != nil {
		return im.StatusConstraintError
	}
	c.mu.Lock()
	h := c.writers[a.ID]
	c.mu.Unlock()
	if h != nil {
		if status := h(req, v); status != im.StatusSuccess {
			return status
		}
	}
	if persistent {
		if err := c.save(a, f, v); err != nil {
			return im.StatusFailure
		}
	}
	c.mu.Lock()
	c.values[a.ID] = v
	c.mu.Unlock()
	return im.StatusSuccess
}

// privilegeOf returns the privilege the access element of a definition
// gives an operation, such as <access op="write" privilege="manage"/>.
func privilegeOf(def datamodel.Element, op string, otherwise im.Privilege) im.Privilege {
	for _, access := range def.NamedChildren("access") {
		if access.Property("op") != op {
			continue
		}
		p := access.Property("privilege")
		if p == "" {
			p = access.Property("role")
		}
		switch p {
		case "view":
			return im.PrivilegeView
		case "operate":
			return im.PrivilegeOperate
		case "manage":
			return im.PrivilegeManage
		case "administer":
			return im.PrivilegeAdminister
		}
	}
	return otherwise
}

// Require checks that the cluster defines and may have each element named,
// an attribute, a command or an event, so that a misspelt name is found
// when the cluster is set up rather than when it is used.
func (c *Cluster) Require(names ...string) error {
	var errs []error
	for _, name := range names {
		if err := c.require(name); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Cluster) require(name string) error {
	if a, err := c.attribute(name); err == nil {
		_, err := c.field(a)
		return err
	}
	for _, cmd := range c.def.Commands {
		if strings.EqualFold(cmd.Name, name) {
			return c.allow("command", cmd.Name, cmd.Definition)
		}
	}
	for _, ev := range c.def.Definition.NamedChildren("event") {
		if strings.EqualFold(ev.Property("name"), name) {
			return c.allow("event", ev.Property("name"), ev)
		}
	}
	return fmt.Errorf("%w: %s has no element %q", ErrUnknownName, c.def.Name, name)
}

// Problems returns how the cluster, with the attributes set and the
// commands handled so far, does not conform to its definition (Matter
// Core 7.3), such as a mandatory attribute which has no value yet.
func (c *Cluster) Problems() ([]conformance.Problem, error) {
	in := conformance.Instance{
		FeatureMap: c.featureMap,
		Attributes: map[uint32]bool{},
		Commands:   map[uint32]bool{},
		Events:     map[uint32]bool{},
		Values:     map[string]int64{},
		Conditions: matterConditions(),
	}
	c.mu.Lock()
	for id, v := range c.values {
		in.Attributes[uint32(id)] = true
		if a, ok := c.def.Attribute(id); ok {
			switch n := v.(type) {
			case uint64:
				in.Values[a.Name] = int64(n) //nolint:gosec // conformance compares small values
			case int64:
				in.Values[a.Name] = n
			}
		}
	}
	for id := range c.computed {
		in.Attributes[uint32(id)] = true
	}
	c.mu.Unlock()
	// The attributes a handler registered on the endpoint serves, such as
	// Scenes Management's FabricSceneInfo, are there too.
	if served, ok := c.ep.(attributeServer); ok {
		for _, id := range served.servedAttributes(c.def.ID) {
			in.Attributes[uint32(id)] = true
		}
	}
	for _, id := range c.ep.AcceptedCommands(c.def.ID) {
		in.Commands[uint32(id)] = true
	}
	evs, err := conformance.Events(c.def)
	if err != nil {
		return nil, err
	}
	for _, e := range evs {
		if c.allow("event", e.Name, e.Definition) == nil {
			in.Events[e.ID] = true
		}
	}
	problems, err := conformance.Check(c.def, in)
	if err != nil || len(c.allowed) == 0 {
		return problems, err
	}
	kept := problems[:0]
	for _, p := range problems {
		if !c.allowed[strings.ToLower(p.Name)] {
			kept = append(kept, p)
		}
	}
	return kept, nil
}

// SetPersistent makes an attribute nonvolatile, by name, such as
// StartUpOnOff: it sets the value stored for it before, or initial when
// none is stored, and stores the value each Set and write gives it from
// then on, in the device's store when that is a store.AttributeStore (the
// built-in one is), in memory only otherwise.
func (c *Cluster) SetPersistent(name string, initial any) error {
	a, err := c.attribute(name)
	if err != nil {
		return err
	}
	f, err := c.field(a)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.persistent[a.ID] = true
	c.mu.Unlock()
	if stored, ok := c.load(a, f); ok {
		return c.set(a, stored)
	}
	return c.set(a, initial)
}

// attributeStore returns the store of the device's nonvolatile
// attributes, if it has one.
func (c *Cluster) attributeStore() (store.AttributeStore, bool) {
	return c.ep.AttributeStore()
}

// load returns the value stored for an attribute, if one is and it is
// valid still; one which is not is logged and ignored.
func (c *Cluster) load(a datamodel.Attribute, f command.Field) (any, bool) {
	s, ok := c.attributeStore()
	if !ok {
		return nil, false
	}
	b, ok, err := s.LoadAttribute(uint16(c.ep.ID()), uint32(c.def.ID), uint32(a.ID))
	if err != nil || !ok {
		if err != nil {
			log.Warnf("device: %s %s: %v", c.def.Name, a.Name, err)
		}
		return nil, false
	}
	dec := tlv.NewDecoderWithBytes(b)
	if !dec.Next() {
		log.Warnf("device: %s %s: the stored value is empty", c.def.Name, a.Name)
		return nil, false
	}
	v, err := f.Decode(dec, dec.Element())
	if err == nil {
		v, err = normalize(f, v)
	}
	if err != nil {
		log.Warnf("device: %s %s: the stored value is ignored: %v", c.def.Name, a.Name, err)
		return nil, false
	}
	return v, true
}

// save stores the value of a nonvolatile attribute.
func (c *Cluster) save(a datamodel.Attribute, f command.Field, v any) error {
	s, ok := c.attributeStore()
	if !ok {
		return nil
	}
	enc := tlv.NewEncoder()
	if err := f.EncodeValue(enc, tlv.NewAnonymousTag(), v); err != nil {
		return err
	}
	if err := s.SaveAttribute(uint16(c.ep.ID()), uint32(c.def.ID), uint32(a.ID), enc.Bytes()); err != nil {
		return fmt.Errorf("device: %s %s: %w", c.def.Name, a.Name, err)
	}
	return nil
}

// SetDefaults sets each attribute the cluster's conformance makes
// mandatory with its features, and which has no value yet, to the default
// the catalog gives it, or otherwise to null if it is nullable, to the
// least value its type and constraints take, an empty list, or a
// structure of such members. It returns ErrNoDefault for those which have
// none, such as the SupportedModes of a Mode cluster, which the
// application sets.
func (c *Cluster) SetDefaults() error {
	ctx, err := c.allowedContext()
	if err != nil {
		return err
	}
	var errs []error
	for _, a := range c.def.Attributes {
		if firstGlobalAttribute <= a.ID {
			continue
		}
		c.mu.Lock()
		_, has := c.values[a.ID]
		c.mu.Unlock()
		if has {
			continue
		}
		r, err := conformance.Evaluate(a.Definition, ctx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if r.Kind != conformance.Mandatory {
			continue
		}
		f, err := c.field(a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := c.set(a, defaultValue(a.Definition, f)); err != nil {
			errs = append(errs, fmt.Errorf("%w: %w", ErrNoDefault, err))
		}
	}
	return errors.Join(errs...)
}

// defaultValue returns the default of an attribute: the catalog's, if it
// is valid, or the zero value of its field.
func defaultValue(def datamodel.Element, f command.Field) any {
	if d := def.Property("default"); d != "" {
		if _, err := normalize(f, d); err == nil {
			return d
		}
	}
	if f.Nullable {
		return nil
	}
	return zeroValue(f)
}

// zeroValue returns the least value a field takes.
func zeroValue(f command.Field) any {
	switch f.Kind {
	case command.KindBool:
		return false
	case command.KindUnsigned:
		return f.UMin
	case command.KindSigned:
		if f.Min < 0 && 0 <= f.Max {
			return int64(0)
		}
		return f.Min
	case command.KindFloat:
		return float64(0)
	case command.KindEnum:
		if len(f.Choices) != 0 {
			return f.Choices[0].Value
		}
		return uint64(0)
	case command.KindBitmap:
		return uint64(0)
	case command.KindString:
		return ""
	case command.KindOctets:
		return []byte{}
	case command.KindList:
		return []any{}
	case command.KindStruct:
		members := Fields{}
		for _, m := range f.Members {
			if m.Optional {
				continue
			}
			if m.Nullable {
				members[m.Name] = nil
			} else {
				members[m.Name] = zeroValue(m)
			}
		}
		return members
	}
	return nil
}

// Compute serves an attribute, by name, whose value compute gives when it
// is read, such as IdentifyTime, which counts down: the value is not
// reported when it changes by itself, only when Changed says so, as for
// an attribute whose changes are omitted from the reports. compute is
// called with no lock of the cluster held; a value its type does not
// take fails the read.
func (c *Cluster) Compute(name string, compute func() any) error {
	a, err := c.attribute(name)
	if err != nil {
		return err
	}
	f, err := c.field(a)
	if err != nil {
		return err
	}
	if fabricScopedList(f) {
		return fmt.Errorf("%w: %s %s is fabric-scoped", ErrUnsupportedAttribute, c.def.Name, a.Name)
	}
	c.mu.Lock()
	c.computed[a.ID] = compute
	first := !c.registered[a.ID]
	c.registered[a.ID] = true
	c.mu.Unlock()
	if first {
		c.register(a, f)
	}
	return nil
}

// Changed reports an attribute, by name, to the subscriptions, for one
// Compute serves.
func (c *Cluster) Changed(name string) error {
	a, err := c.attribute(name)
	if err != nil {
		return err
	}
	c.ep.NotifyAttributeChanged(c.def.ID, a.ID)
	return nil
}
