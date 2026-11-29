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
	"strconv"
	"strings"

	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/datamodel/command"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// CommandRequest is a command a dynamic cluster received, with its fields
// decoded by the catalog's definition of the command.
type CommandRequest struct {
	*im.CommandRequest
	// Name is the command's name, as the catalog writes it.
	Name string
	// Fields are the command's fields present, by name, valued as Get
	// returns an attribute.
	Fields Fields
}

// Field returns the value of a field, by name, and whether it is present.
func (r *CommandRequest) Field(name string) (any, bool) {
	v, ok := r.Fields[name]
	return v, ok
}

// ClusterCommandHandler handles a command of a dynamic cluster.
type ClusterCommandHandler func(req *CommandRequest) im.CommandResult

// CommandOption configures how HandleCommand checks a command.
type CommandOption func(*commandOptions)

type commandOptions struct {
	constraints bool
}

// WithoutConstraintCheck leaves the constraints of a command's fields to
// its handler, for the commands whose cluster answers a field out of its
// constraints with a status in its response, such as Groups' AddGroup
// with GroupID 0. The fields are still decoded, and the mandatory ones
// required.
func WithoutConstraintCheck() CommandOption {
	return func(o *commandOptions) {
		o.constraints = false
	}
}

// HandleCommand registers h for a command the cluster accepts, by name,
// such as "MoveToLevel". The request is checked before h is called: a
// command needing a timed invoke without one is answered with
// NEEDS_TIMED_INTERACTION, fields which do not decode or lack a mandatory
// one with INVALID_COMMAND, and a value out of its constraints with
// CONSTRAINT_ERROR.
func (c *Cluster) HandleCommand(name string, h ClusterCommandHandler, opts ...CommandOption) error {
	cmd, ok := c.command(name, requestSource)
	if !ok {
		return fmt.Errorf("%w: %s has no command %q", ErrUnknownName, c.def.Name, name)
	}
	return c.handle(cmd, h, opts...)
}

// HandleAnyCommand registers h for every command the cluster's
// conformance allows with its features, as a bridge which relays them
// does.
func (c *Cluster) HandleAnyCommand(h ClusterCommandHandler) error {
	var errs []error
	for _, cmd := range c.def.Commands {
		if cmd.Source != requestSource || c.allow("command", cmd.Name, cmd.Definition) != nil {
			continue
		}
		if err := c.handle(cmd, h); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Cluster) command(name, source string) (datamodel.Command, bool) {
	for _, cmd := range c.def.Commands {
		if cmd.Source == source && strings.EqualFold(cmd.Name, name) {
			return cmd, true
		}
	}
	return datamodel.Command{}, false
}

func (c *Cluster) handle(cmd datamodel.Command, h ClusterCommandHandler, cmdOpts ...CommandOption) error {
	o := commandOptions{constraints: true}
	for _, opt := range cmdOpts {
		opt(&o)
	}
	if err := c.allow("command", cmd.Name, cmd.Definition); err != nil {
		return err
	}
	schema, err := command.New(c.catalog, c.def.ID, cmd.ID)
	if err != nil {
		return err
	}
	opts := []im.HandlerOption{im.WithPrivilege(privilegeOf(cmd.Definition, "invoke", im.DefaultInvokePrivilege))}
	if response := cmd.Definition.Property("response"); response != "" {
		resp, ok := c.command(response, responseSource)
		if !ok {
			return fmt.Errorf("%w: %s %s responds with %q", ErrUnknownName, c.def.Name, cmd.Name, response)
		}
		opts = append(opts, im.WithResponseCommand(resp.ID))
	}
	c.ep.HandleCommand(c.def.ID, cmd.ID, func(req *im.CommandRequest) im.CommandResult {
		if schema.Timed && !req.Timed {
			return im.CommandStatus(im.StatusNeedsTimedInteraction)
		}
		fields, status := decodeCommand(schema, req, o.constraints)
		if status != im.StatusSuccess {
			return im.CommandStatus(status)
		}
		return h(&CommandRequest{CommandRequest: req, Name: cmd.Name, Fields: fields})
	}, opts...)
	return nil
}

// decodeCommand decodes and checks the fields of a command.
func decodeCommand(schema *command.Schema, req *im.CommandRequest, constraints bool) (Fields, im.Status) {
	if len(req.Data) == 0 {
		if len(schema.Fields) == 0 {
			return Fields{}, im.StatusSuccess
		}
		return nil, im.StatusInvalidCommand
	}
	dec, err := req.Decoder()
	if err != nil {
		return nil, im.StatusInvalidCommand
	}
	fields, err := schema.Decode(dec, dec.Element())
	if err != nil {
		return nil, im.StatusInvalidCommand
	}
	if err := checkMandatory(schema, fields); err != nil {
		return nil, im.StatusInvalidCommand
	}
	if !constraints {
		return fields, im.StatusSuccess
	}
	// Encoding checks what decoding does not: the constraints.
	if _, err := schema.Encode(fields); err != nil {
		if errors.Is(err, command.ErrInvalidValue) {
			return nil, im.StatusConstraintError
		}
		return nil, im.StatusInvalidCommand
	}
	return fields, im.StatusSuccess
}

// checkMandatory checks that the fields of a command have its mandatory
// fields.
func checkMandatory(schema *command.Schema, fields Fields) error {
	for _, f := range schema.Fields {
		if _, ok := fields[f.Name]; !ok && !f.Optional {
			return fmt.Errorf("%w: %s", command.ErrMissingField, f.Name)
		}
	}
	return nil
}

// Response returns the result which answers a command with the response
// command named name and its fields, such as "AddGroupResponse".
func (c *Cluster) Response(name string, fields Fields) (im.CommandResult, error) {
	cmd, ok := c.command(name, responseSource)
	if !ok {
		return im.CommandStatus(im.StatusFailure), fmt.Errorf("%w: %s has no response %q", ErrUnknownName, c.def.Name, name)
	}
	schema, err := command.NewResponse(c.catalog, c.def.ID, cmd.ID)
	if err != nil {
		return im.CommandStatus(im.StatusFailure), err
	}
	b, err := schema.Encode(fields)
	if err != nil {
		return im.CommandStatus(im.StatusFailure), err
	}
	return im.CommandResponse(cmd.ID, b), nil
}

// declareEvents declares the events the cluster's conformance allows with
// its features, with the privilege reading them requires.
func (c *Cluster) declareEvents() error {
	for _, ev := range c.def.Definition.NamedChildren("event") {
		id, err := eventID(ev)
		if err != nil {
			return fmt.Errorf("%s event %s: %w", c.def.Name, ev.Property("name"), err)
		}
		if c.allow("event", ev.Property("name"), ev) != nil {
			continue
		}
		read := privilegeOf(ev, "read", im.DefaultReadPrivilege)
		c.ep.HandleEvent(c.def.ID, id, im.WithPrivilege(read))
	}
	return nil
}

func eventID(ev datamodel.Element) (im.EventID, error) {
	id, err := strconv.ParseUint(ev.Property("code"), 0, 32)
	if err != nil {
		return 0, err
	}
	return im.EventID(id), nil
}

// Emit emits an event of the cluster, by name, with its fields, such as
// "InitialPress" of Switch with Fields{"NewPosition": 1}, and returns its
// event number. A fabric-sensitive event is reported only to the fabric
// its FabricIndex field names.
func (c *Cluster) Emit(name string, fields Fields) (uint64, error) {
	for _, ev := range c.def.Definition.NamedChildren("event") {
		if !strings.EqualFold(ev.Property("name"), name) {
			continue
		}
		if err := c.allow("event", ev.Property("name"), ev); err != nil {
			return 0, err
		}
		return c.emit(ev, fields)
	}
	return 0, fmt.Errorf("%w: %s has no event %q", ErrUnknownName, c.def.Name, name)
}

func (c *Cluster) emit(ev datamodel.Element, fields Fields) (uint64, error) {
	id, err := eventID(ev)
	if err != nil {
		return 0, err
	}
	f, err := command.EventField(c.catalog, c.def.ID, id)
	if err != nil {
		return 0, err
	}
	// Encode once, to refuse bad fields before the event is numbered.
	if err := f.EncodeValue(tlv.NewEncoder(), tlv.NewAnonymousTag(), fields); err != nil {
		return 0, fmt.Errorf("%w: %s event %s: %w", ErrInvalidAttributeValue, c.def.Name, f.Name, err)
	}
	var opts []im.EventOption
	if ev.Property("isFabricSensitive") == "true" {
		fabric, ok := fabricIndexOf(fields)
		if !ok {
			return 0, fmt.Errorf("%w: %s event %s is fabric-sensitive: FabricIndex is needed", ErrInvalidAttributeValue, c.def.Name, f.Name)
		}
		opts = append(opts, im.WithEventFabricIndex(fabric))
	}
	return c.ep.EmitEvent(c.def.ID, id, eventPriority(ev.Property("priority")), func(enc tlv.Encoder, tag tlv.Tag) error {
		return f.EncodeValue(enc, tag, fields)
	}, opts...)
}

func fabricIndexOf(fields Fields) (uint8, bool) {
	switch v := fields["FabricIndex"].(type) {
	case int:
		return uint8(v), 0 < v && v < 255 //nolint:gosec // checked
	case uint8:
		return v, v != 0
	case uint64:
		return uint8(v), 0 < v && v < 255 //nolint:gosec // checked
	}
	return 0, false
}

func eventPriority(p string) im.EventPriority {
	switch p {
	case "debug":
		return im.EventPriorityDebug
	case "critical":
		return im.EventPriorityCritical
	default:
		return im.EventPriorityInfo
	}
}
