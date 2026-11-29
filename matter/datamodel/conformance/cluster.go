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
	"sort"
	"strconv"

	"github.com/cybergarage/go-matter/matter/datamodel"
)

// Feature is a feature a cluster defines (Matter Core 7.18.2.3, FeatureMap).
type Feature struct {
	Bit        uint8
	Code       string
	Name       string
	Definition datamodel.Element
}

// Features returns the features a cluster defines, by bit.
func Features(cl datamodel.Cluster) ([]Feature, error) {
	var features []Feature
	group, ok := cl.Definition.Child("features")
	if !ok {
		return nil, nil
	}
	for _, f := range group.NamedChildren(featureTag) {
		bit, err := strconv.ParseUint(f.Property("bit"), 10, 5)
		if err != nil {
			return nil, fmt.Errorf("%w: feature %q of %s has bit %q", ErrUnsupported, f.Property("code"), cl.Name, f.Property("bit"))
		}
		features = append(features, Feature{Bit: uint8(bit), Code: f.Property("code"), Name: f.Property("name"), Definition: f})
	}
	sort.Slice(features, func(i, j int) bool { return features[i].Bit < features[j].Bit })
	return features, nil
}

// Event is an event a cluster defines.
type Event struct {
	ID         uint32
	Name       string
	Definition datamodel.Element
}

// Events returns the events a cluster defines.
func Events(cl datamodel.Cluster) ([]Event, error) {
	var events []Event
	for _, e := range cl.Definition.NamedChildren(eventTag) {
		id, err := parseNumber(e.Property("code"))
		if err != nil || id < 0 {
			return nil, fmt.Errorf("%w: event %q of %s has code %q", ErrUnsupported, e.Property("name"), cl.Name, e.Property("code"))
		}
		events = append(events, Event{ID: uint32(id), Name: e.Property("name"), Definition: e}) // nolint: gosec // an event ID
	}
	return events, nil
}

// Instance is a cluster as an endpoint serves it: the features of its
// FeatureMap, the elements it has, and, for the comparisons some
// conformances make, the values of attributes.
type Instance struct {
	FeatureMap uint32
	// Attributes, Commands and Events hold the IDs of the elements the
	// instance has; Commands the commands it accepts, as AcceptedCommandList
	// lists them.
	Attributes map[uint32]bool
	Commands   map[uint32]bool
	Events     map[uint32]bool
	// Values holds the values of attributes, by name.
	Values map[string]int64
	// Conditions holds the conditions which hold, such as "Matter".
	Conditions map[string]bool
}

// Problem is a way an instance does not conform to its cluster.
type Problem struct {
	Cluster string
	// Element is the kind of element: "feature", "attribute", "command"
	// or "event".
	Element string
	Name    string
	// Conformance is what the element's conformance requires.
	Conformance Kind
	Message     string
}

func (p Problem) String() string {
	return fmt.Sprintf("%s: %s %s: %s", p.Cluster, p.Element, p.Name, p.Message)
}

// Context returns the context of an instance of a cluster: the features of
// its FeatureMap, by code and by name, and its elements, by name.
func (in Instance) Context(cl datamodel.Cluster) (Context, error) {
	features, err := Features(cl)
	if err != nil {
		return Context{}, err
	}
	ctx := Context{
		Features:   map[string]bool{},
		Attributes: map[string]bool{},
		Commands:   map[string]bool{},
		Events:     map[string]bool{},
		Values:     in.Values,
		Conditions: in.Conditions,
		Revision:   cl.Revision,
	}
	for _, f := range features {
		if in.FeatureMap&(1<<f.Bit) != 0 {
			ctx.Features[f.Code] = true
			ctx.Features[f.Name] = true
		}
	}
	for _, a := range cl.Attributes {
		if in.Attributes[uint32(a.ID)] {
			ctx.Attributes[a.Name] = true
		}
	}
	for _, c := range cl.Commands {
		if c.Source == "client" && in.Commands[uint32(c.ID)] {
			ctx.Commands[c.Name] = true
		}
	}
	events, err := Events(cl)
	if err != nil {
		return Context{}, err
	}
	for _, e := range events {
		if in.Events[e.ID] {
			ctx.Events[e.Name] = true
		}
	}
	return ctx, nil
}

// element is one element of a cluster to check.
type element struct {
	kind       string
	name       string
	present    bool
	definition datamodel.Element
}

// Check returns how an instance does not conform to its cluster (7.3):
// a mandatory element it lacks, a disallowed one it has, a choice of
// optional elements it does not make, a FeatureMap bit the cluster does
// not define. Commands are the requests the cluster accepts. An element
// whose conformance is Undetermined or Described is not checked.
func Check(cl datamodel.Cluster, in Instance) ([]Problem, error) {
	ctx, err := in.Context(cl)
	if err != nil {
		return nil, err
	}
	features, err := Features(cl)
	if err != nil {
		return nil, err
	}
	var problems []Problem
	defined := uint32(0)
	var elements []element
	for _, f := range features {
		defined |= 1 << f.Bit
		elements = append(elements, element{kind: featureTag, name: f.Code, present: in.FeatureMap&(1<<f.Bit) != 0, definition: f.Definition})
	}
	if extra := in.FeatureMap &^ defined; extra != 0 {
		problems = append(problems, Problem{Cluster: cl.Name, Element: featureTag, Name: fmt.Sprintf("0x%08X", extra), Conformance: Disallowed, Message: "the FeatureMap sets bits the cluster does not define"})
	}
	for _, a := range cl.Attributes {
		elements = append(elements, element{kind: attributeTag, name: a.Name, present: in.Attributes[uint32(a.ID)], definition: a.Definition})
	}
	for _, c := range cl.Commands {
		if c.Source == "client" {
			elements = append(elements, element{kind: commandTag, name: c.Name, present: in.Commands[uint32(c.ID)], definition: c.Definition})
		}
	}
	events, err := Events(cl)
	if err != nil {
		return nil, err
	}
	for _, e := range events {
		elements = append(elements, element{kind: eventTag, name: e.Name, present: in.Events[e.ID], definition: e.Definition})
	}

	// choices counts the elements of each choice group the instance has.
	type choice struct {
		present, min int
		more         bool
		names        []string
	}
	choices := map[string]*choice{}
	for _, el := range elements {
		r, err := Evaluate(el.definition, ctx)
		if err != nil {
			return nil, fmt.Errorf("%s %s %s: %w", cl.Name, el.kind, el.name, err)
		}
		problem := Problem{Cluster: cl.Name, Element: el.kind, Name: el.name, Conformance: r.Kind, Message: ""}
		switch {
		case r.Kind == Mandatory && !el.present:
			problem.Message = "mandatory but missing"
		case r.Kind == Disallowed && el.present:
			problem.Message = "disallowed but present"
		}
		if problem.Message != "" {
			problems = append(problems, problem)
		}
		if r.Kind == Optional && r.Choice != "" {
			key := el.kind + "/" + r.Choice
			c, ok := choices[key]
			if !ok {
				c = &choice{present: 0, min: r.Min, more: r.More, names: nil}
				choices[key] = c
			}
			c.names = append(c.names, el.name)
			if el.present {
				c.present++
			}
		}
	}
	keys := make([]string, 0, len(choices))
	for key := range choices {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		c := choices[key]
		least := 1
		if c.more && 1 < c.min {
			least = c.min
		}
		ok := least <= c.present && (c.more || c.present == 1)
		if !ok {
			problems = append(problems, Problem{Cluster: cl.Name, Element: choiceKind(key), Name: fmt.Sprint(c.names), Conformance: Optional, Message: choiceMessage(c.more, least, c.present)})
		}
	}
	return problems, nil
}

func choiceKind(key string) string {
	for i := range key {
		if key[i] == '/' {
			return key[:i]
		}
	}
	return key
}

func choiceMessage(more bool, least, present int) string {
	if more {
		return fmt.Sprintf("a choice of at least %d, but %d present", least, present)
	}
	return fmt.Sprintf("a choice of exactly one, but %d present", present)
}
