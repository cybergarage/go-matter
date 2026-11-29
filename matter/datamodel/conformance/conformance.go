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

// Package conformance evaluates the conformance of the elements of the
// data model catalog (Matter Core 7.3): whether a feature, an attribute, a
// command or an event is mandatory, optional, provisional, deprecated or
// disallowed, given the features a cluster instance supports, the elements
// it has and the values of its attributes.
//
// It reads the conformance the SDK's ZAP XML writes: mandatoryConform,
// optionalConform (with its choice), provisionalConform, deprecateConform,
// disallowConform, describedConform and otherwiseConform, over feature,
// attribute, command and condition terms, and, or, not, and comparisons
// with literals, attribute values and the cluster revision.
package conformance

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cybergarage/go-matter/matter/datamodel"
)

// Kind is the conformance of an element (Matter Core 7.3).
type Kind int

const (
	// Mandatory: the element is required.
	Mandatory Kind = iota
	// Optional: the element may be present.
	Optional
	// Provisional: the element is not yet certifiable; it may be present
	// but nothing may rely on it.
	Provisional
	// Deprecated: the element should not be present.
	Deprecated
	// Disallowed: the element must not be present.
	Disallowed
	// Described: the specification describes the conformance in prose,
	// which is not evaluated.
	Described
	// Undetermined: the conformance depends on what the context does not
	// tell, such as the value of an attribute.
	Undetermined
)

func (k Kind) String() string {
	switch k {
	case Mandatory:
		return "mandatory"
	case Optional:
		return "optional"
	case Provisional:
		return "provisional"
	case Deprecated:
		return "deprecated"
	case Disallowed:
		return "disallowed"
	case Described:
		return "described"
	default:
		return "undetermined"
	}
}

// Context is what a conformance expression is evaluated against: the
// features, elements and attribute values of a cluster instance. A name
// is the one the XML writes: a feature's code or name, an element's name.
type Context struct {
	// Features holds the features the instance supports.
	Features map[string]bool
	// Attributes, Commands and Events hold the elements the instance has.
	Attributes map[string]bool
	Commands   map[string]bool
	Events     map[string]bool
	// Values holds the values of the instance's attributes, for the
	// comparisons; one which is not there leaves the conformance
	// Undetermined.
	Values map[string]int64
	// Conditions holds the conditions which hold, such as "Matter".
	Conditions map[string]bool
	// Revision is the cluster's revision, for the comparisons with the
	// "current" revision.
	Revision uint16
}

// Result is the conformance of an element in a context.
type Result struct {
	Kind Kind
	// Choice names the group of optional elements this one belongs to,
	// of which the instance must have exactly one, or Min or more when
	// More is set (7.3.5, Choice Conformance).
	Choice string
	More   bool
	Min    int
}

// ErrUnsupported is returned for a conformance the package does not know.
var ErrUnsupported = errors.New("conformance: unsupported")

// errUndetermined is a term which the context does not tell.
var errUndetermined = errors.New("conformance: undetermined")

// The names the XML writes.
const (
	mandatoryConformTag = "mandatoryConform"
	optionalConformTag  = "optionalConform"
	featureTag          = "feature"
	attributeTag        = "attribute"
	commandTag          = "command"
	eventTag            = "event"
	trueValue           = "true"
)

var conformTags = map[string]bool{
	mandatoryConformTag:  true,
	optionalConformTag:   true,
	"provisionalConform": true,
	"deprecateConform":   true,
	"disallowConform":    true,
	"describedConform":   true,
	"otherwiseConform":   true,
}

// Of returns the conformance element of a definition, if it has one.
func Of(def datamodel.Element) (datamodel.Element, bool) {
	for _, child := range def.Children {
		if conformTags[child.Name] {
			return child, true
		}
	}
	return datamodel.Element{}, false
}

// Evaluate returns the conformance of the element def defines (a feature,
// an attribute, a command or an event) in ctx. A definition without a
// conformance is optional when it is marked optional="true", and
// mandatory otherwise, as the SDK reads it.
func Evaluate(def datamodel.Element, ctx Context) (Result, error) {
	conform, ok := Of(def)
	if !ok {
		if def.Property("optional") == trueValue {
			return Result{Kind: Optional, Choice: "", More: false, Min: 0}, nil
		}
		return Result{Kind: Mandatory, Choice: "", More: false, Min: 0}, nil
	}
	r, applies, err := evaluateConform(conform, ctx)
	switch {
	case errors.Is(err, errUndetermined):
		return Result{Kind: Undetermined, Choice: "", More: false, Min: 0}, nil
	case err != nil:
		return Result{}, err
	case !applies:
		// 7.3.1: an element whose expression is false is disallowed.
		return Result{Kind: Disallowed, Choice: "", More: false, Min: 0}, nil
	}
	return r, nil
}

// evaluateConform evaluates one conformance element, and reports whether
// it applies: a mandatory or optional conformance applies when its
// expression holds, the others always.
func evaluateConform(e datamodel.Element, ctx Context) (Result, bool, error) {
	r := Result{Kind: Mandatory, Choice: "", More: false, Min: 0}
	switch e.Name {
	case mandatoryConformTag, optionalConformTag:
		if e.Name == optionalConformTag {
			r.Kind = Optional
			r.Choice = e.Property("choice")
			r.More = e.Property("more") == trueValue
			if v := e.Property("min"); v != "" {
				n, err := strconv.Atoi(v)
				if err != nil {
					return r, false, fmt.Errorf("%w: choice minimum %q", ErrUnsupported, v)
				}
				r.Min = n
			}
		}
		terms := e.Children
		if len(terms) == 0 {
			return r, true, nil
		}
		if 1 < len(terms) {
			return r, false, fmt.Errorf("%w: %s with %d terms", ErrUnsupported, e.Name, len(terms))
		}
		holds, err := evaluateTerm(terms[0], ctx)
		return r, holds, err
	case "provisionalConform":
		r.Kind = Provisional
	case "deprecateConform":
		r.Kind = Deprecated
	case "disallowConform":
		r.Kind = Disallowed
	case "describedConform":
		r.Kind = Described
	case "otherwiseConform":
		// 7.3.6: the first conformance which applies.
		for _, child := range e.Children {
			cr, applies, err := evaluateConform(child, ctx)
			if err != nil {
				return cr, false, err
			}
			if applies {
				return cr, true, nil
			}
		}
		return r, false, nil
	default:
		return r, false, fmt.Errorf("%w: %s", ErrUnsupported, e.Name)
	}
	return r, true, nil
}

// evaluateTerm evaluates a boolean term of an expression.
func evaluateTerm(e datamodel.Element, ctx Context) (bool, error) {
	switch e.Name {
	case featureTag:
		return ctx.Features[e.Property("name")], nil
	case attributeTag:
		return ctx.Attributes[e.Property("name")], nil
	case commandTag:
		return ctx.Commands[e.Property("name")], nil
	case eventTag:
		return ctx.Events[e.Property("name")], nil
	case "condition":
		return ctx.Conditions[e.Property("name")], nil
	case "andTerm", "orTerm":
		and := e.Name == "andTerm"
		undetermined := false
		for _, child := range e.Children {
			v, err := evaluateTerm(child, ctx)
			if errors.Is(err, errUndetermined) {
				undetermined = true
				continue
			}
			if err != nil {
				return false, err
			}
			if v != and {
				// A false term decides an and, a true one an or.
				return v, nil
			}
		}
		if undetermined {
			return false, errUndetermined
		}
		return and, nil
	case "notTerm":
		if len(e.Children) != 1 {
			return false, fmt.Errorf("%w: notTerm with %d terms", ErrUnsupported, len(e.Children))
		}
		v, err := evaluateTerm(e.Children[0], ctx)
		return !v, err
	case "greaterTerm", "greaterOrEqualTerm":
		if len(e.Children) != 2 {
			return false, fmt.Errorf("%w: %s with %d operands", ErrUnsupported, e.Name, len(e.Children))
		}
		a, err := operand(e.Children[0], ctx)
		if err != nil {
			return false, err
		}
		b, err := operand(e.Children[1], ctx)
		if err != nil {
			return false, err
		}
		if e.Name == "greaterTerm" {
			return a > b, nil
		}
		return a >= b, nil
	default:
		return false, fmt.Errorf("%w: term %s", ErrUnsupported, e.Name)
	}
}

// operand returns the value of an operand of a comparison: a literal, the
// value of an attribute, or a revision, "current" for the cluster's.
func operand(e datamodel.Element, ctx Context) (int64, error) {
	switch e.Name {
	case "literal":
		return parseNumber(e.Property("value"))
	case "revision":
		if v := e.Property("value"); v != "current" {
			return parseNumber(v)
		}
		return int64(ctx.Revision), nil
	case attributeTag:
		v, ok := ctx.Values[e.Property("name")]
		if !ok {
			return 0, errUndetermined
		}
		return v, nil
	default:
		return 0, fmt.Errorf("%w: operand %s", ErrUnsupported, e.Name)
	}
}

func parseNumber(s string) (int64, error) {
	base := 10
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		base, s = 16, s[2:]
	}
	v, err := strconv.ParseInt(s, base, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: number %q", ErrUnsupported, s)
	}
	return v, nil
}
