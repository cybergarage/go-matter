// Copyright (C) 2026 The go-matter Authors. Licensed under the Apache License, Version 2.0.

// Package command builds the fields of a command request from the datamodel
// catalog: it describes the fields of a command, validates values against
// them, and encodes the CommandFields structure of a CommandDataIB.
//
// The catalog describes a schema, not a device: a command which encodes here
// may still be absent from a node's AcceptedCommandList, or refused by its
// access control.
package command

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

var (
	// ErrUnknownCommand is returned when the catalog has no request command
	// with the cluster and command ID.
	ErrUnknownCommand = errors.New("unknown command")
	// ErrUnknownField is returned for a value whose name is not a field of
	// the command.
	ErrUnknownField = errors.New("unknown field")
	// ErrMissingField is returned when a mandatory field has no value.
	ErrMissingField = errors.New("missing field")
	// ErrInvalidValue is returned for a value a field does not accept.
	ErrInvalidValue = errors.New("invalid value")
	// ErrUnsupportedField is returned for a value of a field whose type
	// this package cannot encode, such as a list or a structure.
	ErrUnsupportedField = errors.New("unsupported field type")
	// ErrInvalidSchema is returned when the definition of a command in the
	// catalog cannot be interpreted.
	ErrInvalidSchema = errors.New("invalid command definition")
)

// Kind is the way the value of a field is encoded.
type Kind int

const (
	// KindUnsupported is a field this package cannot encode.
	KindUnsupported Kind = iota
	// KindBool is a boolean.
	KindBool
	// KindUnsigned is an unsigned integer.
	KindUnsigned
	// KindSigned is a signed integer.
	KindSigned
	// KindEnum is an unsigned integer which takes one of the Choices.
	KindEnum
	// KindBitmap is an unsigned integer made of the bits of the Choices.
	KindBitmap
	// KindString is a UTF-8 string.
	KindString
	// KindOctets is an octet string.
	KindOctets
	// KindFloat is a single or double precision floating point number.
	KindFloat
	// KindList is a list of values of the type of Elem.
	KindList
	// KindStruct is a structure of the Members.
	KindStruct
)

// String returns the name of the kind.
func (k Kind) String() string {
	switch k {
	case KindBool:
		return "bool"
	case KindUnsigned:
		return "unsigned"
	case KindSigned:
		return "signed"
	case KindEnum:
		return "enum"
	case KindBitmap:
		return "bitmap"
	case KindString:
		return "string"
	case KindOctets:
		return "octets"
	case KindFloat:
		return "float"
	case KindList:
		return "list"
	case KindStruct:
		return "struct"
	case KindUnsupported:
		return "unsupported"
	default:
		return "unknown"
	}
}

// Choice is a named value of an enumeration, or a named mask of a bitmap.
type Choice struct {
	Name  string
	Value uint64
}

// Field describes one field of a command request.
type Field struct {
	// ID is the context tag of the field in the CommandFields structure.
	ID uint8
	// Name is the name of the field in the SDK definition.
	Name string
	// Type is the name of the type in the SDK definition.
	Type string
	// Kind is how a value is encoded.
	Kind Kind
	// Bits is the width of an integer, enumeration or bitmap.
	Bits int
	// Nullable reports whether the field accepts null.
	Nullable bool
	// Optional reports whether the field may be left out.
	Optional bool
	// Min and Max bound a KindSigned value.
	Min, Max int64
	// UMin and UMax bound a KindUnsigned value.
	UMin, UMax uint64
	// MinLength and MaxLength bound the length in bytes of a KindString
	// or KindOctets value; MaxLength is -1 when the definition sets none.
	MinLength, MaxLength int
	// Choices are the values of a KindEnum, or the masks of a KindBitmap.
	Choices []Choice
	// Unsupported says why the field is of KindUnsupported.
	Unsupported string
	// Elem is the type of the entries of a KindList, whose MinLength and
	// MaxLength bound the number of entries.
	Elem *Field
	// Members are the fields of a KindStruct, in the order of their IDs.
	Members []Field
	// FabricScoped reports whether a KindStruct is fabric-scoped, which
	// gives it the FabricIndex member (Matter Core 7.13.6); a value to
	// encode may leave it out.
	FabricScoped bool
	// FabricSensitive reports whether a member of a fabric-scoped
	// structure is fabric-sensitive: a read by another fabric does not see
	// it (Matter Core 7.13.7).
	FabricSensitive bool
}

// Schema describes a command request and its fields, in the order of
// their IDs.
type Schema struct {
	ClusterID   im.ClusterID
	ClusterName string
	CommandID   im.CommandID
	CommandName string
	// Timed reports whether the command has to be sent as a timed invoke.
	// 8.7.2. Timed Interaction.
	Timed  bool
	Fields []Field
}

const (
	trueText        = "true"
	nullText        = "null"
	requestSource   = "client"
	argElement      = "arg"
	itemElement     = "item"
	fieldElement    = "field"
	atomicKind      = "atomic"
	enumKind        = "enum"
	bitmapKind      = "bitmap"
	booleanType     = "boolean"
	structKind      = "struct"
	maxFieldID      = 0xFF
	noMaximumLength = -1
	// fabricIndexFieldID is the FabricIndex member of a fabric-scoped
	// structure (Matter Core 7.13.6).
	fabricIndexFieldID = 0xFE
	// maxDepth bounds how deeply structures and lists nest.
	maxDepth = 8
)

// New returns the schema of the request command of a cluster.
func New(catalog *datamodel.Catalog, clusterID im.ClusterID, commandID im.CommandID) (*Schema, error) {
	return newSchema(catalog, clusterID, commandID, requestSource)
}

func newSchema(catalog *datamodel.Catalog, clusterID im.ClusterID, commandID im.CommandID, source string) (*Schema, error) {
	cluster, ok := catalog.Cluster(clusterID)
	if !ok {
		return nil, fmt.Errorf("%w: cluster 0x%04X is not in the catalog", ErrUnknownCommand, uint32(clusterID))
	}
	cmd, ok := cluster.Command(commandID, source)
	if !ok {
		direction := "request"
		if source == responseSource {
			direction = "response"
		}
		return nil, fmt.Errorf("%w: %s (0x%04X) has no %s command 0x%02X in the catalog", ErrUnknownCommand, cluster.Name, uint32(clusterID), direction, uint32(commandID))
	}
	s := &Schema{
		ClusterID:   clusterID,
		ClusterName: cluster.Name,
		CommandID:   commandID,
		CommandName: cmd.Name,
		Timed:       cmd.Timed,
	}
	seen := map[uint8]bool{}
	args := cmd.Definition.NamedChildren(argElement)
	positional := idsCollide(args)
	for index, arg := range args {
		if positional {
			arg = withoutID(arg)
		}
		f, err := newField(catalog, clusterID, arg, index)
		if err != nil {
			return nil, fmt.Errorf("%w: %s %s: %w", ErrInvalidSchema, cluster.Name, cmd.Name, err)
		}
		if seen[f.ID] {
			return nil, fmt.Errorf("%w: %s %s: duplicate field ID %d", ErrInvalidSchema, cluster.Name, cmd.Name, f.ID)
		}
		seen[f.ID] = true
		s.Fields = append(s.Fields, f)
	}
	sort.SliceStable(s.Fields, func(i, j int) bool { return s.Fields[i].ID < s.Fields[j].ID })
	return s, nil
}

// Field returns the field with the name, ignoring case.
func (s *Schema) Field(name string) (Field, bool) {
	for _, f := range s.Fields {
		if strings.EqualFold(f.Name, name) {
			return f, true
		}
	}
	return Field{}, false
}

func parseUnsigned(s string, bits int) (uint64, error) {
	s = strings.TrimSpace(s)
	base := 10
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		base = 16
		s = s[2:]
	}
	return strconv.ParseUint(s, base, bits)
}

// parseSigned parses a signed bound. A hexadecimal one may be written as
// the two's complement of the type's width, such as 0xC000000000000001,
// -2^62+1, for the power_mw minimum of the SDK 1.6.1.
func parseSigned(s string, bits int) (int64, error) {
	s = strings.TrimSpace(s)
	sign := ""
	if strings.HasPrefix(s, "-") {
		sign = "-"
		s = s[1:]
	}
	base := 10
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		base = 16
		s = s[2:]
	}
	n, err := strconv.ParseInt(sign+s, base, bits)
	if err == nil || base != 16 || sign != "" {
		return n, err
	}
	u, uerr := strconv.ParseUint(s, 16, bits)
	if uerr != nil {
		return n, err
	}
	// Sign-extend the bits-wide two's complement.
	shift := 64 - bits
	return int64(u<<shift) >> shift, nil // nolint: gosec // a two's complement
}

func boolProperty(e datamodel.Element, name string) (bool, error) {
	switch e.Property(name) {
	case "", "false":
		return false, nil
	case trueText:
		return true, nil
	default:
		return false, fmt.Errorf("unsupported %s value", name)
	}
}

// idsCollide reports whether the fields of a command are numbered by id
// only, and two have the same: the SDK 1.6.1 numbers the three fields of
// Thermostat's AtomicRequest all id 0, which are 0, 1 and 2 by their
// position, as the specification numbers them.
func idsCollide(args []datamodel.Element) bool {
	seen := map[string]bool{}
	for _, arg := range args {
		if arg.Property("fieldId") != "" {
			return false
		}
		id := arg.Property("id")
		if id == "" {
			continue
		}
		if seen[id] {
			return true
		}
		seen[id] = true
	}
	return false
}

// withoutID returns a copy of a field's definition without its id, which
// is then numbered by its position.
func withoutID(arg datamodel.Element) datamodel.Element {
	attrs := make([]datamodel.XMLAttribute, 0, len(arg.Attributes))
	for _, a := range arg.Attributes {
		if a.Name != "id" {
			attrs = append(attrs, a)
		}
	}
	arg.Attributes = attrs
	return arg
}

// unsupportedSuffix ends why a field of an unknown kind is left out.
const unsupportedSuffix = " fields are not supported"

// fieldID returns the context tag of a command field. The SDK files write it
// as fieldId or as id; a file which writes neither numbers the fields by
// their position.
func fieldID(arg datamodel.Element, index int) (uint8, error) {
	text := arg.Property("fieldId")
	if text == "" {
		text = arg.Property("id")
	}
	if text == "" {
		if index > maxFieldID {
			return 0, errors.New("too many fields")
		}
		return uint8(index), nil
	}
	id, err := parseUnsigned(text, 8)
	if err != nil {
		return 0, fmt.Errorf("field ID %q", text)
	}
	return uint8(id), nil
}

func unsignedMax(bits int) uint64 {
	if bits >= 64 {
		return math.MaxUint64
	}
	return (uint64(1) << bits) - 1
}

func newField(catalog *datamodel.Catalog, clusterID im.ClusterID, arg datamodel.Element, index int) (Field, error) {
	return newFieldAt(catalog, clusterID, arg, index, 0)
}

// NewField returns the field a definition describes: a command's arg, a
// structure's item or an event's field, the index-th of its parent,
// numbered by its position when its definition gives no ID.
func NewField(catalog *datamodel.Catalog, clusterID im.ClusterID, def datamodel.Element, index int) (Field, error) {
	return newField(catalog, clusterID, def, index)
}

func newFieldAt(catalog *datamodel.Catalog, clusterID im.ClusterID, arg datamodel.Element, index, depth int) (Field, error) {
	f := Field{Name: arg.Property("name"), Type: arg.Property("type"), MaxLength: noMaximumLength}
	if f.Name == "" || f.Type == "" {
		return f, errors.New("field name or type missing")
	}
	var err error
	if f.ID, err = fieldID(arg, index); err != nil {
		return f, fmt.Errorf("%s: %w", f.Name, err)
	}
	if f.Nullable, err = boolProperty(arg, "isNullable"); err != nil {
		return f, fmt.Errorf("%s: %w", f.Name, err)
	}
	if f.Optional, err = boolProperty(arg, "optional"); err != nil {
		return f, fmt.Errorf("%s: %w", f.Name, err)
	}
	if f.FabricSensitive, err = boolProperty(arg, "isFabricSensitive"); err != nil {
		return f, fmt.Errorf("%s: %w", f.Name, err)
	}
	array, err := boolProperty(arg, "array")
	if err != nil {
		return f, fmt.Errorf("%s: %w", f.Name, err)
	}
	if array {
		return listField(catalog, clusterID, f, f.Type, arg, depth)
	}
	if err := setType(catalog, clusterID, &f, f.Type, depth); err != nil {
		return f, fmt.Errorf("%s: %w", f.Name, err)
	}
	if err := setBounds(&f, arg); err != nil {
		return f, fmt.Errorf("%s: %w", f.Name, err)
	}
	return f, nil
}

// listField makes f a list of entries of the type entryType. The bounds
// of the definition bound the number of entries.
func listField(catalog *datamodel.Catalog, clusterID im.ClusterID, f Field, entryType string, def datamodel.Element, depth int) (Field, error) {
	if maxDepth <= depth {
		return f, fmt.Errorf("%s: lists and structures nest too deeply", f.Name)
	}
	elem := Field{ID: 0, Name: f.Name, Type: entryType, MaxLength: noMaximumLength}
	if err := setType(catalog, clusterID, &elem, entryType, depth+1); err != nil {
		return f, fmt.Errorf("%s: %w", f.Name, err)
	}
	f.Kind = KindList
	f.Elem = &elem
	if err := setLengths(&f, def); err != nil {
		return f, fmt.Errorf("%s: %w", f.Name, err)
	}
	return f, nil
}

// setType sets the kind of f from the type of the name.
func setType(catalog *datamodel.Catalog, clusterID im.ClusterID, f *Field, name string, depth int) error {
	typ, ok := catalog.Type(name, clusterID)
	if !ok {
		// ZAP type names are case-insensitive: the Unit Testing cluster
		// writes LONG_CHAR_STRING for long_char_string.
		typ, ok = catalog.Type(strings.ToLower(name), clusterID)
	}
	if !ok {
		f.Unsupported = "the type " + name + " is not in the catalog"
		return nil
	}
	switch typ.Kind {
	case atomicKind:
		return setAtomic(f, typ.Definition)
	case enumKind, bitmapKind:
		return setChoices(f, catalog, clusterID, typ)
	case structKind:
		return setMembers(f, catalog, clusterID, typ, depth)
	default:
		f.Unsupported = typ.Kind + unsupportedSuffix
		return nil
	}
}

// setMembers makes f a structure of the items of typ, and of FabricIndex
// when typ is fabric-scoped.
func setMembers(f *Field, catalog *datamodel.Catalog, clusterID im.ClusterID, typ datamodel.TypeDefinition, depth int) error {
	if maxDepth <= depth {
		return errors.New("lists and structures nest too deeply")
	}
	f.Kind = KindStruct
	scoped, err := boolProperty(typ.Definition, "isFabricScoped")
	if err != nil {
		return err
	}
	f.FabricScoped = scoped
	seen := map[uint8]bool{}
	items := typ.Definition.NamedChildren(itemElement)
	positional := idsCollide(items)
	for index, item := range items {
		if positional {
			item = withoutID(item)
		}
		m, err := newFieldAt(catalog, clusterID, item, index, depth+1)
		if err != nil {
			return fmt.Errorf("%s: %w", typ.Name, err)
		}
		if seen[m.ID] {
			return fmt.Errorf("%s: duplicate field ID %d", typ.Name, m.ID)
		}
		seen[m.ID] = true
		f.Members = append(f.Members, m)
	}
	if scoped && !seen[fabricIndexFieldID] {
		f.Members = append(f.Members, Field{
			ID: fabricIndexFieldID, Name: "FabricIndex", Type: "fabric_idx", Kind: KindUnsigned, Bits: 8,
			Optional: true, UMax: unsignedMax(8), MaxLength: noMaximumLength,
		})
	}
	sort.SliceStable(f.Members, func(i, j int) bool { return f.Members[i].ID < f.Members[j].ID })
	return nil
}

// setAtomic classifies an SDK atomic type. The SDK gives a size to every
// integer type, marks the signed ones, and marks strings as composite.
func setAtomic(f *Field, def datamodel.Element) error {
	name := def.Property("name")
	switch name {
	case booleanType:
		f.Kind = KindBool
		return nil
	case "char_string", "long_char_string":
		f.Kind = KindString
		return nil
	case "octet_string", "long_octet_string":
		f.Kind = KindOctets
		return nil
	case "single":
		f.Kind, f.Bits = KindFloat, 32
		return nil
	case "double":
		f.Kind, f.Bits = KindFloat, 64
		return nil
	}
	if def.Property("composite") == trueText {
		f.Unsupported = name + " fields are not supported"
		return nil
	}
	size, err := strconv.Atoi(def.Property("size"))
	if err != nil || size < 1 || size > 8 {
		f.Unsupported = name + " fields are not supported"
		return nil //nolint:nilerr
	}
	f.Bits = size * 8
	if def.Property("signed") == trueText {
		f.Kind = KindSigned
		f.Min, f.Max = math.MinInt64, math.MaxInt64
		if f.Bits < 64 {
			f.Min = -(int64(1) << (f.Bits - 1))
			f.Max = (int64(1) << (f.Bits - 1)) - 1
		}
		return nil
	}
	f.Kind = KindUnsigned
	f.UMax = unsignedMax(f.Bits)
	return nil
}

func setChoices(f *Field, catalog *datamodel.Catalog, clusterID im.ClusterID, typ datamodel.TypeDefinition) error {
	base, ok := catalog.Type(typ.Definition.Property("type"), clusterID)
	if !ok || base.Kind != atomicKind {
		return fmt.Errorf("unknown base type of %s", typ.Name)
	}
	size, err := strconv.Atoi(base.Definition.Property("size"))
	if err != nil || size < 1 || size > 8 {
		return fmt.Errorf("unknown width of %s", typ.Name)
	}
	f.Bits = size * 8
	f.UMax = unsignedMax(f.Bits)
	element, property := itemElement, "value"
	f.Kind = KindEnum
	if typ.Kind == bitmapKind {
		element, property = fieldElement, "mask"
		f.Kind = KindBitmap
	}
	for _, child := range typ.Definition.NamedChildren(element) {
		v, err := parseUnsigned(child.Property(property), f.Bits)
		if err != nil {
			return fmt.Errorf("unresolved entry %s of %s", child.Property("name"), typ.Name)
		}
		f.Choices = append(f.Choices, Choice{Name: child.Property("name"), Value: v})
	}
	if f.Kind == KindEnum && len(f.Choices) == 0 {
		return fmt.Errorf("%s has no values", typ.Name)
	}
	return nil
}

// setBounds applies the min, max, minLength and length properties of a field.
// The bounds of an enumeration or a bitmap come from its entries instead.
func setBounds(f *Field, arg datamodel.Element) error {
	switch f.Kind {
	case KindSigned:
		if v := arg.Property("min"); v != "" {
			n, err := parseSigned(v, f.Bits)
			if err != nil || n < f.Min {
				return errors.New("unresolved minimum")
			}
			f.Min = n
		}
		if v := arg.Property("max"); v != "" {
			n, err := parseSigned(v, f.Bits)
			if err != nil || n > f.Max {
				return errors.New("unresolved maximum")
			}
			f.Max = n
		}
		if f.Min > f.Max {
			return errors.New("empty range")
		}
	case KindUnsigned:
		if v := arg.Property("min"); v != "" {
			n, err := parseUnsigned(v, 64)
			if err != nil {
				return errors.New("unresolved minimum")
			}
			f.UMin = n
		}
		if v := arg.Property("max"); v != "" {
			n, err := parseUnsigned(v, 64)
			if err != nil || n > f.UMax {
				return errors.New("unresolved maximum")
			}
			// A maximum of 0 with a minimum of 0 is no range but a
			// placeholder: the SDK's Illuminance Measurement gives
			// MeasuredValue max="0", whose range is MinMeasuredValue to
			// MaxMeasuredValue (Matter Application Cluster 2.2.5.1). The
			// type's maximum stays.
			if n != 0 || f.UMin != 0 {
				f.UMax = n
			}
		}
		if f.UMin > f.UMax {
			return errors.New("empty range")
		}
	case KindString, KindOctets:
		return setLengths(f, arg)
	case KindUnsupported, KindBool, KindEnum, KindBitmap, KindFloat, KindList, KindStruct:
	}
	return nil
}

// setLengths applies the minLength and length properties: the length in
// bytes of a string, or the number of entries of a list.
func setLengths(f *Field, def datamodel.Element) error {
	if v := def.Property("minLength"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return errors.New("unresolved minimum length")
		}
		f.MinLength = n
	}
	if v := def.Property("length"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < f.MinLength {
			return errors.New("unresolved maximum length")
		}
		f.MaxLength = n
	}
	return nil
}
