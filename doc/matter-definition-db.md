# Versioned Matter definition catalog (initial stage)

This separate change addresses [#11](https://github.com/cybergarage/go-matter/issues/11).
`matter/datamodel` is an offline metadata API. It adds no controller action, discovery,
credentials, TUI editor or change to existing protocol behavior.

## Official machine-readable sources and licensing

Matter has official machine-readable SDK definitions, but not a single unrestricted
MRA-equivalent dataset suitable for all redistribution uses. The official
[`data_model` specification/certification XML](https://github.com/project-chip/connectedhomeip/blob/v1.6.1.0/data_model/README.md)
is separate from SDK code generation. Individual files, e.g.
[`DoorLock.xml`](https://github.com/project-chip/connectedhomeip/blob/v1.6.1.0/data_model/1.6.1/clusters/DoorLock.xml),
carry CSA internal-use-only and publication/modification/derivative restrictions.
That tree is **not** an input to this public catalog.

This catalog imports the SDK ZAP tree's XML files which its input manifest,
[`zcl.json`](https://github.com/project-chip/connectedhomeip/blob/3bcdd56ba54fb88b2afb4bfef575014671df7aa7/src/app/zap-templates/zcl/zcl.json),
lists, each individually Apache-2.0-marked: 155 files, every cluster of the SDK, the
device types (`matter-devices.xml`), the shared types and the global attributes. The
pinned source is SDK `v1.6.1.0`, commit `3bcdd56ba54fb88b2afb4bfef575014671df7aa7`.
Two files the manifest lists are not imported: `clusters-extensions.xml`, which extends
standard clusters with test-vendor attributes, and `laundry-washer-controls-cluster.xml`,
which is absent from the tree at this commit (`washer-controls-cluster.xml` defines the
cluster). The manifest's `excluded` entries record why.

Original licensed snapshots, SHA-256 checksums, paths and source SHA are under
[`matter/datamodel/internal/upstream`](../matter/datamodel/internal/upstream).
See [copyright/license notices](../matter/datamodel/NOTICE.md). No restricted XML,
private specification checkout, Alchemy installation or network is needed to regenerate.
The SDK `.matter` IDL conversion is not used: its
[parser](https://github.com/project-chip/connectedhomeip/blob/v1.6.1.0/scripts/py_matter_idl/matter/idl/zapxml/handlers/handlers.py)
is not a lossless carrier for the device-type/conformance metadata needed here.

**Metadata SDK 1.6.1 is not protocol support for Matter 1.6.1.** The library's current
protocol target remains 1.5. Revision differences must be checked during future
runtime matching; catalog presence never enables a controller operation.

## Coverage and API

The catalog contains exactly:

| Metadata | Coverage |
| --- | --- |
| Cluster schemas | 157 clusters, every cluster of the SDK 1.6.1, including its test and provisional ones (provisional conformance is kept, not evaluated) |
| Application device profiles | 98 SDK entries, including SDK test/vendor entries; every cluster they include is in the catalog, by `ClusterByName` (case is ignored: the device types write "Wake On LAN" for the cluster "Wake on LAN") |
| Types | 697 atomic/enum/bitmap/struct definitions across the audited inputs |
| Global attributes | ClusterRevision, FeatureMap, AttributeList, AcceptedCommandList, GeneratedCommandList |

Atomic SDK type IDs are **not** Matter TLV type codes. Type names, widths, signedness,
fields, list entry types and SDK descriptions remain in their source metadata.
Provisional conditions and test/vendor definitions are preserved, not treated as
mandatory supported operations. `VendorSpecific` marks the application device-ID
vendor namespace; provisional/conformance information remains in `Definition`.

```go
catalog, err := datamodel.Load() // independently owned catalog; no I/O or network
if err != nil { /* handle corrupted embedded data */ }
cluster, found := catalog.Cluster(0x0006)
if found {
    attribute, exists := cluster.Attribute(0x4003)
    // attribute.Type == "StartUpOnOffEnum", Writable == true, Nullable == true
    _ = attribute
    _ = exists
    command, acceptedSchema := cluster.Command(0x01, "client")
    _ = command
    _ = acceptedSchema // schema direction, NOT observed device acceptance
}
```

`Catalog.DeviceType`, `Catalog.Type` (cluster-specific before global), and
`Catalog.GlobalAttribute` provide other lookups. Unknown numeric IDs return
`found=false`, allowing a UI to retain its numeric fallback.

Every indexed item carries `Definition`, an ordered XML metadata tree. Its
`Property`, `Child` and `NamedChildren` helpers expose exact declared constraints,
access privileges, response/argument fields, feature/conformance trees, timed
invoke flags and available fabric-related metadata. Full audited document trees
are also retained. Conditions, units and bounds are not evaluated or inferred.
Missing properties are not promises of protocol-default applicability. XML comments
and formatting remain in the original snapshots, not in the normalized semantic tree.

Example: OnOff attribute is readonly; On/Off/Toggle are client commands.
StartUpOnOff is a writable nullable enum with Manage write privilege and Lighting
feature conformance. Door Lock timed invoke and Temperature Measurement nullable
bounds are fixture-tested. There is no automatic permission decision.

## Command fields from the catalog

[`matter/datamodel/command`](../matter/datamodel/command) turns the definition of a
request command into a typed list of fields, validates values against it and
encodes the CommandFields structure to pass to `Node.Invoke`:

```go
schema, err := command.New(catalog, 0x0008, 0x00) // Level Control MoveToLevel
if err != nil { /* command.ErrUnknownCommand: not in the catalog */ }
fields, err := schema.Encode(map[string]any{
    "Level": 127, "TransitionTime": 10, "OptionsMask": 0, "OptionsOverride": 0,
})
if err != nil { /* ErrMissingField, ErrUnknownField, ErrInvalidValue, ... */ }
resp, err := node.Invoke(ctx, endpoint, schema.ClusterID, schema.CommandID, fields)
```

A value is given in its Go type or as text, so the same call serves a command line
(`matterctl any invoke --field Level=127`) and a decoded JSON body. Checked are the
width of the type, the declared `min`/`max` and length bounds, the values of an
enumeration, the bits of a bitmap, nullability and mandatory fields. Every type of
the catalog is supported: a list is given as a slice, a structure as a
`map[string]any` of its members by name, a float as a number, nested to eight
levels; a fabric-scoped structure has the implicit optional FabricIndex member (254).
`Schema.Timed` says that the command needs a timed invoke; conformance and access
privileges are not evaluated, and a command which encodes may still be absent from
a node's AcceptedCommandList.

The same fields describe the other elements of a cluster, and decode as well as
encode:

```go
acl, _ := command.AttributeField(catalog, 0x001F, 0x0000) // Access Control ACL
_ = acl.EncodeValue(enc, tlv.NewAnonymousTag(), []any{entry})
value, err := acl.Decode(dec, dec.Element()) // []any of map[string]any

changed, _ := command.EventField(catalog, 0x001F, 0x00)   // AccessControlEntryChanged
added, _ := command.NewResponse(catalog, 0x0004, 0x00)    // Groups AddGroupResponse
values, err := added.Decode(dec, dec.Element())           // map[string]any
```

A decoded value is `nil` for null, a `bool`, a `uint64` for an unsigned integer,
an enumeration or a bitmap, an `int64`, a `float64`, a `string`, a `[]byte`, a
`[]any` or a `map[string]any`; a structure member the catalog does not define is
skipped. Every attribute, event and command of the 157 clusters builds a field.

## Conformance

[`matter/datamodel/conformance`](../matter/datamodel/conformance) evaluates the
conformance the XML writes (Matter Core 7.3) for a cluster instance, given the
features of its FeatureMap, the elements it has and, where a conformance compares
them, the values of its attributes:

```go
onOff, _ := catalog.Cluster(0x0006)
problems, err := conformance.Check(onOff, conformance.Instance{
    FeatureMap: 0x01, // Lighting
    Attributes: map[uint32]bool{0x0000: true, 0x4000: true, 0x4001: true, 0x4002: true, 0x4003: true},
    Commands:   map[uint32]bool{0x00: true, 0x01: true, 0x02: true, 0x40: true, 0x41: true, 0x42: true},
})
// problems: a mandatory element missing, a disallowed one present, a choice
// of optional elements not made, a FeatureMap bit the cluster does not define.
```

- `Evaluate` returns the conformance of one feature, attribute, command or event:
  Mandatory, Optional (with its choice group), Provisional, Deprecated,
  Disallowed, Described (prose, not evaluated) or Undetermined (it compares an
  attribute value the instance does not give). It reads mandatoryConform,
  optionalConform, provisionalConform, deprecateConform, disallowConform,
  describedConform and otherwiseConform, over feature, attribute, command, event
  and condition terms, and, or, not, and comparisons with literals, attribute
  values and the cluster revision. A definition without a conformance is
  optional when marked `optional="true"`, mandatory otherwise. An expression which
  does not hold makes the element disallowed (7.3.1).
- `Features` and `Events` list what a cluster defines; `Check` checks an instance.
- `Requirements` returns what a device type requires of each cluster it includes:
  server or client, required or not, the elements it requires, and the conformance
  it gives the cluster's features (such as On/Off and Lighting for the Level Control
  of a Dimmable Light, which `FeatureConformance` evaluates). The SDK 1.6.1 still
  requires a few elements by names of earlier revisions (Descriptor's
  DEVICE_TYPE_LIST for DEVICE_LIST, Identify's IdentifyQuery, older Scenes
  attributes); they are kept in `Unresolved`, not checked.

Every element of the 157 clusters and the requirements of the 98 device types
evaluate without an error.

## Deterministic generation and verification

```sh
GOWORK=off go generate ./matter/datamodel
make check-datamodel
```

Generator version `1` uses only checked-in inputs. It verifies source/version,
per-file checksums, individual Apache notices and membership in the SDK manifest.
The restricted `data_model` tree cannot be selected as an input. Unknown XML tags,
properties/namespaces, ambiguous IDs, unsupported normalized values and XML
directives fail with a diagnostic. Other known metadata is preserved in trees
rather than silently guessed. Future schema/input expansion requires an explicit
review of the generator allowlist, licensing, checksums, coverage and fixtures.
The generator writes a catalog only after input validation succeeds. Checked-in
JSON is byte-compared against freshly generated output in tests.

Tests include unknown/malformed schema, modified checksums, excluded licensing/tree,
lookup ambiguity, command direction, enum/feature/privilege/bounds retention,
independent consumer catalogs and exact coverage. Offline CI runs generation,
race, vet, lint and Linux/macOS arm64 package builds. No device or credential tests
are necessary for this metadata-only API.

## Remaining controller integration

This PR intentionally stops at a reusable metadata API. Later work should:

1. Read Descriptor PartsList/DeviceTypeList/ServerList/ClientList and global
   AttributeList/AcceptedCommandList/GeneratedCommandList/FeatureMap/ClusterRevision.
   Reconcile profile/cluster revisions and feature conditions; retain unknowns.
2. Add labels and capability-aware menus. Advertised existence does not imply ACL
   permission, writability, or conformance to every requirement in the dictionary.
3. Build validated TLV forms for supported scalar/enum/bitmap/null/list/struct
   values and command fields, applying privilege/timed/fabric constraints and
   explicit confirmations. Reuse Node Read/Write/Invoke and TimedInvoke; add a
   checked TimedWrite path where required. Distinguish ACK from fresh readback.

Unit presentation and TUI forms remain follow-up work. Door Lock schema presence does not add lock/unlock or
credential-management actions to matterctl.

## Swift consumer contract (schemaVersion 1)

The top-level `schemaVersion` is independent of the SDK and generator versions.
`Load` and `Decode` reject missing or unsupported versions. Existing lookup APIs
remain source-compatible; `Catalog.Attribute` prefers local cluster metadata
before globals. Numeric IDs remain numbers and unresolved references remain in
the ordered source tree. Consumers must not interpret SDK metadata as observed
support or permission. The schema is a partial catalog, not a complete Matter DB.

`testdata/swift-golden.json` is a synthetic subset of the audited catalog with
intentional local/global collisions. ConciergeCore consumes a byte-identical
fixture to verify schema, lookup precedence, command direction and unresolved
references. Its vendored production JSON must match this generator output exactly.
The catalog of every SDK cluster is about 17 MB of JSON (3.5 MB with seven clusters),
which a consumer that vendors it takes as it is.
Updating the SDK input or JSON contract requires regenerating and reviewing both
consumers; no Go runtime or transport is needed in Swift.
