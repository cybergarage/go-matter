# Device (in development)

go-matter is growing a device role alongside the commissioner. The
[`matter/device`](../matter/device) package is commissioned over IP by
another commissioner, such as chip-tool: it advertises itself over mDNS,
answers PASE and CASE, attests, joins the fabric and serves the
Interaction Model. [`matter/device/cluster`](../matter/device/cluster)
serves the clusters of lights, which
[examples/onofflight](../examples/onofflight) (an On/Off Light) and
[examples/light](../examples/light) (a Dimmable Light, a Color Temperature
Light or an Extended Color Light, by `-type`) put together.
[examples/sensehat](../examples/sensehat) makes a Raspberry Pi with a
Sense HAT a node of several devices: its LED matrix an Extended Color
Light, its HTS221, LPS25H and color sensor a Temperature, a Humidity, a
Pressure and a Light Sensor, and its joystick five Generic Switches. It
simulates the HAT where there is none.

The device role is experimental until v1.1.0, which is planned to make it
work with Google Home and Amazon Alexa and to fix its API.

| Step | Status |
|------|--------|
| Commissionable mDNS service (`_matterc._udp`) | Implemented, with the go-mdns responder |
| PASE | Implemented (`pase.Responder`) |
| Fail-safe, General Commissioning | Implemented; CommissioningComplete over CASE commits the commissioning |
| Device attestation, CSR, AddTrustedRootCertificate, AddNOC, UpdateNOC, RemoveFabric | Implemented (Operational Credentials) |
| Operational mDNS service (`_matter._tcp`) and CASE responder | Implemented, with CASE session resumption |
| Commissioning windows (multi-admin) | Implemented (Administrator Commissioning: enhanced and basic windows, RevokeCommissioning) |
| Access control | Implemented: the ACL is checked on every request (Access Control) |
| Interaction Model server | Read, Write (with list appends), Invoke, timed interactions, Subscribe, group messages, events; reports and writes in chunks when they do not fit one message |
| Resource limits | CASE sessions and subscriptions up to CASESessionsPerFabric and SubscriptionsPerFabric (3) for each supported fabric: beyond, the least recently used CASE session and the oldest subscription go, first of a fabric over its 3, else of the fabric asking; a subscription with no room is refused with RESOURCE_EXHAUSTED |
| Root node clusters | Basic Information, Descriptor, General Commissioning, Network Commissioning (Ethernet), General Diagnostics (with test event triggers), Operational Credentials, Access Control, Administrator Commissioning, Group Key Management: every cluster the Root Node device type requires |
| Root node events | StartUp, ShutDown and Leave (Basic Information), BootReason (General Diagnostics), AccessControlEntryChanged (Access Control) |
| Application clusters | On/Off, Level Control, Color Control, Identify, Groups, Scenes Management (`matter/device/cluster`, built on dynamic clusters); every other cluster of the catalog as a dynamic cluster (`Endpoint.AddCluster`): attributes, writes, commands and events checked against its definition |

Not implemented yet:

- Data version filters
- The behaviors of the dynamic clusters other than those of `matter/device/cluster` (a Window Covering's movement, say), which the application implements
- Wi-Fi or Thread in Network Commissioning
- Commissioning over BLE (not planned)

`mattertest` runs chip-tool against a device: commissioning, ACL writes,
a commissioning window, On/Off commands, subscriptions, scenes and groups,
when chip-tool is installed (see [chip-tool](chip-tool.md) to build it).
With the Matter SDK's YAML runner (`MATTER_YAML_RUNNER`, chiptool.py of an
SDK checkout of chip-tool's version), it also runs 33 certification tests
of the SDK against an Extended Color Light (On/Off, Level Control, Color
Control, Identify, Groups, Scenes Management), with the PICS of
`mattertest/testdata/light-pics-values`, each on a new device; CI does.
Left out are the tests whose steps are all manual and one which reboots
the device. A
device has not been added to Google Home or Amazon Alexa yet.

**Uncertified.** A device built with this package attests with the test
credentials of the Matter SDK (vendor ID 0xFFF1), so a commissioner accepts it
only in development mode, and an ecosystem such as Google Home or Amazon Alexa
shows it as an uncertified test device, or refuses it. A product needs its own
attestation credentials and CSA certification; see
[certification and trademarks](../README.md#certification-and-trademarks).

The state a device persists, the fabrics, ACLs, group keys and counters,
is defined by the [Device Persistent Store](device-store.md).

## Running a device

```go
dev, err := device.New(
    device.WithVerifier(verifier),      // or device.WithPasscode(20202021) for tests
    device.WithDiscriminator(3840),
    device.WithVendorID(testcreds.VendorID),   // 0xFFF1, a test vendor ID
    device.WithProductID(testcreds.ProductID), // 0x8000
    device.WithDeviceType(device.OnOffLightDeviceType.ID),
    device.WithAttestationProvider(attestation), // testcreds.AttestationProvider()
    device.WithDeviceStore(deviceStore),         // in memory by default
)

// The application endpoints, with the clusters their device types require.
ep, err := dev.AddEndpoint(1, device.OnOffLightDeviceType)
err = cluster.NewIdentify(cluster.IdentifyTypeLightOutput).Register(ep)
err = cluster.NewOnOff(cluster.WithOnOffHandler(func(on bool) { ... })).Register(ep)

err = dev.Start()   // listens on :5540
...
err = dev.Stop()
```

A device runs one PASE exchange at a time and ignores other commissioners
meanwhile. When PASE succeeds it picks an unused session ID, and routes every
secured message carrying that ID to the session's Interaction Model server.
On the fabrics it has joined, it answers CASE, and resumes a CASE session
it established before.

`Endpoint` also serves an application's own attributes and commands
(`HandleAttribute`, `HandleAttributeWrite`, `HandleCommand`), and reports
an attribute which changed other than by a write with
`NotifyAttributeChanged`.

## Dynamic clusters

`Endpoint.AddCluster` adds any cluster of the data model catalog
([`matter/datamodel`](matter-definition-db.md), the SDK 1.6.1) at run time,
without generated code: its attributes, commands and events are named as
the catalog names them, and checked against their definitions.

```go
lc, err := ep.AddCluster("Level Control", device.WithFeatures("OnOff", "Lighting"))
err = lc.Require("CurrentLevel", "OnLevel", "MoveToLevel") // misspelt names fail here

err = lc.Set("CurrentLevel", 128) // checked against int8u, 1..254, nullable
v, err := lc.Get("CurrentLevel")  // uint64(128)

lc.HandleCommand("MoveToLevel", func(req *device.CommandRequest) im.CommandResult {
    level, _ := req.Field("Level") // decoded and checked: uint64
    _ = lc.Set("CurrentLevel", level)
    return im.CommandStatus(im.StatusSuccess)
})

sw, _ := ep.AddCluster("Switch", device.WithFeatures("MomentarySwitch"))
number, err := sw.Emit("InitialPress", device.Fields{"NewPosition": 1})
```

- An attribute is part of the cluster (its AttributeList) once it is set; a
  writable one is then written by a peer, checked against its type and
  constraints, the write privilege and timed requirement of the catalog,
  and against `HandleWrite`, which may refuse it. `Set` reports the change
  to the subscriptions.
- A value is given as text or a Go value and returned decoded: a `uint64`
  for an unsigned integer, an enumeration or a bitmap, an `int64`, a
  `float64`, a `string`, a `[]byte`, a `[]any` for a list, `Fields` for a
  structure, `nil` for null.
- A command's fields are decoded before its handler is called; one without
  a mandatory field is answered with INVALID_COMMAND, out of its
  constraints with CONSTRAINT_ERROR, without the timed invoke it needs with
  NEEDS_TIMED_INTERACTION. `Response` builds a response command.
  `HandleAnyCommand` takes every command the features allow, for a bridge.
- The features decide what is allowed (Matter Core 7.3): `MinLevel` of a
  Level Control with Lighting, or `SwitchLatched` of a momentary switch,
  are refused with `ErrNotAllowed`, unless `WithAllowed` names them; provisional clusters, features and
  elements need `WithProvisional`. `Problems` tells how the cluster does
  not conform yet, such as a mandatory attribute without a value.
- FeatureMap and ClusterRevision come from the catalog; the server computes
  AttributeList, AcceptedCommandList and GeneratedCommandList, and the
  Descriptor lists the cluster in ServerList.

- `SetPersistent` makes an attribute nonvolatile, such as StartUpOnOff: it
  takes the value stored before, or the initial one, and stores each new
  value in the device's store (the built-in one implements
  `store.AttributeStore`; a store which does not keeps them in memory). A
  stored value the attribute does not take any more is ignored.
- `SetDefaults` sets each mandatory attribute without a value to the
  catalog's default, or to null, the least value of its type, an empty list.
  Those which have none, such as the SupportedModes of a Mode cluster, are
  returned with `ErrNoDefault`, for the application to set.
- A list of fabric-scoped structures, such as Binding's, keeps the entries
  of each fabric (Matter Core 7.13.6): a write replaces or appends to the
  writer's fabric's entries only, with its FabricIndex; a read by another
  fabric does not see the fabric-sensitive members, a fabric-filtered read
  sees its own entries only; RemoveFabric removes the fabric's entries.
  An entry `Set` by the application names its `FabricIndex`.

The catalog is decoded when the first cluster is added (a few hundred milliseconds);
`WithCatalog` shares one already decoded.

### Endpoints from device types

`Device.DeviceTypeByName` gives a device type of the catalog, and
`Endpoint.Complete` adds the server clusters it requires (Matter Device
Library) which the endpoint does not serve yet, with the features the
device type and the clusters make mandatory, and sets their mandatory
attributes to their defaults. `Endpoint.Problems` checks the endpoint
against its device types: a required cluster, feature, attribute or
command it lacks, a server cluster none of them has (which an ecosystem
may take for another kind of device), and the conformance of each dynamic
cluster.

```go
dt, _ := dev.DeviceTypeByName("Dimmable Light")
ep, _ := dev.AddEndpoint(1, dt)
_ = cluster.NewOnOff().Register(ep)  // the clusters with a behavior first
err := ep.Complete(device.WithOptionalClusters("Binding"))
problems, _ := ep.Problems()         // what the application still has to do
```

`Device.AddEndpointFrom` builds an endpoint of the shape a real device's
endpoint has, from its DeviceTypeList, ServerList, and each cluster's
FeatureMap, AttributeList and AcceptedCommandList, with one handler for the
commands: what a bridge needs. What the catalog does not define, such as a
vendor's own cluster or attribute, is left out and returned.

### Bridges

A bridge shows the devices it bridges as endpoints of its own node
(Matter Core 9.12): an Aggregator, which ecosystems look for on endpoint 1,
and under it a Bridged Node for each device, with a Bridged Device Basic
Information cluster.

```go
agg, _ := dev.AddAggregator(1)
node, _ := agg.AddBridgedNode(2, device.BridgedDeviceInfo{
    UniqueID: "…", NodeLabel: "Desk", VendorName: "Acme",
}, device.OnOffLightDeviceType)
_ = cluster.NewOnOff().Register(node.Endpoint) // or AddEndpointFrom's shape
_ = node.Complete()
_ = node.SetReachable(false) // reported, with a ReachableChanged event
```

`Endpoint.AddEndpoint` adds an endpoint as a child of another, as a
composed device's parts are. The PartsList of endpoint 0 lists every other
endpoint; that of an endpoint whose device type composes it in the tree
pattern (Refrigerator, Oven, the cameras) its children; that of any other
every descendant, as an Aggregator's lists its Bridged Nodes and their
parts (9.2.1). A bridged device without a UniqueID of its own gets one
made, which the device's store keeps.

The bridged devices come and go while the bridge runs. `NewEndpointID`
gives an endpoint number never handed out before on the device, kept in
its store across restarts, since a bridge does not give a removed device's
number to another (9.12.4); a bridge which keeps its own mapping of
devices to endpoints can pass a number of its choice instead.
`RemoveEndpoint` removes an endpoint and those under it, with their
clusters, the values they kept, their groups and scenes, and reports the
PartsLists which listed them.

[examples/bridge](../examples/bridge) is such a bridge, with simulated
devices: On/Off Lights built from `matter/device/cluster`, and a
Temperature Sensor built from its device type by name with `Complete`,
whose MeasuredValue it sets as the reading drifts.

### The clusters of `matter/device/cluster`

On/Off, Identify, Groups and Scenes Management are built on dynamic
clusters, with the behaviors the catalog does not describe written by hand:
their attributes, FeatureMap and ClusterRevision are the catalog's, and the
commands and writes are checked against it before the cluster's own code
runs. `Register` returns an error. A cluster server of an application's own
can do the same: `device.NewCluster` builds a `Cluster` on any
`device.ClusterHost`, as `*Endpoint` is. Scenes Management has CopyScene,
which the light device types require. On/Off keeps StartUpOnOff and
OnOff across restarts, and starts as StartUpOnOff says (Off, On, Toggle,
or as it was for null). The SDK 1.6.1 marks Scenes Management provisional;
the cluster serves it as before.

Level Control (`NewLevelControl`, with the OnOff and Lighting features of a
light) moves CurrentLevel over the commands' transition times, in steps of
a tenth of a second, calling `WithLevelHandler` at each step; Move goes at
its rate, or DefaultMoveRate, and refuses a rate of 0; Stop stops where the
level is. Coupled to the light's `OnOff` (`WithLevelOnOff`), the commands
do nothing while it is off unless the Options (or the command's mask and
override) have ExecuteIfOff, the commands with On/Off turn it on before
moving up and off on reaching the lowest level, and On moves to OnLevel
when it is set. Off leaves CurrentLevel as it is: dimming to off, and back
on to the level, is the hardware's. CurrentLevel and StartUpCurrentLevel
are kept across restarts. CurrentLevel is reported at most once a second
while it moves, and at the end (its Q quality); RemainingTime when a
transition starts and ends. MinLevel tells the lowest level
(`WithLevelRange`, 1 by default), as the SDK's lighting-app does, although
the SDK 1.6.1's XML disallows it with Lighting (`device.WithAllowed`). A
scene stores CurrentLevel and recalls it over the scene's transition time.

Color Control (`NewColorControl`) has the ColorTemperature feature, and
XY (`WithXY`) and HueSaturation (`WithHueSaturation`) as asked: a Color
Temperature Light and an Extended Color Light conform to their device
types. Its commands move the color the same way, within the physical
color temperature range (`WithColorTemperatureRange`, 153 to 500 mireds
by default), the hue the shortest, longest, up or down way around, and set
ColorMode and EnhancedColorMode; `WithColorHandler` is told each step's
`Color`. MoveHue goes on until stopped, MoveColor until an axis reaches its
limit. With `WithColorOnOff`, the Options' ExecuteIfOff applies. The color
is kept across restarts, and StartUpColorTemperatureMireds, when set, sets
the color temperature at start. A scene stores the color (CurrentX and
CurrentY, EnhancedCurrentHue and CurrentSaturation, ColorTemperatureMireds
and EnhancedColorMode) and recalls it in its mode. Not supported: the
enhanced hue, the color loop, and coupling the color temperature to the
level (Level Control's CoupleColorTempToLevel).

## Versions

A device names the data model of the Matter SDK 1.6.1, whose definitions
go-matter's catalog holds: Basic Information reports DataModelRevision 21
and SpecificationVersion 0x01060100, and each cluster the ClusterRevision
of the SDK 1.6.1 (Basic Information 6, Network Commissioning 2). The
protocols it speaks (PASE, CASE, MRP, the Interaction Model) are those of
Matter 1.5, as the commissioner's; Matter 1.6 adds NFC commissioning, Joint
Fabric, partitioned revocation lists and new clusters, none of which a
device on IP needs.

## Network Commissioning

The device is on the network before it is commissioned, so its Network
Commissioning cluster has the Ethernet feature (Matter Core 11.9), which
needs nothing configured: Networks reports one network, the interface the
device is on, by name, and whether it is up. It is the first interface
which is up, is not a loopback and has a hardware address, or the one
`WithNetworkInterface` names. A write of InterfaceEnabled is kept and
reported, but does not turn the host's interface off.

## The fail-safe

Commissioning changes the device only provisionally until it completes
(Matter Core 11.10.6.2). ArmFailSafe arms the fail-safe and begins a
`DeviceStore` transaction (see [Device Persistent Store](device-store.md#the-fail-safe)),
which the commissioning steps write through. CommissioningComplete commits
it; the fail-safe expiring, an ArmFailSafe with a zero expiry, or the device
stopping rolls it back, and the Breadcrumb attribute returns to 0. An
ArmFailSafe extends the fail-safe, but never past
`DefaultMaxCumulativeFailSafeLimit` from when it was first armed.
CommissioningComplete is only accepted over CASE, on the fabric the
commissioning added; over PASE it answers InvalidAuthentication.

`WithDeviceStore` sets where the device persists its state; by default it
is kept in memory.

## The verifier

A device authenticates a commissioner with a SPAKE2+ verifier, not with the
passcode itself (Matter Core 3.10). `pase.Verifier` holds the verifier
(`W0`, `L`) and the PBKDF salt and iteration count it was derived with. A
product is provisioned with one at the factory; `pase.NewVerifier` derives
one from a passcode, and `device.WithPasscode` does so with a random salt,
which is convenient for tests and tools.

## Advertising

`CommissionableService` describes what a commissionable device advertises
(Matter Core 4.3.1):

- the instance name, 16 random uppercase hex digits, under `_matterc._udp.local`
- the SRV target, a 16-hex-digit host name, and the port
- the subtypes `_L<discriminator>`, `_S<short discriminator>`,
  `_V<vendor ID>`, `_T<device type>` and `_CM`
- the TXT entries `D`, `CM`, `VP`, `DT`, `DN`, `SII`, `SAI`, `SAT`, `PH` and `PI`

A test encodes these records as an mDNS response and parses them with the
commissioner's own discovery code, so both sides agree on the format.

A `Device` publishes them with an `MDNSAdvertiser`, which runs the
[go-mdns](https://github.com/cybergarage/go-mdns) responder: it probes the
instance name and the host name, announces the service when the device
starts, answers the commissioners' queries by service type and by subtype
(such as `_L3840`), and sends goodbye records when the device stops. The
host name resolves to the addresses of the interface each query arrives on.
Probing takes about a second, so publishing a service returns after it.

The responder does not rename a service whose name another node on the link
holds; the advertiser decides, as Matter names the two services differently:

- The commissionable instance name is 64 random bits, so on a conflict the
  advertiser publishes the service with a new random name, up to
  `MaxInstanceNameAttempts` times, and keeps that name when the device
  advertises the same service again. `CommissionableInstanceName` returns
  the name it is published with.
- The operational instance name is the compressed fabric ID and the node ID,
  which must not change: a conflict means another node uses the same node
  ID on the fabric, and `AdvertiseOperational` returns an error which wraps
  the `*mdns.ConflictError`. The service is tried again the next time the
  device advertises its operational services.
- A host name conflict is reported as an error for both.

A conflict found after a service is published is handled the same way by
`HandleConflict`, which the advertiser's own responder calls.

`WithAdvertiser` replaces it, such as with a wrapper of the platform's
service (Bonjour, Avahi), and `WithAdvertiser(nil)` advertises nothing, for
a device a commissioner reaches by its address.
`NewMDNSAdvertiserWithServer` publishes through an `mdns.Server` the
application already runs. The application starts it before the device
starts, and passes `HandleConflict` to it with
`mdns.WithServerConflictHandler`, so that the advertiser handles the
conflicts found after a service is published:

```go
var adv *device.MDNSAdvertiser
server := mdns.NewServer(mdns.WithServerConflictHandler(func(err *mdns.ConflictError) {
	adv.HandleConflict(err)
}))
adv = device.NewMDNSAdvertiserWithServer(server)
```

A test finds a device with go-matter's own discovery by its long
discriminator over mDNS, and establishes PASE at the discovered address.

## Reports in chunks

A report which does not fit one message, such as the priming report of a
subscription to every attribute of a node, is sent in chunks (Matter Core
8.4.3.4): each ReportDataMessage but the last sets MoreChunkedMessages,
and the next is sent once the peer acknowledges it with a StatusResponse.
A chunk holds at most what fits the IPv6 minimum MTU of 1280 bytes. An
attribute goes whole into a chunk when it fits one; a list which does not,
such as a long ACL, is reported emptied and then item by item, appended
(10.5.4.3, List Chunking). The last chunk of a Read sets SuppressResponse.

A write comes in chunks the same way (8.7.2.3): WriteRequestMessages on
one exchange, each but the last with MoreChunkedMessages, each answered
with the status of its own writes. The chunks are one write: the access
to an attribute is checked at the first chunk which writes it, so an ACL
replaced by an empty list and then appended to is written with the access
the write started with; a chunk whose TimedRequest flag differs from the
first's is answered with TimedRequestMismatch and ends the write; and the
written attributes are reported to the subscriptions after the last
chunk, not with a list half written.

## Events

The Interaction Model server keeps the events a node emits and reports
them to Reads and subscriptions (Matter Core 7.14, 8.4, 8.5):

- `Server.HandleEvent` declares an event, with the privilege reading it
  needs (View by default); a concrete path which names an event not
  declared is answered with UnsupportedEvent, UnsupportedCluster or
  UnsupportedEndpoint.
- `Server.EmitEvent` numbers the event, timestamps it in milliseconds since
  the Unix epoch, and keeps it: the latest 64 debug, 128 info and 64
  critical events. `WithEventFabricIndex` makes it fabric-sensitive,
  reported only on the sessions of its fabric, which `SetSessionFabric`
  tells.
- `Server.SetEventNumbering` sets the first number and a reserver: before
  the server uses a number at or above what it last reserved, it reserves
  1000 more, so that a node which persists the reservation numbers its
  events above it after a restart.
- A Read and a subscription's priming report carry the events of their
  event paths from the EventMin of their event filters on, in the order of
  their numbers, after the attributes, in chunks like them. A subscription
  then reports each event once, in its next report, at once when its path
  is urgent.

A `Device` emits the events of its root node:

| Event | When |
|-------|------|
| StartUp (Basic Information, critical) | `Start`, with the SoftwareVersion |
| BootReason (General Diagnostics, critical) | `Start`, with what `WithBootReason` set, Unspecified by default |
| ShutDown (Basic Information, critical) | `Stop`; a subscriber may not get it before the device stops |
| Leave (Basic Information, info) | RemoveFabric, before the fabric goes, with its index |
| AccessControlEntryChanged (Access Control, info, fabric-sensitive) | AddNOC's entry for the administrator (by passcode ID 0), and each entry a write of the ACL removes or adds (by the writer's node ID over CASE) |

It numbers them after those of its boots before: its store counts each
reservation of 1000 event numbers in the persistent counter
`event-number`, so a device which restarts starts at the next one.

## Message reliability

Over UDP a device retransmits a message its peer does not acknowledge
(Message Reliability Protocol, Core 4.12), from the intervals the peer
announced while establishing the session: its active interval while it is
active, its idle interval otherwise. It drops a message it already
received and acknowledges it again, and ends a subscription whose report
the peer never acknowledges.

`WithMRPParameters` sets the parameters the device announces, the
intervals at which its peers retransmit to it, such as the long idle
interval of a device which sleeps:

```go
dev, err := device.New(
    ...
    device.WithMRPParameters(session.MRPParameters{
        IdleInterval:    15 * time.Second,       // SII
        ActiveInterval:  500 * time.Millisecond, // SAI
        ActiveThreshold: 2 * time.Second,        // SAT
    }),
)
```

The device announces them in the SII, SAI and SAT TXT entries of its
commissionable and operational services, in its PBKDFParamResponse and in
its Sigma2. Without the option its peers use the defaults, 500 ms, 300 ms
and 4 s.
