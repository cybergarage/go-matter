# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Certification tests in CI.** The chip-tool job runs 33 of the Matter SDK's YAML certification tests (TC-OO, TC-LVL, TC-CC, TC-I, TC-G, TC-S) with the SDK 1.5.1 runner against an Extended Color Light built with `matter/device/cluster`, each on a new device (`TestChipToolCertification`, `mattertest/testdata/light-pics-values`).
- **Device: resource limits.** A device keeps CASESessionsPerFabric (3) CASE sessions and SubscriptionsPerFabric (3) subscriptions for each fabric it supports: a new CASE session beyond closes the least recently used one, and a new subscription the oldest one, of a fabric over its 3 first, else of its own fabric; a subscription with no room is refused with RESOURCE_EXHAUSTED. Before, the sessions of peers which reconnected without closing theirs stayed until the device stopped. `im.Server.SetSubscriptionLimits`. A subscription to every attribute of a device bridging 40 lights is tested.
- **Device: Color Control.** `cluster.NewColorControl` serves the Color Control of a light: the ColorTemperature feature, with XY (`WithXY`) and HueSaturation (`WithHueSaturation`) as asked, their move-to, move, step and StopMoveStep commands over transition times with the application told at each step (`WithColorHandler`), ColorMode and EnhancedColorMode, ExecuteIfOff (`WithColorOnOff`), the color and StartUpColorTemperatureMireds kept across restarts, and scenes. The enhanced hue, the color loop and CoupleColorTempToLevel are not supported. `mattertest` checks a Color Temperature Light and an Extended Color Light against their device types, and chip-tool colors one.
- **Device: Level Control.** `cluster.NewLevelControl` serves the Level Control of a light (OnOff and Lighting features): MoveToLevel, Move, Step and Stop with and without On/Off, transitions in tenths of a second with the application told at each step (`WithLevelHandler`), RemainingTime, ExecuteIfOff, OnLevel and the transition times on On, StartUpCurrentLevel and CurrentLevel kept across restarts, and scenes. Coupled to an `OnOff` (`WithLevelOnOff`). It serves MinLevel (`WithLevelRange`), as the SDK's lighting-app does and TC-LVL-2.1, 4.1 and 9.1 read, although the SDK 1.6.1's XML disallows it with Lighting. `mattertest` checks a Dimmable Light against its device type, and chip-tool dims one.
- **examples/sensehat**: a Raspberry Pi with a Sense HAT as one node: the LED matrix as an Extended Color Light, the HTS221 as a Temperature and a Humidity Sensor, the LPS25H as a Pressure Sensor, the color sensor of the Sense HAT v2 as a Light Sensor, and the joystick as five Generic Switches with InitialPress, ShortRelease, LongPress and LongRelease. It reads the sensors over `/dev/i2c-1`, the LEDs and the joystick through the kernel's frame buffer and input device, adding no dependency; `-hat auto|on|off` simulates the HAT where there is none, on any system.
- **examples/light**: a Dimmable Light, a Color Temperature Light or an Extended Color Light (`-type dimmable|temperature|color`) built with `matter/device/cluster`'s On/Off, Level Control, Color Control, Identify, Groups and Scenes Management, which prints the lamp's level and color at every step of a transition.
- **examples/bridge**: a Matter Bridge with simulated bridged devices, On/Off Lights and a Temperature Sensor whose reading drifts, which chip-tool and ecosystems add as one node.
- **IM: the response of an invoke, whole.** `im.InvokeResponse` has the response command's ID (`CommandID`) and its CommandFields as they arrived (`Fields`, as `im.CommandResponse` takes them), so a bridge relays a response as is; `Payload` no longer stops at a field which is a list or a structure, which it skips.
- **Device: bridges.** `Device.AddAggregator` and `Endpoint.AddBridgedNode` (with `BridgedDeviceInfo`) build a bridge's composition: an Aggregator, Bridged Nodes under it with their Bridged Device Basic Information (a UniqueID made and kept when the device has none), `BridgedNode.SetReachable` reporting the change with ReachableChanged. `Endpoint.AddEndpoint` adds child endpoints, and the Descriptor's PartsList follows the composition: endpoint 0 every endpoint, the tree pattern its children, the full-family pattern every descendant (9.2.1). `AggregatorDeviceType`, `BridgedNodeDeviceType`, `Endpoint.Parent`. A chip-tool test reads the composition and switches a bridged light.
- **Device: endpoints added and removed while running.** `Device.RemoveEndpoint` removes an endpoint and its descendants (their IM registrations, dynamic clusters and stored values, groups, scenes and fabric-removal handlers) and reports the PartsLists; `Device.NewEndpointID` hands out numbers never used before, from a store counter, so a removed bridged device's number is not reused (9.12.4). `im.Server.RemoveEndpoint`.
- **Device: its fabrics.** `Device.Fabrics` lists the fabrics the device is on (index, vendor, fabric ID, node ID, label), and `Device.RemoveFabric` removes one from the device's side, as the RemoveFabric command does, for a user to remove an ecosystem: Leave, the fabric's state, its sessions, and the commissioning window opened again on no fabric.
- **Device: endpoints from device types.** `Device.DeviceTypeByName`; `Endpoint.Complete` adds the server clusters the endpoint's device types require, with their mandatory features (`WithClusterFeatures`, `WithOptionalClusters`, `WithProvisionalClusters`) and defaults; `Endpoint.Problems` checks the endpoint against its device types and its clusters' conformance; `Device.AddEndpointFrom` builds an endpoint of a real device's shape from its Descriptor and global attributes, for a bridge (`EndpointDescription`, `Omission`). `Endpoint.AddClustersFrom` adds such clusters to an existing endpoint, such as a Bridged Node. `WithFeatureMap` gives a cluster's features by FeatureMap bits, and feature names match without spaces ("HueAndSaturation"). `im.Server.Attributes` returns a cluster's registered attributes.
- **Scenes Management: CopyScene.** The SDK 1.6.1's light device types require it; `mattertest` checks that the On/Off Light of `matter/device/cluster` conforms to its device type, which found it missing.
- **Device: dynamic clusters.** `Endpoint.AddCluster` adds any cluster of the data model catalog at run time, by name or ID, with its features (`WithFeatures`): `Set`/`Get` of attributes checked against their types and constraints and reported to the subscriptions, writes by a peer checked likewise and with the catalog's privilege and timed requirement (`HandleWrite`), commands by name with their fields decoded and checked (`HandleCommand`, `HandleAnyCommand` for a bridge, `Response`), events by name (`Emit`), FeatureMap and ClusterRevision from the catalog, `Require` to check names when set up and `Problems` to check conformance. What the features disallow, unless `WithAllowed` names it, and what is provisional unless `WithProvisional`, is refused. `im.Server.AcceptedCommands` returns the commands registered for a cluster.
- **Device: nonvolatile attributes, defaults and fabric-scoped lists.** `Cluster.SetPersistent` stores an attribute's value across restarts, in the new `store.AttributeStore`, which the built-in DeviceStore implements (the DeviceStore interface is unchanged); `SetDefaults` sets the mandatory attributes to the catalog's defaults, and returns `ErrNoDefault` for those the application must set; lists of fabric-scoped structures keep each fabric's entries, with fabric-filtered reads, fabric-sensitive members hidden from other fabrics, writes limited to the writer's fabric and the entries removed with their fabric. `command.Field.FabricSensitive` tells such a member.
- **Data model: conformance.** The new `matter/datamodel/conformance` evaluates the conformance of the catalog's features, attributes, commands and events (Matter Core 7.3) for a cluster instance: its FeatureMap, the elements it has and, where compared, attribute values; `Check` reports what an instance lacks, has but may not, or leaves out of a choice. `Requirements` returns what a device type requires of each cluster, with the conformance it gives their features. Every element of the 157 clusters evaluates.
- **Data model: every cluster of the SDK 1.6.1.** The `matter/datamodel` catalog imports 155 of the 157 ZAP XML files the SDK's `zcl.json` lists, each checked by checksum and its own license notice: 157 clusters and 697 types, up from 7 and 140; `clusters-extensions.xml` is left out, as its test-vendor attributes would mix into the standard clusters. Every cluster a device type includes now resolves, with the new `Catalog.ClusterByName`. The generator keeps the new metadata (fabric scoping, quality, deprecated conformance) in the definition trees without interpreting it. `catalog.json` grows from 3.5 MB to 17 MB.
- **Data model: every type in TLV.** `datamodel/command` encodes and now decodes every type of the catalog: lists, structures (with the implicit FabricIndex of a fabric-scoped one), single and double floats, nested, besides the integers, enumerations, bitmaps and strings. `AttributeField`, `EventField` and `NewResponse` give the fields of an attribute, an event and a response command, `Field.EncodeValue` and `Field.Decode` convert one value, and `Schema.Decode` the fields of a command. Every attribute, event and command of the 157 clusters is supported; the 52 list and 46 structure fields of commands which refused a value before now take one. It also reads signed bounds written as two's complements, numbers the fields of Thermostat's AtomicRequest by position, as the SDK XML gives them all id 0, and reads type names in any case.
- **Device: events.** The Interaction Model server keeps the events a node emits (`Server.EmitEvent`, declared with `HandleEvent`) and reports them: a Read and a subscription's priming report carry the events of their event paths from their EventMin on, and a subscription reports each event once, at once when its path is urgent. Events are numbered from a reservation the node persists (`SetEventNumbering`), timestamped in epoch milliseconds, kept per priority, checked against the access of the reader, and a fabric-sensitive event is reported only to its fabric.
- **Device: the root node's events.** A device emits StartUp and BootReason (`WithBootReason`) when it starts, ShutDown when it stops, Leave before RemoveFabric removes a fabric, and an AccessControlEntryChanged event, to the fabric of the ACL only, for the entry AddNOC gives the administrator and for each entry a write of the ACL removes or adds. It numbers its events after those of its boots before, with the persistent counter `event-number` of its store.

- **Device: Network Commissioning.** The root node serves the Network Commissioning cluster with the Ethernet feature, the one cluster the Root Node device type requires which it lacked: Networks reports the interface the device is on (`WithNetworkInterface` names one). Basic Information reports Location (written with Administer, or by SetRegulatoryConfig), SpecificationVersion and MaxPathsPerInvoke.

### Fixed

- **datamodel/command: Illuminance Measurement's MeasuredValue.** The SDK's XML gives it `max="0"`, a placeholder for MaxMeasuredValue, which made every illuminance above 0 out of range for `Cluster.Set`. A maximum of 0 with a minimum of 0 now leaves the type's maximum.
- **Device: what the certification tests found.** On/Off counts OnTime and OffWaitTime down from an OnWithTimedOff, ends a timed on whose OnTime is 0 (given or written) at the next tick, decides an expiry and the light going off in one step, toggles atomically, tells the changes of OnOff to the handler, the subscriptions and Level Control one at a time in their order and returns once told (a handler may call Set), an Off during a timed on leaves OffWaitTime counting and an OnWithTimedOff while waiting only shortens it, and turning on sets GlobalSceneControl again; GetSceneMembership's Capacity is null unless it succeeds; Identify's TriggerEffect takes an unknown effect variant as the default one, and refuses a null or malformed one; Color Control refuses a step or a move rate of 0 with INVALID_COMMAND, before checking whether the light is off.
- **Device: `Endpoint.Problems` and `Cluster.Problems` without `Complete`.** An attribute a cluster computes (`Compute`, such as Identify's IdentifyTime) or a handler serves (such as Scenes Management's FabricSceneInfo) counted as missing until `Complete` set a value for it.
- **Device: reports in chunks.** A device built with `matter/device` sends a report which does not fit one message in chunks (MoreChunkedMessages, acknowledged one by one with a StatusResponse), and a list too large for a chunk emptied and then item by item: a Read, the priming report of a subscription and its later reports. Before, such a report went in one message larger than the IPv6 minimum MTU, which the peer could not decrypt, so a subscription to every attribute of the node, as a hub makes, failed.
- **Device: writes in chunks.** A device accepts a write in several WriteRequestMessages (MoreChunkedMessages), as a commissioner sends a list too large for one message, such as an ACL: each chunk is answered with its own statuses, the access to an attribute is checked once for the whole write, a chunk with another TimedRequest flag is refused with TimedRequestMismatch, and the subscriptions are reported the written attributes after the last chunk. Before, each chunk was a write of its own.

### Changed

- **Device: the clusters of `matter/device/cluster` are built on dynamic clusters.** On/Off, Identify, Groups and Scenes Management take their attributes, FeatureMap, ClusterRevision, privileges and the decoding of their commands from the catalog; `Register` now returns an error. On/Off keeps StartUpOnOff and OnOff across restarts and starts as StartUpOnOff says (1.5.6.6); before, it started off. Identify reports ClusterRevision 6, the SDK 1.6.1's (5 before). `device.NewCluster` builds a dynamic cluster on any `device.ClusterHost` (`*Endpoint` is one), `Cluster.Compute` serves an attribute computed when read (IdentifyTime), and `WithoutConstraintCheck` leaves a command's constraints to its handler, for the clusters which answer them in their response (Groups, Scenes Management).
- **Device: the data model of the SDK 1.6.1.** Basic Information reports DataModelRevision 21, SpecificationVersion 0x01060100 and its ClusterRevision 6, those of the Matter SDK 1.6.1 whose definitions go-matter's catalog holds; it reported DataModelRevision 25 and ClusterRevision 3 before.

- [doc/device.md](doc/device.md) tells what the device role does now: CASE, attestation and joining a fabric, commissioning windows, access control, the Interaction Model server and the clusters it serves, and what it does not do yet.
- The README tells the requirements (Go, OS, Bluetooth, network, devices) and, apart, what was verified (hosts, ecosystems, CI); the row of verified devices is removed.

## [1.0.1] - 2026-11-23

Tells why a device could not be found when Bluetooth is unavailable; notices and homewire in the README.

### Fixed

- A commissioning which finds no device while BLE discovery failed, such as on a host whose Bluetooth adapter is powered off or blocked (rfkill), now says so: its `ErrNotFound` also wraps the new `ErrBluetoothUnavailable`, with the cause. Before, the BLE failure was logged only, as a warning.

### Added

- **homewire** in the README: the Matter hub built on go-matter, with a screenshot of its web UI.
- **Compatibility, certification and trademarks** in the README: which ecosystems, devices and platforms are verified; that go-matter is not affiliated with or certified by the CSA, and that a product needs CSA certification; test vendor IDs; and that a device built with `matter/device` is an uncertified test device.

## [1.0.0] - 2026-11-22

The commissioner (controller) completed, with a stable API: the packages listed in [doc/packages.md](doc/packages.md) follow semantic versioning from this release. Commissioning over BLE and IP, attestation, CASE with session resumption, subscriptions and events, and multi-admin, verified with real devices and alongside Google Home. The device role (`matter/device`) stays experimental until v1.1.0.

### Changed

- The README is a short landing page: features, install, a quick start, `matterctl`, API stability and the documentation. The details moved to [doc/commissioner.md](doc/commissioner.md) (commissioning options, attestation, subscriptions and events, reconnection, the key store, multi-admin), [doc/features.md](doc/features.md) and [doc/packages.md](doc/packages.md); the release table is this changelog.

### Fixed

- Reconnecting to a node no longer logs "Commissioning: CASE PASE transport does not support reuse": without a PASE transport, the operational connection is dialed without the commissioning messages.

## [0.9.10] - 2026-11-21

Security updates of the BLE and mDNS packages.

### Changed

- Uses go-ble v0.9.3 and go-mdns v1.0.1, which have security fixes.

## [0.9.9] - 2026-11-21

The public API reviewed before v1.0: which packages are stable, contexts for the requests of a node, typed commission options, and names fixed. Breaking for callers of `Node`, `Commission` and `Connect`.

### Added

- **API stability.** The README and the package documentation say which packages follow semantic versioning from v1.0.0 (the commissioner and node, configurations, onboarding codes, stores, credentials, cluster clients, the data model and the client side of the Interaction Model) and which are internal parts that may change in a minor version; `device` is experimental until v1.1.0.

### Changed

- **Breaking: commission options are typed.** `CommissionOption` was `any`, and `Commission` took configurations and values as they were; it is now made only by `WithCommissionNodeID`, `WithCommissionWiFiNetwork`, `WithCommissionAdministratorConfig`, `WithCommissionOperationalCredentialsConfig`, `WithCommissionAttestationVerifier` and `WithCommissioningProgress`, so that a value of another type is a compile error instead of a commissioning which fails. `CommissionNodeID` is replaced by `WithCommissionNodeID`.
- **Breaking: the requests of a node take a context.** `Node.ReadAttribute`, `WriteAttribute` and `Invoke`, `ValueAttributeReader.ReadValueAttribute` and `EventReader.ReadEvents` take a `context.Context` first: a request is not sent once it is done, and the wait for the response ends when it is done, with `ctx.Err()`. `im.WithContext(ctx, sess)` binds a session to a context for the functions of `protocol/im` and the cluster packages, such as `im.WithContext(ctx, node.Session())`.
- **Breaking: names and types fixed before v1.0.** `Commissioner.Scannar()` is now `Scanner()`, `TestVender03ID` and `TestVender04ID` are now `TestVendor03ID` and `TestVendor04ID`, and `Commissioner.Connect` takes a `NodeID`, as `Node.NodeID()` returns, instead of a `uint64`.

## [0.9.8] - 2026-11-17

Multi-admin: a commissioned node can be shared with another administrator. Why a device could not join its network is told at once.

### Added

- **Multi-admin: opening a commissioning window.** `cluster/administratorcommissioning` is the client of the Administrator Commissioning cluster. `NewWindow` draws a passcode, a discriminator and a salt, derives the verifier, and makes the window's manual pairing code and QR code; `OpenCommissioningWindow` opens the window on a commissioned node (a timed invoke), for another administrator, such as Google Home or Amazon Alexa, to add the node to its fabric. `OpenBasicCommissioningWindow`, `RevokeCommissioning` and `ReadWindowStatus` too; `ErrBusy`, `ErrPAKEParameterError` and `ErrWindowNotOpen` stand for the cluster's status codes. Tested against go-matter's own device.
- **Why a device could not join the network.** When a device does not answer ConnectNetwork over BLE, the commissioner reads what it keeps of its last connection attempt, LastNetworkingStatus and LastConnectErrorValue (`networkcommissioning.ReadLastConnectResult`), and fails at once with the reason, such as `AuthFailure` or `NetworkNotFound`, instead of looking for the device on its network until the fail-safe time runs out. A failed ConnectNetworkResponse and such a reason wrap `networkcommissioning.ErrConnectNetworkFailed`.
- `encoding.NewManualPairingCode`, `encoding.NewQRPayload` and `encoding.ValidatePasscode`, to make onboarding codes.

### Changed

- **go-ble v0.9.2**: a BLE connection waits for a scan which is still stopping, which BlueZ otherwise aborts (`le-connection-abort-by-local`).
- **Secrets are redacted in the `Map` and `String` of configurations.** `AdministratorConfig` shows its private keys, `OperationalCredentialsConfig` its IPK and `WiFiNetworkConfig` its credentials as `config.Redacted`, so that logging a configuration never writes a secret out. The accessors still return them.

### Fixed

- **CommissioningComplete over a reused connection ends with the fail-safe.** When the commissioning reuses the PASE connection of a device found on the network for CASE, the connection kept the deadline it was opened with, so CASE and CommissioningComplete over it could run past the fail-safe. It is now limited to the fail-safe's deadline.

## [0.9.7] - 2026-11-16

Commissioning progress for applications, and commissioning devices which do not answer ConnectNetwork or advertise a wrong address right after joining their network.

### Added

- **Commissioning progress.** `WithCommissioningProgress(fn)`, a commission option, tells `fn` each stage a commissioning reaches: `discovering` (each round), `connecting`, `pase`, `attestation`, `credentials`, `network`, `operationalDiscovery` and `case` (each attempt, with the addresses tried), and `complete`. An application can show where a commissioning is, and where it failed.

### Fixed

- **A device which advertises a wrong address at first is reached.** Right after joining its network, a real bulb answered the operational discovery first with `0.0.0.0`, or with an IPv4 address of another network, and with its own addresses later. Operational discovery now prefers an address this host reaches directly (IPv6, or IPv4 on a network of one of its interfaces), and when Sigma1 gets no answer, the node is discovered again and CASE tried again.
- **A device which does not answer ConnectNetwork.** A real device, reporting SupportsConcurrentConnection, got the Wi-Fi network over BLE and never answered ConnectNetwork; the commissioning waited for the answer until its own deadline, and failed. The answer is now waited for the device's ConnectMaxTimeSeconds and 30 seconds; without it, the commissioning goes on, and looks for the device on its network. When the device is not found there either, the error says that it may not have joined the network, and what to check.
- **Discovery and CASE end with the fail-safe.** They ran on after the fail-safe armed before ConnectNetwork had expired, and the device then refused CASE with `NO_SHARED_TRUST_ROOTS`. They now end when the time the fail-safe gives runs out (capped by the device's `MaxCumulativeFailsafeSeconds`, read with the new `generalcommissioning.MaxCumulativeFailsafeSeconds`), with an error which says so.

## [0.9.6] - 2026-11-16

Discovery for commissioning no longer gives up after one round of 5 seconds.

### Fixed

- **A device waiting to be commissioned was reported as not found.** `Commission` discovered for a single round of `DefaultDiscoveryTimeout` (5 seconds). Past its first 30 seconds of advertising, a device advertises at a slow interval (5.4.2.5.3), and some devices interleave their Matter advertisements with others of their own, so one round could miss the device. `Commission` now discovers round after round until a device which matches the onboarding payload is found, for up to the new `DefaultCommissionDiscoveryTimeout` (30 seconds) or the caller's deadline. Verified with a Wi-Fi bulb over BLE.

## [0.9.5] - 2026-11-14

Commissioning time limits: the caller's deadline is kept, and the fail-safe is armed again before ConnectNetwork.

### Changed

- **A commissioning keeps the caller's deadline.** Each device was given `DefaultCommissioningTimeout` (120 seconds) even when the caller's context had a deadline of its own, so a longer one set by an application was cut short. That timeout now applies only to a context without a deadline.
- **The fail-safe is armed again before ConnectNetwork.** The fail-safe armed before attestation could be mostly spent over BLE by the time the device was told to join Wi-Fi. It is now armed again just before ConnectNetwork, for the device's ConnectMaxTimeSeconds (11.8.6.4, 60 seconds when the device does not tell it) plus 120 seconds for operational discovery, CASE and CommissioningComplete.

### Added

- `im.ReadUnsigned1Attribute` and `networkcommissioning.ConnectMaxTimeSeconds`.

### Fixed

- **A refused ArmFailSafe, SetRegulatoryConfig or CommissioningComplete is an error.** Their clients checked only the IM status, not the ErrorCode of the response command, so a device which refused, such as with BusyWithOtherAdmin or NoFailSafe, was taken to have accepted. A non-OK ErrorCode is now `generalcommissioning.ErrCommissioning`, with its name and DebugText. 11.10.7.3, 11.10.7.5, 11.10.7.7.

## [0.9.4] - 2026-11-14

A controller can remove a node from its fabric.

### Added

- **Removing a fabric from a device.** `operationalcredentials.CurrentFabricIndex` reads the index of the session's fabric on the device (11.18.6.7), and `operationalcredentials.RemoveFabric` removes a fabric (11.18.6.12), returning `ErrInvalidFabricIndex` for one the device does not have. A controller removes a node from its fabric with both, over the node's CASE session.

## [0.9.3] - 2026-11-14

Commissioning a Wi-Fi light over BLE now waits for its answer to ConnectNetwork. Verified on a real Wi-Fi color light commissioned from go-matter-hub over BLE.

### Fixed

- **ConnectNetwork over BLE no longer fails after 5 seconds.** The secure session over BLE read each message with a context without a deadline, and go-ble then gives up after its default of 5 seconds. A device answers ConnectNetwork only once it has joined the Wi-Fi network, which can take longer, so commissioning failed with `ConnectNetwork: im: receive InvokeResponse: context deadline exceeded` and the device reverted when its fail-safe expired. During a commissioning, such a read is now bounded by the commissioning instead, as it already was over IP.

## [0.9.2] - 2026-11-14

Fixes found while commissioning a real Wi-Fi color light over BLE from a long-running controller (`matterctl tui`, go-matter-hub): stale BLE scan results, a device not in commissioning mode, and a BLE connection which never ends.

### Fixed

- **A device on the network which is not in commissioning mode is no longer tried.** A device which has joined a network advertises itself over mDNS with `CM=0` while no commissioning window is open (Extended Discovery), and does not answer PASE. Commissioning sent it a PBKDFParamRequest anyway and waited until the commissioning timeout, 2 minutes in `matterctl tui`. Such a device is now skipped at once; when nothing else matches, the error wraps the new `ErrNotInCommissioningMode` and says to open a commissioning window on the device or reset it. A device which advertises no `CM` key is still tried.
- **A BLE connection attempt no longer waits without end.** BlueZ waits for a device which does not answer a connection request (out of range, or no longer advertising) without a limit of its own, so the first attempt used up the whole commissioning timeout and no retry was made. Each of the four attempts now ends after 20 seconds. This needs go-ble's connection timeout, so go-ble is now v0.9.1.
- **BLE commissioning from a long-running process** (`matterctl tui`). The BLE scanner kept every device it had seen since the process started, and commissioning could pick one which no longer advertised there: a device whose commissioning window had closed, or which advertised from another random address by then. BlueZ has no device under that address any more, and every connection attempt failed with `Method "Get" with signature "ss" on interface "org.freedesktop.DBus.Properties" doesn't exist`. A scan now forgets the devices of earlier scans, so discovery and commissioning see only devices advertising now.

## [0.9.1] - 2026-11-13

Commands with fields are built from the data model catalog. The catalog gains the Level Control and Color Control clusters, so a dimmable or color light can be operated with `matterctl any invoke --field`. Not yet verified against a real dimmable or color light.

### Added

- **Command fields from the catalog.** The new `matter/datamodel/command` package describes the fields of a request command from its definition in the catalog, validates values (type width, `min`/`max`, enumeration values, bitmap bits, nullability, mandatory fields) and encodes the CommandFields structure for `Node.Invoke`. Lists, structures and floating point fields are not encoded yet.
- `matterctl any invoke --field name=value` (repeatable) builds the command fields that way, for the clusters of the catalog, e.g. `matterctl any invoke 0x0008 0x00 <node ID> 1 --field Level=127 --field TransitionTime=10 --field OptionsMask=0 --field OptionsOverride=0`. A command which requires a timed invoke is refused, as `matterctl` does not send one yet. `--fields` still takes a raw TLV blob.
- The Level Control (0x0008, revision 6) and Color Control (0x0300, revision 9) cluster definitions in the `matter/datamodel` catalog, from the same SDK tag as the others, so that `matterctl tui` names the attributes and commands of a dimmable or color light. The catalog describes them only; no new operation is enabled.

## [0.9.0] - 2026-10-16

The commissioner completed. Device attestation is verified against the DCL's production trust anchors, attributes and events are subscribed to, CASE sessions are resumed, and the fabric's private keys can be kept in a key store. `matterctl tui` commissions a device over BLE with Wi-Fi credentials, or over IP, and operates it. Commissioning, On/Off, subscriptions, events and resubscription after a power cycle were verified against a real device.

### Known limitations

- Only a few real devices have been verified; fixes found against more devices, and multi-admin alongside Google Home and Amazon Alexa, are planned for v0.9.x.
- Certificate revocation is not checked, and Thread commissioning, opening a commissioning window, timed writes, groups, bindings, scenes and OTA software update are not implemented.
- On macOS, Core Bluetooth may refuse the Matter BLE service of a device (`uuidNotAllowed`); commission such a device over BLE from Linux.

### Added

- **Wi-Fi in the TUI's Pair device.** Optional Wi-Fi SSID and password fields under the code: empty for a device on the network, set for a new device found over Bluetooth, which is given the network. The password is masked and never logged.
- `matter.ErrWiFiNetworkRequired`. Without Wi-Fi credentials, `Commission` skips the devices found over BLE, which could join no network, and fails with this error, before connecting, when the device was found over BLE only; with them, it tries the devices found over BLE first.
- **A log in `matterctl tui`.** The menu's **Log** item, or `--log-level info|debug` and `--log-file`, writes the library's log and the TUI's own operations (start, duration, outcome) to `matterctl-YYYYMMDD-HHMMSS.log` in the start directory, with mode 0600. A panel under the others shows its last lines, and `l` shows it full screen. The pairing code is never logged; a debug log holds the decrypted messages, the fabric's IPK included.
- The `MDNSAdvertiser` handles the name conflicts the go-mdns responder now probes for (RFC 6762, 8.1 and 9). On a conflict of the commissionable instance name, it publishes the service with a new random instance name, up to `MaxInstanceNameAttempts` times, and keeps it when the device advertises the same service again; `CommissionableInstanceName` returns the published name. An operational instance name, made of the fabric and the node ID, is not renamed: `AdvertiseOperational` returns an error which wraps the `*mdns.ConflictError`. A host name conflict is an error for both. `HandleConflict` handles a conflict found after a service is published; the advertiser's own responder calls it, and an application which shares its `mdns.Server` with `NewMDNSAdvertiserWithServer` passes it to `mdns.WithServerConflictHandler`.

- **A pluggable storage backend** for the persistent store. `store.KVStore` holds byte values under slash-separated keys and `store.TxKVStore` adds atomic multi-key transactions, which a device will need for the fail-safe. `store.FileKVStore` (one file per key, written atomically, transactions journaled) and `store.MemKVStore` are provided, and `store.NewStoreWithKVStore` builds the typed `Store` on any backend.
- `matter.WithCommissionerStore` passes a `Store` to a `Commissioner` instead of the file store under `~/.{app-name}/`.
- `store.NewMemStore`, an in-memory `Store` for tests, and `Store.DeleteCommissionee`, which forgets a device.
- **A device-side store**, the groundwork for running as a Matter device. `store.DeviceStore` keeps the fabrics a device has joined with their operational credentials, the Access Control entries and the group keys of each fabric, and removes all three together as RemoveFabric does. Its transactions let the changes made while a fail-safe is armed be committed or rolled back as one.
- **The PASE responder**, `pase.Responder`, the device side of PASE. It authenticates a commissioner against a `pase.Verifier` (w0, L, salt and iterations) rather than the passcode itself.
- **`matter/device`**, the start of the device role: a `Device` listens on UDP, answers PASE with its verifier, and hands each new session to the application. `CommissionableService` describes its `_matterc._udp` service (instance name, subtypes and TXT entries), which the default `MDNSAdvertiser` publishes with the go-mdns responder.
- **An Interaction Model server**, `im.Server`, which answers Invoke and Read (with wildcard paths) with registered command handlers and attribute readers. A report must fit in one message.
- `session.WithRole(session.RoleResponder)`, so a device can use a secure session with the responder's keys and session IDs.
- The device serves the Interaction Model on each PASE session with the **General Commissioning cluster**: ArmFailSafe, SetRegulatoryConfig, CommissioningComplete (over CASE only) and its attributes. The fail-safe guards the commissioning changes with a `DeviceStore` transaction, rolled back when it expires. `device.WithDeviceStore` sets the store.
- `credentials.AttestationProvider` and `credentials.Signer`, which a device proves its origin and signs with without exposing its private keys, with `NewAttestationProvider`, `NewSoftwareSigner`, `CreateCSR`, `BuildAttestationElements`, `BuildNOCSRElements` and `SignWithChallenge` for the device side of attestation and CSR.
- `credentials/testcreds`: the public test attestation credentials of the Matter SDK (project-chip/connectedhomeip, Apache License 2.0) for vendor 0xFFF1 and product 0x8000, for development and testing only. The source is given in the README, `NOTICE` and `matter/credentials/testcreds/certs/README.md`.
- The device serves the **Operational Credentials cluster**: AttestationRequest and CertificateChainRequest with the credentials `device.WithAttestationProvider` sets, CSRRequest with a newly generated operational key, AddTrustedRootCertificate, and AddNOC, which checks the NOC and writes the fabric, an Administer ACL entry for CaseAdminSubject and the IPK through the fail-safe's transaction. The NOCs, Fabrics, SupportedFabrics, CommissionedFabrics and TrustedRootCertificates attributes report the fabrics, the one being added included. `device.WithSupportedFabrics` sets how many fabrics the device can join.
- `credentials.ParseOperationalCertificate`, `VerifyRootCertificate` and `VerifyOperationalChain`, which read Matter TLV operational certificates and check a NOC chains to its root.
- **The CASE responder**, `caseprotocol.Responder`, the device side of CASE. It finds the fabric a Sigma1's destination ID names among the device's fabrics, proves the device's identity on it in Sigma2, and checks in Sigma3 that the initiator's NOC chains to that fabric's root. It resumes the sessions it keeps in a `caseprotocol.ResponderResumptionStore` (see below).
- The device answers **CASE** on the fabrics it has joined, the one being added under the fail-safe included, and serves the Interaction Model on CASE sessions, so commissioning completes: CommissioningComplete over CASE on the new fabric commits it. AddNOC binds the PASE session to the new fabric, and rolling the fail-safe back closes the CASE sessions on it. `Session.IsCASE` and `Session.PeerNodeID` describe a session.
- The device advertises an **operational service** (`_matter._tcp`, `<compressed fabric ID>-<node ID>` with the `_I` subtype) for each fabric it is on, from AddNOC on, so a commissioner finds it for CASE; rolling the fail-safe back withdraws it. `device.OperationalService` describes it.
- **The commissioning window.** A device advertises itself as commissionable and accepts PASE only while its window is open: at Start when it is on no fabric (`device.WithCommissioningTimeout`, 15 minutes by default), or after `OpenCommissioningWindow`. A PASE session takes the window: the device stops advertising, arms the fail-safe for 60 seconds and refuses other commissioners. A failed attempt, PASE failing or the fail-safe expiring, advertises again, and the window closes after 20 of them, when it times out, on `CloseCommissioningWindow`, or when CommissioningComplete succeeds, which also ends the PASE sessions.
- `pase.WithResponderEstablishedHandler` and `caseprotocol.WithResponderEstablishedHandler`, which hand the new session over before the initiator is told it is established, so the device has set it up by the time the initiator's first message arrives.
- `mattertest` commissions a `matter/device` Device with go-matter's own Commissioner over real mDNS and UDP, from discovery to CommissioningComplete.
- `mattertest` commissions a `matter/device` Device with **chip-tool** when it is installed (`$CHIP_TOOL` or `chip-tool` on the PATH, such as the chip-tool snap), and reads an attribute over CASE afterwards, logging chip-tool's output. `make test-chip-tool` runs only these tests, and `GO_MATTER_TEST_REQUIRE=chip-tool` fails them instead of skipping when chip-tool is missing. A GitHub Actions job installs Avahi and the chip-tool snap to run them.
- `TestChipToolOpensCommissioningWindow` has chip-tool open an enhanced commissioning window on the commissioned device, and a second chip-tool commissioner join a second fabric through it with the one-time passcode.
- The device handles **RemoveFabric** and **UpdateFabricLabel**. RemoveFabric removes a fabric with its ACL and group keys, and once the NOCResponse is out, closes the sessions on it and withdraws its operational service; a device left on no fabric opens its commissioning window again. UpdateFabricLabel labels the accessing fabric, refusing a label another fabric uses. `im.CommandResult.AfterResponse` runs a command's follow-up once its response is sent. The chip-tool window test also labels and removes the second fabric.
- `credentials.OperationalCertificate.CATs`, the CASE Authenticated Tags of a NOC.
- **Access control in `im.Server`.** `SetAccessChecker` subjects every invoke and read to a check with the privilege its handler requires (`im.WithPrivilege`; Operate for commands and View for attributes by default). A refused command or concrete read is answered with UNSUPPORTED_ACCESS, and a wildcard read leaves the attribute out. `HandleAttributeRead` registers a reader which gets the session and whether the read is fabric-filtered, for fabric-scoped attributes.
- The device enforces its **Access Control List**: a CASE request is granted when an entry of the session's fabric names its subject (node ID, or a CAT of at least the entry's version), the endpoint and cluster, and a privilege which grants the one required; a PASE session, which only exists while the commissioning window is open, is granted Administer. The General and Operational Credentials commands, and reading the NOCs, need Administer. CurrentFabricIndex reports the session's fabric, a fabric-filtered read of NOCs and Fabrics reports only it, and the certificates of other fabrics are left out of NOCs.
- `im.TimedInvoke`, which invokes a command in a timed interaction, as the commands which require one must be.
- `pase.Verifier.Bytes` and `pase.ParseVerifier`, the serialized verifier (w0 followed by L) the Administrator Commissioning cluster carries.
- The device serves the **Administrator Commissioning cluster**: OpenCommissioningWindow opens an enhanced window with the verifier and discriminator an administrator generated, advertised with CM=2, OpenBasicCommissioningWindow one with the device's own passcode, and RevokeCommissioning closes the window and ends a commissioning in progress; the WindowStatus, AdminFabricIndex and AdminVendorId attributes report the window. The commands need Administer and a timed interaction. `Device.OpenEnhancedCommissioningWindow` opens an enhanced window from the application.
- `im.Server` reports the **global attributes** of each cluster from what is registered: AttributeList, AcceptedCommandList, and GeneratedCommandList from the response commands `im.WithResponseCommand` declares. `Server.Endpoints` and `Server.Clusters` list what is registered.
- The device serves the **Descriptor cluster** on the root endpoint, as a Root Node (`device.RootNodeDeviceType`), with its ServerList and PartsList following the registered clusters and endpoints.
- **Writes in `im.Server`.** `HandleAttributeWrite` registers a writer, which gets the value as TLV (`AttributeWriteRequest.Decoder`), whether it appends to a list, and whether the write is timed; it requires Operate unless `im.WithPrivilege` says otherwise. The server answers a WriteRequest with the status of each write: UNSUPPORTED_WRITE for a read-only attribute, UNSUPPORTED_ACCESS for a refused one. The device's Basic Information NodeLabel is writable.
- `pake.Pake1.PA`, `pake.Pake3.CA` and `pake.WithPake2MessagePrecomputed`, which the responder needs.
- `store.PersistentCounter`, a counter that never repeats a value across restarts without persisting every increment, for the boot count and the global group message counters.
- **Device attestation verification** (6.2.3): the commissioner checks that the DAC chains to a trusted PAA through its PAI, that the vendor and product IDs of the DAC, the PAI and the PAA agree, and that the Certification Declaration is signed by a trusted key, covers the vendor and the product of the device's Basic Information, and covers the DAC's vendor and product (or names them as its DAC origin) and its PAA when it lists authorized PAAs. `credentials.AttestationVerifier` runs the procedure in one of three modes: `AttestationDevelopment`, the default, which also trusts the test PAA and test CD signing key of the Matter SDK; `AttestationProduction`, which rejects those test anchors, the test vendor IDs and Certification Declarations for development and test; and `AttestationNone`, which only checks the DAC signature and the nonce. A rejected device fails with a `credentials.AttestationError` naming the failure.
- `credentials/production`, which bundles a snapshot of the Distributed Compliance Ledger's production trust anchors: its 73 approved PAAs and the Certification Declaration signing certificates of the Connectivity Standards Alliance (CSA Certification Declaration Signing Keys 001 to 005), taken from the DCL mirror of the Matter SDK. Every mode but `AttestationNone` trusts them, so certified products are commissioned without further setup.
- `credentials/dcl`, a client of the DCL's REST API which reads the approved PAAs and the CD signing certificates, and `make update-production-certs`, which refreshes the bundled snapshot with it. The `dcl-certs` workflow runs it monthly and opens a pull request when the ledger changed.
- `credentials.AttestationTrustStore`, with `LoadAttestationTrustStore` (a directory of PAA certificates and one of CD signing certificates), `ParseAttestationTrustStore` and `MergeAttestationTrustStores`; `WithAttestationRejectedAnchors`; and `credentials.RevocationChecker` (`WithAttestationRevocationChecker`) for a revocation check.
- `credentials.ParseSignedCertificationDeclaration` and `ParseCertificationDeclaration`, which verify and decode a Certification Declaration, requiring its mandatory fields and format version 1.
- `testcreds.TestCDSigningCertificate`, the Matter SDK's test CD signing key "Matter Test CD Signing Authority".
- `matter.WithCommissionerAttestationMode`, `WithCommissionerAttestationTrustStore` and `WithCommissionerAttestationVerifier`, and `matter.NewAttestationVerifier`, `DefaultAttestationVerifier` and `DevelopmentAttestationTrustStore`. An `AttestationVerifier` can also be passed to `Commission` as a `CommissionOption`.
- **Attribute subscriptions** (8.5): `im.ExchangeMux.Subscribe`, and `Subscribe` of the `matter.AttributeSubscriber` a node from `Commissioner.Connect` implements, subscribe to attribute paths, wildcards included, and call a `ReportHandler` with the priming report and each report after, in order, with chunked reports and list items joined. A subscription answers its reports, takes itself for lost when no report arrives within its max interval and a liveness margin, and subscribes again with a backoff. Options set the intervals, `KeepSubscriptions`, fabric filtering, resubscription and an error handler.
- `im.ExchangeMux`, which reads a session for the exchanges this node initiates and those a peer initiates: responses go to whoever waits for their exchange, with `DefaultResponseTimeout`, and reports to their subscription. A report for an unknown subscription is answered with InvalidSubscription.
- `matterctl any subscribe <cluster-id> <attribute-id|*> <node ID> <endpoint ID>`, which prints the reports until interrupted.
- **CASE session resumption** (4.14.2.2), following connectedhomeip's `CASESession`. `caseprotocol.WithResumption` makes an initiator send the resumption ID and resume MIC of an earlier session in its Sigma1; a responder which still knows the session answers with Sigma2_Resume, which skips the certificates and signatures of a full CASE, and one which does not answers with a full Sigma2. `Initiator.ResumptionState` and `Resumed` tell the state to resume the next session with and how the session was established. `caseprotocol.WithResponderResumptionStore` lets a responder resume the sessions kept in a `ResponderResumptionStore`; `NewResponderResumptionStore` keeps the latest `DefaultResponderResumptions` in memory, one per initiator and fabric. The device keeps one and forgets a fabric's resumptions when the fabric is removed or updated.
- **Commissioner.Connect resumes the last session** with a node it connected to before, in memory only, and falls back to a full CASE when the node no longer knows it. The node it returns implements `matter.Reconnector`: `Reconnect` establishes a new session in place of the current one, through operational discovery, and `Resumed` tells whether the current session was resumed. A request which finds the session failed reconnects first.
- **Subscriptions follow a node to a new session.** `im.WithReconnect` lets a subscription whose session fails, or whose publisher stops answering on it, such as after a restart, subscribe again over the session a `ReconnectFunc` connects instead of ending; the subscriptions of a node from `Commissioner.Connect` set it, and all of them move over when one reconnects the node.
- **A key store for the fabric's private keys** (`matter/keystore`). `matter.WithCommissionerKeyStore` keeps the root CA key and the commissioner's operational key in a `keystore.KeyStore`, under `matter.RootKeyName` and `matter.OperationalKeyName`, instead of in the fabric record. Keys are used through `crypto.Signer`, so a key store can be backed by an HSM over PKCS#11, a cloud KMS or a TPM. `keystore.NewFileKeyStore` keeps one PKCS#8 PEM file per key at `0600`, refusing one others can read, and with `keystore.WithPassphrase` encrypts it with AES-256-GCM under a scrypt key; `keystore.NewStaticKeyStore` serves signers made elsewhere; `keystore.NewMemKeyStore` is for tests. `Start` moves the keys an existing fabric record holds into a key store which can import them, and removes them from the record once it has them.
- `credentials.NewSigner` makes a Matter `Signer` of any P-256 `crypto.Signer`; `credentials.NewCertificateAuthorityWithSigner` issues NOCs with a root key held by one; `credentials.GenerateControllerIdentityWithSigners` creates a fabric identity with keys made beforehand, and `ControllerIdentity` carries `RootSigner` and `Signer`. `config.WithAdministratorSigner` and `config.WithAdministratorRootSigner` set the administrator's keys as signers; CASE signs Sigma3 with the signer and checks that it is the key of the NOC. `credentials.ParsePrivateKey` parses a PKCS#8 or SEC 1 key.
- `matterctl` keeps the fabric's keys in a file key store when `MATTER_CTL_KEY_STORE` names its directory, encrypted with `MATTER_CTL_KEY_STORE_PASSPHRASE` when set; both are read from the environment only. `matterctl tui` creates a new fabric's keys there.
- **Events** (7.14, 10.6.8 to 10.6.10): `im.ReadEvents`, and `ReadEvents` of the `matter.EventReader` a connected node implements, read the events a node keeps of concrete or wildcard `EventRequestPath`s, joining the chunks of the report; `im.WithEvents` subscribes to events too, which reports carry in `Report.Events`. An `EventReport` has the event's path, number, priority, timestamp, with delta timestamps resolved, and data. `WithReadEventMin` and `WithEventMin` filter by event number, and a subscription which subscribes again asks for the events after the last one it reported.
- `matterctl any read-events` and `any subscribe-events`.
- `matterctl pairing --attestation development|production|none`, `--paa-trust-store <dir>` and `--cd-trust-store <dir>`.

### Fixed

- The CASE initiator acknowledges the SigmaFinished StatusReport the device sends reliably (4.12.7.1). A device retransmitted it about four times after each CASE, logged as "packet does not belong to this session".
- Every `Commissioner.Connect`, and so every `matterctl` command and TUI operation on a node, waited for the whole 5 s of the operational discovery although the node answered within milliseconds. The discovery now ends at the first response which gives the node's operational service with a port and an address (`mdns.UntilSearcher`, implemented by `NewDiscoverer`'s discoverer).
- After an inspect, `matterctl tui` showed the details of the first inventory row instead of the result of the inspect, since adding that row selected it.
- `matterctl tui` showed the node ID of a paired device as the hexadecimal of its decimal digits (`types.NodeID` formats itself in decimal), such as `3133…` for 0xB6C144BE822A44BA.
- Commissioning a device over BLE could fail at CASE with "no operational addresses found" although the device advertised its operational service with an address: the operational discovery took the first response, which, from a device which has just joined its network, is its commissionable service or its operational service before it has an address. It now takes the last response for the operational service instance with a port and an address, and searches again until one comes.
- Commissioning over BLE failed at once when BlueZ aborted the connection (`le-connection-abort-by-local`), as it does when the discovery's scan has not stopped yet. The connection is now tried up to 4 times, waiting longer each time, as connectedhomeip's Linux BLE layer does.
- `matterctl tui` hid why a pairing failed: it now shows the cause the commissioner returned.
- `Commissioner.Discover`, and so `Commission`, failed on a host without Bluetooth even when mDNS found the device, since a failing BLE scan aborted the discovery. A method which fails is now logged and the other's devices are returned; Discover fails only when both do. This also made `TestMockCommissioning`, and the GitHub Actions build job, fail wherever BlueZ is not running.
- Operational discovery never found a node: `mdns.NewOperationalNodeQuery` for a service instance asked for its PTR records, which an instance does not have, since go-mdns sends the query's own type instead of ANY. It now asks for ANY, and `mdns.Query` carries the question type (`WithQueryType`).
- `pbkdf.NewParamResponse` did not echo the initiator's random when the PBKDF parameters were given, so a responder with its own salt could not answer.
- A PASE initiator that fails to verify cB now sends a failure StatusReport, so the responder ends the exchange instead of waiting for Pake3 until its deadline.
- The commissioner did not check that the AttestationResponse and the CSRResponse echo the nonces of their requests (11.18.7.2, 11.18.7.6). It now rejects a response which does not.
- The CASE initiator accepted any NOC of the fabric from the responder, so a node of the fabric could answer for another. It now checks that the NOC names the node it targeted, and fails with `caseprotocol.ErrUnexpectedResponder` otherwise.

### Changed

- After a pairing which completes and is saved, `matterctl tui` selects the new node and inspects it, showing the pairing result above its inventory.
- The TUI's Create new fabric reads the vendor ID in hexadecimal, with or without `0x` and surrounding spaces (`FFF1`, `0xFFF1`), and no longer in decimal; the confirmation shows it in both. The TUI logs the inputs its forms reject, without the pairing code or the Wi-Fi password.
- `matterctl tui` is live by default: it opens the commissioner store and operates real devices, each operation still after a confirmation. `--offline` runs the fictional fixture, which was the default, and `--live` is gone.
- `make tui-debug` starts the TUI with its log at debug level, and `.gitignore` leaves the log files out.
- go-logger v1.4.0. The log of `matterctl tui` has millisecond timestamps, and is written to its file and its panel at once through `log.NewWriterLogger`, instead of the panel reading the file back.
- In the forms and dialogs of `matterctl tui`, the action (Validate, Send, Confirm) comes first, with the focus, and Cancel last. The pairing field shows the code as typed instead of masking it.
- `config.AdministratorConfig` has `Signer` and `RootSigner`, which an implementation of its own must add; they return false when the keys are bytes. `store.FabricRecord` omits `rootPrivateKey` and `privateKey` when they are empty, as they are when a key store keeps the keys.
- A node from `Commissioner.Connect` lives until it is closed: its session is read by an `im.ExchangeMux`, which times each response out after `DefaultResponseTimeout`, instead of failing every request once the connect deadline passed. `Node.Session()` returns the mux.
- The session package's helpers, such as `session.PeerMRPParameters`, see through a session wrapper which has `Unwrap() SecureSession`.
- **A commissioner now rejects a device whose attestation does not verify.** Commissioning a device whose PAA is not trusted fails with `AttestationFailurePAANotFound`; add the PAA with `WithCommissionerAttestationTrustStore`, or select `AttestationNone` for a device trusted otherwise. The commissioner reads the VendorID and ProductID of the device's Basic Information during attestation.
- A standalone MRP ack sets the initiator flag exactly when the acknowledged message did not, instead of always; a commissioner's acks are unchanged.
- `device.Session` no longer has `Transport()`: the device serves the Interaction Model on it.
- `device.Session.Keys` returns `session.SessionKeys`, since a session may now be a CASE one.
- `device.Advertiser` has `AdvertiseOperational`, which publishes the operational services, and `WithdrawCommissionable`, which withdraws the commissionable service when the commissioning window closes.
- go-mdns is updated to the version whose responder probes the names of a service before it publishes it, so `MDNSAdvertiser.AdvertiseCommissionable` and `AdvertiseOperational` return after about a second, when the services are published. A shared `mdns.Server` given to `NewMDNSAdvertiserWithServer` must be started before the device publishes.
- A device already on a fabric no longer advertises itself as commissionable at Start, and a commissioned device no longer accepts PASE until its commissioning window is opened again.
- `Store` no longer has a `Dir()` method, since a store which is not backed by a directory has none. `store.FileKVStore.Dir()` still returns it.
- A record is written to a temporary file and renamed into place, so a crash can no longer leave a truncated JSON file. The directory layout is unchanged, and an existing `~/.{app-name}/` directory is read as it is.

## [0.8.0] - 2026-09-23

The first tagged release. go-matter is a commissioner: it commissions a Matter device onto a fabric and operates it afterwards. Running as a Matter device is not implemented, and it is planned for v1.0.0.

### Added

- **Discovery**: a commissionable device is found over BLE and over mDNS, from a manual pairing code or a QR code payload.
- **Commissioning** over BLE (BTP) and over IP: PASE (SPAKE2+), the fail-safe and general commissioning flow, CSR and NOC issuance, and CASE. The whole exchange is bounded by a single deadline, because a device commits its new fabric to persistent storage and re-advertises itself over mDNS before CASE can start.
- **A persistent store** of the fabric and of the commissioned nodes, so that a node is reachable after a restart. `Commissioner.Connect()` reconnects to it with a fresh CASE handshake.
- **The Interaction Model**: Read, Write and Invoke, including the reassembly of a chunked list, over the Message Reliability Protocol.
- **Clusters**, as a client: Basic Information, Descriptor, General Commissioning, General Diagnostics, Network Commissioning, Operational Credentials, Access Control and On/Off.
- **Encoding**: TLV, the Matter message frame format, Base38, the manual pairing code and the QR code payload.
- **`matterctl`**, which scans, commissions and then reads, writes and invokes the clusters of a node from a terminal.

### Known limitations

- The device attestation chain of trust is **not validated**: the exchange runs and its response is parsed, but the certificate chain is accepted without being verified against the Distributed Compliance Ledger.
- There are no Interaction Model subscriptions: an attribute is read on demand.
- Thread commissioning, groups, bindings, scenes, OTA software update and CASE session resumption are not implemented.
- The On/Off cluster and the credentials handling have not been exercised against a wide range of real devices.
