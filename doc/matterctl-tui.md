# matterctl full-screen controller

This first stage adds `matterctl tui`, with tview/tcell code confined to
`cmd/matterctl/internal/tui`. Existing CLI commands remain available. Library changes add explicit local identity generation/validation and exclusive initial
store creation, honor requested commissioning Node IDs, bound discovery separately,
and preserve caller cancellation through commissioning.

## Start

Use Go 1.25+ and a real terminal:

```sh
make tui                          # real devices, the store ~/.matterctl
make tui-debug                    # the same, with a debug log
make tui TUI_ARGS=--offline       # the fictional offline fixture
GOWORK=off go run ./cmd/matterctl tui --help
```

`--offline` uses fictional lights in memory. It creates no fabric, writes no
credentials, starts no BLE/mDNS transport and performs no device operations.
The pairing form still validates public test payloads and exercises a fixture
success/failure flow. Fixture state is discarded on exit.

Without `--offline`, the TUI is live, with a new or existing go-matter
commissioner fabric:

```sh
GOWORK=off go run ./cmd/matterctl tui
# Or select a compatible store location:
GOWORK=off go run ./cmd/matterctl tui --store-dir /path/to/controller/store
```

The default live store is `~/.matterctl`,
matching the CLI. An absent directory stays absent at startup. Choose **Create new
fabric** and enter an administrator vendor ID in hexadecimal, with or without
`0x` (`FFF1` or `0xFFF1`; surrounding spaces are ignored, decimal is not
accepted): your assigned ID, or 0xFFF1–0xFFF4 for development. The
confirmation shows the ID in hexadecimal and decimal, and a rejected ID is
logged. Validate, then explicitly confirm. Fabric/controller Node IDs,
P-256 keys, a self-signed root, controller NOC and 16-byte IPK are generated
locally; no network is started and no device is registered. Opening a file store can
recover its existing journal; use only one process per store. Opening the UI
lists local records without calling `Commissioner.Start`. The first confirmed
network operation starts the commissioner. Neither OS permissions nor existing
key permissions are changed. The library's log is off unless turned on (see
[Log](#log)). Only temporary isolated stores and fake commissioners were exercised for this work.

![matterctl tui on a real device: reading On/Off after a confirmation](images/matterctl-tui.jpg)

![Full-screen fictional controller](images/tui.png)

[Pairing form](images/tui-pair.png) · [Compact layout](images/tui-compact.png) ·
[First Fabric](images/tui-fabric.png) · [Create form](images/tui-fabric-create.png).
Screenshots are actual tcell simulation-screen cell output rasterized with a
monospace font, using fictional values and an empty pairing field.

## Log

The library's log is off by default: it would otherwise be printed over the
screen. Choose **Log: OFF (change level)** in the menu, or start with
`--log-level`:

`make tui-debug` starts at `debug`:

```sh
make tui-debug
make tui TUI_ARGS="--log-level info"
GOWORK=off go run ./cmd/matterctl tui --log-level info
GOWORK=off go run ./cmd/matterctl tui --log-level debug --log-file pairing.log
```

| Level | Writes |
| --- | --- |
| `off` | Nothing (the default; `make tui-debug` starts at `debug`) |
| `info` | The steps of each operation: discovery, PASE, attestation, CSR, AddNOC, CASE, and the start, duration and outcome of each TUI operation. No passcode |
| `debug` | Also every message sent and received as hex, the decrypted ones included, such as the fabric's IPK in AddNOC |

The log is written to `matterctl-YYYYMMDD-HHMMSS.log` in the directory
`matterctl tui` was started from, unless `--log-file` names another file, with
mode `0600`; an existing file is appended to and set to `0600`. Each line starts
with a timestamp in milliseconds. Turning the log off and on again keeps writing
to the same file. The last lines are shown in a panel under the
other panels; `l` shows the log full screen, where the arrows and PgUp/PgDn
scroll and End follows the end again. On exit, the file's path is printed.

The file is plain text, so it can be attached to an issue or handed to an
assistant such as Claude for analysis. The pairing code is never written to
it; a `debug` log holds the fabric's IPK, so share one only with people you
trust, and prefer `info` when it shows enough.

## Keys and menus

| Key | Action |
| --- | --- |
| Tab / Shift-Tab | Devices → Paths → Menu → Result |
| Up / Down / Enter | Select a device/path/menu item; Enter on device/path focuses Menu |
| `/` | Search saved name or hexadecimal node ID; Enter returns to Devices |
| Esc | Clear search, cancel a form, leave the full-screen log, or request in-flight operation cancellation |
| `l` | Show the log full screen, and back (also while an operation runs) |
| `?` | Show key help |
| `q` / Ctrl-C | Cancel pending work and restore terminal (q remains text in input fields) |

Pairing input accepts a manual 11/21 digit code (spaces/hyphens allowed), or an
`MT:` QR **text payload**, using the existing parsers. There is no camera/QR image
reader. Existing QR decoding supports the mandatory 11-byte payload only; optional
QR data is not supported. Only version 0 standard commissioning flow is accepted;
reserved setup PINs are rejected. Errors do not echo input. The field shows the
code as typed, and is cleared after validation; the code is never logged.

The form has two optional fields under the code, **Wi-Fi SSID** and **Wi-Fi
password**:

| Wi-Fi fields | Pairs |
| --- | --- |
| Both empty | A device already on the network, found over IP (mDNS). A device found over Bluetooth only is refused before anything is sent to it, asking for Wi-Fi |
| Both set | A new device, found over Bluetooth first (over IP otherwise), which is given the network with AddOrUpdateWiFiNetwork and ConnectNetwork |

The SSID has at most 32 bytes; the password 8 to 63 characters, or a
64-hex-digit PSK. Open networks are not supported. The password is masked, is
cleared after validation, and is never logged; the confirmation and the log
name the SSID only. Bluetooth commissioning is known to work on Linux (BlueZ);
on macOS, Core Bluetooth has refused the Matter service of a real device
(`uuidNotAllowed`), so commission over IP there, or from Linux.

Tab/Shift-Tab moves through form fields/buttons; the code field is initially
focused, and Enter moves to the next field, and from the last one to Validate. In every form and
dialog the action (Validate, Send, Confirm) comes first, with the focus, and
Cancel last; Esc cancels too. Validation precedes a separate confirmation.

Every read, inspect, invoke and pairing operation needs confirmation. Pairing
adds persistent access to a device; invoke changes device state. There is no
reset/unpair/factory-reset or batch action. Reload reads only local records.
A pairing which completes and is saved selects the new node and inspects it
right away, without a second confirmation, showing the pairing result above its
inventory; when that inspection fails, the pairing result stays, and Reconnect /
inspect retries it. Saved nodes are not inspected when the TUI starts.
Selection/search is locked during work to keep a response attached to the selected
node. Work runs outside the UI goroutine. A working indicator represents the whole
exchange; turn the log on to follow its stages (discovery, PASE, attestation,
CSR, AddNOC, CASE). A failed pairing shows the cause the commissioner returned. Read/inspect/invoke
have a 30-second deadline; pairing has 120 seconds. Esc requests cancellation and
waits for transport completion. Exit cancels work, restores the screen, then waits
up to five seconds for shutdown; an unfinished shutdown is reported as uncertain.
There is no automatic retry.

At fewer than 95 columns the panels stack. Forms and selections survive resizing;
60×24 minimum and 110×32 recommended. Smaller terminals remain cancellable but
can clip labels. Arrow keys scroll lists/results. Mouse is disabled.

## Implemented scope

- Fabric overview: public Fabric ID, compressed Fabric ID, administrator Node ID,
  vendor ID, local validation state and saved-node count. No key/IPK/certificate
  body is displayed. The initial generator uses a direct root-signed identity;
  intermediate-backed identities are currently blocked by the TUI.
- Local saved-device list, searchable by name/ID. `saved / unverified` is not a
  connectivity claim. Results describe the last operation; the CASE session is
  closed after each operation. There is no continuously monitored connected state.
- Reconnect / inspect: fresh CASE, Descriptor root PartsList, each endpoint's
  ServerList, and AttributeList/AcceptedCommandList global attributes. Unknown
  clusters/attributes are listed by numeric IDs. Missing lists are marked, not
  invented. Invoke is offered only for advertised On/Off Off/On/Toggle commands
  associated with an advertised OnOff attribute.
- Read: OnOff attribute 0x0000 of cluster 0x0006; Basic Information cluster 0x0028
  attributes VendorName (1), VendorID (2), ProductName (3), ProductID (4),
  HardwareVersion (7), HardwareVersionString (8). Other attributes have no TUI
  read action in this stage. No arbitrary security/key-bearing attribute display.
- On/Off invoke: acknowledged response and a subsequent fresh OnOff read are
  separately labelled. Failed readback means value unknown, even after a successful
  command. A failed or canceled invoke can have changed state: read before retrying
  Toggle. No generic write/raw invoke, timed commands, subscriptions or other
  cluster controls are implemented in the initial TUI. The existing CLI retains
  its numeric read/write/invoke functionality.
- Pairing: the existing commissioner PASE → attestation → AddNOC → CASE flow with
  a validated local fabric. The TUI provisions Wi-Fi when the optional Wi-Fi
  fields are filled in, not Thread, and does not ask for a requested device
  Node ID. The commissioner automatically assigns an unused
  operational ID, avoiding the administrator and saved IDs. The existing CLI
  keeps `pairing code <node ID|auto> <pairing code>`: decimal or explicit `0x`
  numeric IDs are honored, `auto` requests allocation, and reserved/duplicate IDs
  are rejected. Numeric arguments were previously silently ignored; callers
  relying on that defect should use `auto`. The code-wifi node argument has the
  same validation/forwarding contract. Without the Wi-Fi fields, devices must
  already have an operational IP network path. Unsupported transport/cluster failures
  remain failures. Library attestation limitations still apply.

## Persistence, cancellation and duplicates

New identity creation uses a synced temporary file and an exclusive hard link
to publish `fabric.json` without replacing any existing file, including corrupt
records. Unsupported filesystems/backends fail rather than fall back to unsafe
replacement. A failed pre-publication save leaves no partial identity; a crash
after publication leaves the complete identity. Cancel before publication stops
creation; publication itself cannot be undone, so reload before retrying an
uncertain result. Existing orphaned node records block bootstrap. Restart loads
and validates the same identity, and first network use restores it in Start.
Other shared-store operations still require one process per directory.

The backend supplies the same `matter/store.Store` to the commissioner and the
UI. Existing fabric configuration is loaded by Start; successful commissioning
saves the fabric and commissionee record. A tracking wrapper detects write errors
which the library otherwise logs without failing Commission. The UI verifies a
saved record and distinguishes **joined / saved** from **joined / local save
failed**. Never interpret the latter as an uncommissioned device. Restart access
is only expected if both fabric and node data were saved and remain valid.

Individual file writes are atomic; the commissioner does not atomically commit
fabric + node records together. There is no remote rollback API in this flow.
Canceled/failed commissioning may have crossed AddNOC or CommissioningComplete;
the UI cannot promise that the device's fail-safe will revert it. It does not
delete old records, roll back device access or retry automatically. Protocol
failures before success do not initiate new local saves in the TUI. A partial
save needs deliberate recovery using the existing store/device administrator.

Store identity is compressedFabricID + nodeID: saving the same identity replaces
one record. A manual code does not identify a physical device uniquely, so the
TUI cannot reliably pre-detect commissioning the same physical device twice.
Only records matching the active Fabric ID and compressed Fabric ID are selectable.
There is one active Fabric per store and no multi-Fabric selector. Duplicate IDs
within that selection are refused; records without a Fabric cannot be operated.
The offline fixture rejects its duplicate pairing; this is not a live-device
identity guarantee. Existing store tests cover atomic writes, rollback, journal
recovery and file modes, and TUI tests cover save failure and restart listing.

Pairing/PIN/key material never enters TUI logs or screenshots. Library logging
is disabled for the entire TUI entry, including live operations, and raw errors
from commissioning/storage are not displayed. The CLI pairing commands also stop logging onboarding/Wi-Fi inputs and use the
full commissioning timeout so the existing CLI remains compatible with caller
cancellation.
The store contains plaintext private keys under the library's restrictive modes;
this draft performs no chmod, migration, OS permission grants or credential export.

## Apple Home and multi-admin

An Apple Home registration is on Apple's fabric. This controller cannot reuse
Apple Home's keys or automatically operate its devices. A device already paired
elsewhere must support multi-admin and have its commissioning window opened by
an existing administrator. Follow that ecosystem/device's pairing-mode flow and
use its newly supplied commissioning code, not an assumption that the original
printed code remains active. Network reachability and device fabric capacity are
also required. Apple documents the pairing-mode procedure in
[Pair and manage your Matter accessories](https://support.apple.com/en-us/102135).
This TUI does not open another ecosystem's commissioning window or remove its
fabric. No Apple Home device was discovered, paired or operated for this work.

## Verification and remaining work

```sh
make check-tui
```

Checks use fictional backends, temporary/in-memory stores and ephemeral test
identities. Test private keys/IPKs are never printed or committed. They are
discarded with each test directory; no real controller store is initialized. They cover forms and their button order, the log file and panel, invalid code/checksum, manual/QR parsing,
confirmation cancellation, Tab/search/resize, async cancel/timeout, screen exit,
command allowlisting, acknowledgement versus readback failure, persistence failure,
identity replacement/restart listing, commissioning context cancellation, and
existing CLI parser/cluster-command regressions. The darwin/arm64 binary is built on macOS with CGO/CoreBluetooth; linux/arm64
is cross-built with CGO disabled. Linux CI runs TUI checks in a fresh network
namespace; macOS uses only the same offline fixture tests. TUI checks never start BLE/mDNS, household LAN discovery,
advertisements, physical pairing, or persistent user-credential creation.

Full repository integration and chip-tool jobs continue to run in their existing
CI runner environment. Do not run `make test` on a household network for this TUI
check: other packages contain network/BLE integration tests. Wi-Fi/Thread forms, more cluster controls, stage-level progress, full commissioning
rollback/atomic persistence, concurrent store locking and physical-device testing
remain follow-up work. This is a reviewable initial controller, not a tested
replacement for a certified controller.

UI dependencies: tview v0.42.0 (MIT), tcell v2.8.1 (Apache-2.0). See
[third-party notices](tui-third-party-notices.md). Navigation follows the public
[uecho-simulator controller](https://github.com/cybergarage/uecho-simulator/blob/main/README.md);
no simulator code or assets were copied.

## Definition-backed display and read (stage 2)

Inventory now combines only observed Descriptor/device-global IDs with the
partial offline `datamodel` catalog. Rows include DeviceTypeList with observed
and dictionary revisions, server and client cluster roles, attributes, accepted
commands (`client` request schemas) and generated commands (`server` response
schemas). Labels retain numeric IDs even when metadata is missing. Dictionary
presence never creates rows or implies device support, conformance or ACL access.
Client clusters do not gain server attribute reads. Missing lists stay visible
as unavailable/error, rather than becoming empty observed lists.

Server cluster details show AttributeList, AcceptedCommandList,
GeneratedCommandList, FeatureMap raw bits, ClusterRevision and acquisition time.
Revision differences are labelled; feature/conformance expressions are not
interpreted. Descriptor and Basic Information ZAP inputs were individually
reviewed as Apache-2.0 at the existing pinned SDK commit; the catalog now holds
every cluster of the SDK 1.6.1 (157 clusters / 697 types, 98 device profiles, 5 globals). Swift's
stage-1 vendored snapshot remains pinned to its existing three-cluster producer.

Each observed attribute row allows an explicitly confirmed read attempt. Scalar
bool, signed/unsigned integer, float, UTF-8, octet and null values show the
metadata type, decoded raw value and acquisition timestamp. Live nodes use
`ReadValueAttribute` for scalar, null, Structure, List and Array values, retaining
wire types, tags and ordered nesting. Known struct fields use cluster-scoped SDK
names; unknown fields retain their numeric tags and TLV types. No absent fields
or defaults are synthesized. The legacy scalar `ReadAttribute` still rejects
containers with `ErrNonScalarAttribute`.

The new reader validates the complete message, exact requested path and status
before returning an observation. It rejects truncation, invalid lengths, duplicate
structure/path fields and trailing bytes. Limits are 1 MiB per decrypted response,
32 levels from the root and 4096 elements (including envelope/unknown fields).
Same-message list appends require an explicit Null ListIndex. Cross-message
chunking and indexed updates remain unsupported and never produce a FRESH READ.
IM status distinguishes unsupported and access-denied results. A listed
attribute is not a promise that its read will succeed.

Units are shown only when explicitly declared in the imported definition; no
unit, scale or default is guessed. For example `temperature` in these ZAP inputs
has no declared unit/scale, so `-500` remains the raw signed value. Raw display
means decoded TLV values, not an exact wire-packet dump. Conditions, constraints,
privileges and nullable information remain metadata, not authorization.

Changing node, filtering/reloading or starting a fresh inspection clears prior
inventory and observations. Attribute selection clears the previous value.
Generation checks discard late results and stale confirmation callbacks.
Successful reads preserve the selected node's inventory. Failed reads show no
previous value; failed reloads keep no previously saved-node routes.

![Definition metadata, fictional inventory](images/tui-metadata.png)
![Typed observation, fictional value](images/tui-observation.png)
[60×24 compact observation](images/tui-metadata-compact.png).

These are actual tcell SimulationScreen captures rendered from cells with a
monospace font. Both layouts remain scrollable via focus and arrow keys; a small
terminal cannot show every metadata line simultaneously. Tests use only Demo,
fake nodes and read-only fake inventory sources. The tests perform no discovery,
Fabric, permission or signing operation on a physical device. SET and
new Invoke forms remain stage 3; existing confirmed On/Off Invoke is unchanged.

Stage-1 PR #14 and stage-2 PR #15 are merged into main. Their combined
generated catalog retains schemaVersion=1 and the additional inventory inputs.
The homekit-ios #6 pin is not updated by this display change.

## Limited DB-driven SET (stage 3)

The SET editor is separate from power Invoke. Initial physical targets are only
On/Off `OnTime` (0x4001), `OffWaitTime` (0x4002), and nullable `StartUpOnOff`
(0x4003). Writing the readonly `OnOff` value is forbidden. StartUpOnOff changes
startup policy, not current power. Door Lock, credentials and other configuration
clusters are outside the initial allowlist; no Level Control inputs were added.

Input schemas derive declared enum entries, nullable permission, integer storage
widths and explicit min/max bounds from the DB. The scalar engine supports bool,
bounded signed/unsigned integers and known enums/null. This subset has unsigned
and enum physical targets; bool/signed processing is tested with synthetic
metadata without adding riskier device targets. String/float/bitmap/structure/
list writes, unknown constraints and TimedWrite are unavailable with a reason.

Only the audited single Lighting (`LT`) conformance term is evaluated. The
observed cluster revision must exactly match the dictionary, Lighting must be
present, OffOnly must be absent, and unknown feature bits/unevaluated conditions
block SET. The selected attribute must be observed. Immediately before Write,
AttributeList, FeatureMap and ClusterRevision are fetched again using the same
fresh CASE session. Presence is not ACL permission: the device can reject Write
or subsequent Read, and the status is displayed explicitly.

One editor shows node, endpoint, cluster, attribute and allowed values, with
selection and direct input together. Initial focus is the input; Enter there
sends once, Esc cancels before submission. There is no second confirmation.
While work is pending duplicate Enter cannot transmit again. Selection epoch
checks reject stale editors and late results. Settings in Demo are scoped by
node/endpoint/cluster/attribute and are discarded on exit.

WRITE ACK is separate from a subsequent freshly requested GET:

- MATCH: the typed value agrees with the requested value.
- MISMATCH: a fresh value exists and differs (including a type difference).
- UNKNOWN: read failed, was rejected, timed out, was canceled or could not decode.

A missing Write response is an unknown outcome, not rejection or verified
success. An explicit device rejection is shown with its IM/cluster status.
Cancellation after ACK retains the ACK evidence. No automatic retry, rollback,
subscription or persistent operation resume is implemented.

![Single SET editor, fictional input](images/tui-set-editor.png)
[60×24 editor](images/tui-set-editor-compact.png).
![Write ACK and fresh GET match, fictional state](images/tui-set-match.png)

Tests cover range/enum/null validation, bool/signed TLV processing, exact-target
fixture storage, failed/changed fresh advertisement, unknown conditions, device
rejection, ACK versus readback, stale editor/result, duplicate Enter, Esc and
timeout. All visual captures use tcell SimulationScreen and fictional values.
No household device or real transport was accessed in this implementation work.

Integration: #14 and #15 were squash-merged into main at
`99260bc5042b465dfd5bc85968a0d0942fc63b8a`. The stage-3 branch merges that
main without rewriting its published history; its remaining diff is SET only.
The combined catalog matches main byte-for-byte.
A combined fixture test requires schemaVersion=1, Descriptor/Basic Information,
98 profiles / 5 clusters / 126 types / 5 globals. No rewrite of #15 is necessary.
homekit-ios #6's original pinned snapshot remains unchanged.
