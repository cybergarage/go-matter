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
	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/store"
)

// The events of the root node's clusters.
const (
	// 11.1.6. Basic Information Events.
	startUpEventID  im.EventID = 0x00
	shutDownEventID im.EventID = 0x01
	leaveEventID    im.EventID = 0x02
	// 11.12.8. General Diagnostics Events.
	bootReasonEventID im.EventID = 0x03
	// 9.10.7. Access Control Events.
	accessControlEntryChangedEventID im.EventID = 0x00
)

// BootReason is why the device booted, which its BootReason event tells
// (11.12.5.2. BootReasonEnum).
type BootReason uint8

// Boot reasons (11.12.5.2).
const (
	BootReasonUnspecified             BootReason = 0
	BootReasonPowerOnReboot           BootReason = 1
	BootReasonBrownOutReset           BootReason = 2
	BootReasonSoftwareWatchdogReset   BootReason = 3
	BootReasonHardwareWatchdogReset   BootReason = 4
	BootReasonSoftwareUpdateCompleted BootReason = 5
	BootReasonSoftwareReset           BootReason = 6
)

// WithBootReason sets why the device booted, which the BootReason event
// it emits when it starts tells. It is BootReasonUnspecified by default.
func WithBootReason(reason BootReason) Option {
	return func(d *Device) error {
		d.bootReason = reason
		return nil
	}
}

// changeType is the kind of change an AccessControlEntryChanged event
// tells (9.10.4.1. ChangeTypeEnum).
type changeType uint8

const (
	changeTypeChanged changeType = 0
	changeTypeAdded   changeType = 1
	changeTypeRemoved changeType = 2
)

// eventNumberCounterName is the persistent counter of the reservations of
// event numbers.
const eventNumberCounterName = "event-number"

// registerEvents declares the events of the root node, and how the
// Interaction Model server tells the fabric of a session, to report a
// fabric-sensitive event only to it.
func (d *Device) registerEvents() {
	srv := d.imServer
	for _, event := range []im.EventID{startUpEventID, shutDownEventID, leaveEventID} {
		srv.HandleEvent(rootEndpoint, BasicInformationClusterID, event)
	}
	srv.HandleEvent(rootEndpoint, GeneralDiagnosticsClusterID, bootReasonEventID)
	srv.HandleEvent(rootEndpoint, AccessControlClusterID, accessControlEntryChangedEventID, im.WithPrivilege(im.PrivilegeAdminister))
	srv.SetSessionFabric(func(sess im.SecureSession) uint8 {
		return d.lookupSession(sess).fabricIndex
	})
	// SubscriptionsPerFabric for each fabric the device supports (8.5.1).
	srv.SetSubscriptionLimits(defaultSubscriptionsPerFabric, int(d.supportedFabrics)*defaultSubscriptionsPerFabric)
}

// numberEvents numbers the events of this boot after those of the boots
// before (Matter Core 7.14.2.2). The store counts the reservations of
// im.EventNumberReservation numbers: the first of this boot was counted
// when it began, and each later one counts another.
func (d *Device) numberEvents() {
	counter, err := d.store.Counter(eventNumberCounterName, 1, 0)
	if err != nil {
		log.Errorf("device: open the event number counter: %v", err)
		return
	}
	reservation, err := counter.Next()
	if err != nil {
		log.Errorf("device: reserve event numbers: %v", err)
	}
	first := true
	d.imServer.SetEventNumbering(uint64(reservation)*im.EventNumberReservation, func(uint64) error {
		if first {
			first = false
			return nil
		}
		_, err := counter.Next()
		return err
	})
}

// emitEvent emits an event of the root node, and logs what fails.
func (d *Device) emitEvent(cluster im.ClusterID, event im.EventID, priority im.EventPriority, data im.EventWriter, opts ...im.EventOption) {
	emitRootEvent(d.imServer, cluster, event, priority, data, opts...)
}

func emitRootEvent(srv *im.Server, cluster im.ClusterID, event im.EventID, priority im.EventPriority, data im.EventWriter, opts ...im.EventOption) {
	if srv == nil {
		return
	}
	path := im.EventPath{Endpoint: rootEndpoint, Cluster: cluster, Event: event}
	if _, err := srv.EmitEvent(path, priority, data, opts...); err != nil {
		log.Errorf("device: emit the event 0x%02X of cluster 0x%04X: %v", event, cluster, err)
	}
}

// emitBootEvents emits the events of a boot: StartUp (11.1.6.1) and
// BootReason (11.12.8.4).
func (d *Device) emitBootEvents(softwareVersion uint32) {
	d.emitEvent(BasicInformationClusterID, startUpEventID, im.EventPriorityCritical, func(enc tlv.Encoder, tag tlv.Tag) error {
		enc.BeginStructure(tag)
		enc.PutUnsigned4(tlv.NewContextTag(0), softwareVersion)
		return enc.EndContainer()
	})
	reason := d.bootReason
	d.emitEvent(GeneralDiagnosticsClusterID, bootReasonEventID, im.EventPriorityCritical, func(enc tlv.Encoder, tag tlv.Tag) error {
		enc.BeginStructure(tag)
		enc.PutUnsigned1(tlv.NewContextTag(0), uint8(reason))
		return enc.EndContainer()
	})
}

// emitLeave emits the Leave event of the fabric the device leaves
// (11.1.6.3).
func emitLeave(srv *im.Server, fabricIndex uint8) {
	emitRootEvent(srv, BasicInformationClusterID, leaveEventID, im.EventPriorityInfo, func(enc tlv.Encoder, tag tlv.Tag) error {
		enc.BeginStructure(tag)
		enc.PutUnsigned1(tlv.NewContextTag(0), fabricIndex)
		return enc.EndContainer()
	})
}

// aclAdmin is who changed an ACL, as an AccessControlEntryChanged event
// tells it: the node ID of a CASE session, or the passcode ID of a PASE
// one, 0 for the commissioning window's (9.10.7.1).
type aclAdmin struct {
	nodeID     uint64
	overCASE   bool
	passcodeID uint16
}

// emitACLChanges emits an AccessControlEntryChanged event for each entry
// the fabric's ACL lost and gained (9.10.7.1). The event is fabric-
// sensitive: only the fabric of the ACL is told.
func emitACLChanges(srv *im.Server, fabricIndex uint8, admin aclAdmin, removed, added []store.ACLEntry) {
	emit := func(change changeType, entry store.ACLEntry) {
		emitRootEvent(srv, AccessControlClusterID, accessControlEntryChangedEventID, im.EventPriorityInfo, func(enc tlv.Encoder, tag tlv.Tag) error {
			enc.BeginStructure(tag)
			if admin.overCASE {
				enc.PutUnsigned8(tlv.NewContextTag(1), admin.nodeID) // AdminNodeID
				enc.PutNull(tlv.NewContextTag(2))                    // AdminPasscodeID
			} else {
				enc.PutNull(tlv.NewContextTag(1))
				enc.PutUnsigned2(tlv.NewContextTag(2), admin.passcodeID)
			}
			enc.PutUnsigned1(tlv.NewContextTag(3), uint8(change)) // ChangeType
			enc.BeginStructure(tlv.NewContextTag(4))              // LatestValue
			if err := encodeACLEntryFields(enc, entry); err != nil {
				return err
			}
			enc.PutUnsigned1(tlv.NewContextTag(fabricIndexTag), fabricIndex)
			if err := enc.EndContainer(); err != nil {
				return err
			}
			enc.PutUnsigned1(tlv.NewContextTag(fabricIndexTag), fabricIndex)
			return enc.EndContainer()
		}, im.WithEventFabricIndex(fabricIndex))
	}
	for _, entry := range removed {
		emit(changeTypeRemoved, entry)
	}
	for _, entry := range added {
		emit(changeTypeAdded, entry)
	}
}
