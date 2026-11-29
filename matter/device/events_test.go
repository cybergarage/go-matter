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
	"testing"

	"github.com/cybergarage/go-matter/matter/cluster/generalcommissioning"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/protocol/session"
	"github.com/cybergarage/go-matter/matter/store"
)

// eventField returns the field of an event's data with a context tag.
func eventField(e im.EventReport, tag uint8) *im.AttributeValue {
	if e.Data == nil {
		return nil
	}
	for _, child := range e.Data.Children {
		if ct, ok := child.Element.Tag().(tlv.ContextTag); ok && uint8(ct.ContextNumber()) == tag {
			return child
		}
	}
	return nil
}

func eventUnsigned(t *testing.T, e im.EventReport, tag uint8) uint64 {
	t.Helper()
	f := eventField(e, tag)
	if f == nil {
		t.Fatalf("the event 0x%02X of cluster 0x%04X has no field %d", e.Path.Event, e.Path.Cluster, tag)
	}
	v, ok := f.Element.Unsigned()
	if !ok {
		t.Fatalf("the field %d of the event 0x%02X is not unsigned", tag, e.Path.Event)
	}
	return v
}

func readRootEvents(t *testing.T, sess session.SecureSession, cluster im.ClusterID) []im.EventReport {
	t.Helper()
	endpoint := im.EndpointID(rootEndpoint)
	events, err := im.ReadEvents(sess, []im.EventRequestPath{{Endpoint: &endpoint, Cluster: &cluster, Event: nil, IsUrgent: false}})
	if err != nil {
		t.Fatalf("ReadEvents(cluster 0x%04X) error = %v", cluster, err)
	}
	for _, e := range events {
		if e.Status != nil {
			t.Fatalf("ReadEvents(cluster 0x%04X) status %+v", cluster, e.Status)
		}
	}
	return events
}

// TestDeviceEmitsTheRootNodeEvents commissions the device and reads the
// events of its root node: StartUp and BootReason from its start, the
// AccessControlEntryChanged events of the ACL AddNOC made and of a write,
// and the Leave of a fabric it is removed from.
func TestDeviceEmitsTheRootNodeEvents(t *testing.T) {
	d, adv, _, _, first := commissionedDevice(t)

	boot := readRootEvents(t, first, BasicInformationClusterID)
	if len(boot) != 1 || boot[0].Path.Event != startUpEventID || boot[0].Priority != im.EventPriorityCritical {
		t.Fatalf("Basic Information events = %+v, want StartUp", boot)
	}
	if v := eventUnsigned(t, boot[0], 0); v != uint64(d.basicInfo.softwareVersion) {
		t.Fatalf("StartUp SoftwareVersion = %d, want %d", v, d.basicInfo.softwareVersion)
	}
	diagnostics := readRootEvents(t, first, GeneralDiagnosticsClusterID)
	if len(diagnostics) != 1 || diagnostics[0].Path.Event != bootReasonEventID || eventUnsigned(t, diagnostics[0], 0) != uint64(BootReasonUnspecified) {
		t.Fatalf("General Diagnostics events = %+v, want BootReason Unspecified", diagnostics)
	}

	// AddNOC gave the administrator its entry, over PASE.
	acl := readRootEvents(t, first, AccessControlClusterID)
	if len(acl) != 1 || eventUnsigned(t, acl[0], 3) != uint64(changeTypeAdded) || eventUnsigned(t, acl[0], 2) != 0 || eventUnsigned(t, acl[0], fabricIndexTag) != 1 {
		t.Fatalf("AccessControl events after commissioning = %+v, want the admin entry Added by the passcode", acl)
	}
	if f := eventField(acl[0], 1); f == nil || !f.Element.Type().IsNull() {
		t.Fatalf("AdminNodeID of the entry AddNOC added = %+v, want null", f)
	}

	// A write over CASE replaces the entry by two: the old one is
	// removed, and both new ones are added, by the administrator's node.
	view := aclEntryFields{privilege: uint8(store.PrivilegeView), authMode: uint8(store.AuthModeCASE), subjects: []uint64{testAdminNodeID + 7}, targets: nil}
	admin := aclEntryFields{privilege: uint8(store.PrivilegeAdminister), authMode: uint8(store.AuthModeCASE), subjects: []uint64{testAdminNodeID}, targets: nil}
	if status := writeACL(t, first, admin, view); status != im.StatusSuccess {
		t.Fatalf("write ACL: status 0x%02X", uint8(status))
	}
	acl = readRootEvents(t, first, AccessControlClusterID)[1:]
	wantChanges := []changeType{changeTypeRemoved, changeTypeAdded, changeTypeAdded}
	if len(acl) != len(wantChanges) {
		t.Fatalf("AccessControl events after the write = %d, want %d", len(acl), len(wantChanges))
	}
	for i, e := range acl {
		if got := eventUnsigned(t, e, 3); got != uint64(wantChanges[i]) {
			t.Fatalf("event %d ChangeType = %d, want %d", i, got, wantChanges[i])
		}
		if got := eventUnsigned(t, e, 1); got != testAdminNodeID {
			t.Fatalf("event %d AdminNodeID = 0x%X, want 0x%X", i, got, uint64(testAdminNodeID))
		}
		if latest := eventField(e, 4); latest == nil || !latest.Element.Type().IsStructure() {
			t.Fatalf("event %d LatestValue = %+v, want the entry", i, latest)
		}
	}

	// A second fabric does not see the first's AccessControl events, and
	// the device tells it leaves it.
	if err := d.OpenCommissioningWindow(MinCommissioningTimeout); err != nil {
		t.Fatal(err)
	}
	client2 := dialDevice(t, d)
	pase2 := paseSession(t, client2)
	ca2 := newTestCA(t, testFabricID+1)
	addNOCOverPASE(t, pase2, ca2, testCommissioneeNode+1)
	second := caseSession(t, client2, ca2.admin(t, testAdminNodeID), testCommissioneeNode+1)
	if err := generalcommissioning.CommissioningComplete(second, 0); err != nil {
		t.Fatal(err)
	}
	waitOperational(t, adv, 2)
	for _, e := range readRootEvents(t, second, AccessControlClusterID) {
		if eventUnsigned(t, e, fabricIndexTag) != 2 {
			t.Fatalf("the second fabric read an AccessControl event of fabric %d", eventUnsigned(t, e, fabricIndexTag))
		}
	}
	if status, _ := removeFabric(t, first, 2); status != NOCStatusOK {
		t.Fatalf("RemoveFabric(2) = %d, want OK", status)
	}
	events := readRootEvents(t, first, BasicInformationClusterID)
	last := events[len(events)-1]
	if last.Path.Event != leaveEventID || eventUnsigned(t, last, 0) != 2 {
		t.Fatalf("the last Basic Information event = %+v, want the Leave of fabric 2", last)
	}
	if last.EventNumber <= boot[0].EventNumber {
		t.Fatalf("Leave is numbered %d, not after StartUp's %d", last.EventNumber, boot[0].EventNumber)
	}
}

// TestDeviceNumbersEventsAfterARestart restarts a device on the same
// store: its StartUp is numbered after every event of the boot before.
func TestDeviceNumbersEventsAfterARestart(t *testing.T) {
	ds := store.NewMemDeviceStore()
	srv := func() *Device {
		d, err := New(WithDeviceStore(ds), WithPasscode(testPasscode), WithAddress("127.0.0.1:0"), WithAdvertiser(nil), WithBootReason(BootReasonSoftwareReset))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	first := srv()
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	for range im.EventNumberReservation + 10 {
		first.emitEvent(BasicInformationClusterID, leaveEventID, im.EventPriorityDebug, nil)
	}
	last, err := first.imServer.EmitEvent(im.EventPath{Endpoint: rootEndpoint, Cluster: BasicInformationClusterID, Event: leaveEventID}, im.EventPriorityDebug, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Stop(); err != nil {
		t.Fatal(err)
	}

	second := srv()
	if err := second.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Stop() })
	next, err := second.imServer.EmitEvent(im.EventPath{Endpoint: rootEndpoint, Cluster: BasicInformationClusterID, Event: leaveEventID}, im.EventPriorityDebug, nil)
	if err != nil {
		t.Fatal(err)
	}
	// StartUp and BootReason took the two numbers before it.
	if next < last+3 {
		t.Fatalf("after the restart an event is numbered %d, not above %d of the boot before", next, last)
	}
}
