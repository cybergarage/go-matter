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

package im

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cybergarage/go-matter/matter/encoding/tlv"
)

const (
	eventTestCluster ClusterID = 0x0028 // Basic Information
	startUpEvent     EventID   = 0x00
	shutDownEvent    EventID   = 0x01
	leaveEvent       EventID   = 0x02
)

// eventTestServer serves Basic Information on endpoint 0, which declares
// its StartUp, ShutDown and Leave events.
func eventTestServer() *Server {
	srv := NewServer()
	srv.HandleAttribute(0, eventTestCluster, 0x0000, func(enc tlv.Encoder, tag tlv.Tag) Status {
		enc.PutUnsigned2(tag, 1)
		return StatusSuccess
	})
	for _, ev := range []EventID{startUpEvent, shutDownEvent, leaveEvent} {
		srv.HandleEvent(0, eventTestCluster, ev)
	}
	return srv
}

// softwareVersion writes the fields of a StartUp event.
func softwareVersion(v uint32) EventWriter {
	return func(enc tlv.Encoder, tag tlv.Tag) error {
		enc.BeginStructure(tag)
		enc.PutUnsigned4(tlv.NewContextTag(0), v)
		return enc.EndContainer()
	}
}

func emit(t *testing.T, srv *Server, event EventID, priority EventPriority, data EventWriter, opts ...EventOption) uint64 {
	t.Helper()
	n, err := srv.EmitEvent(EventPath{Endpoint: 0, Cluster: eventTestCluster, Event: event}, priority, data, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func eventNumbers(events []EventReport) []uint64 {
	numbers := make([]uint64, 0, len(events))
	for _, e := range events {
		if e.Status == nil {
			numbers = append(numbers, e.EventNumber)
		}
	}
	return numbers
}

func endpointPtr(e EndpointID) *EndpointID { return &e }

func TestServerReadsEvents(t *testing.T) {
	srv := eventTestServer()
	srv.SetEventNumbering(0, nil)
	before := time.Now()
	startUp := emit(t, srv, startUpEvent, EventPriorityCritical, softwareVersion(7))
	leave := emit(t, srv, leaveEvent, EventPriorityInfo, nil)
	client := startServer(t, srv)

	events, err := ReadEvents(client, []EventRequestPath{{Endpoint: endpointPtr(0), Cluster: nil, Event: nil, IsUrgent: false}})
	if err != nil {
		t.Fatalf("ReadEvents() error = %v", err)
	}
	if got := eventNumbers(events); !slices.Equal(got, []uint64{startUp, leave}) {
		t.Fatalf("event numbers = %v, want %v", got, []uint64{startUp, leave})
	}
	e := events[0]
	if e.Path != (EventPath{Endpoint: 0, Cluster: eventTestCluster, Event: startUpEvent}) || e.Priority != EventPriorityCritical {
		t.Fatalf("StartUp = %+v", e)
	}
	if at, ok := e.Time(); !ok || at.Before(before.Truncate(time.Millisecond)) || time.Now().Before(at) {
		t.Fatalf("StartUp time = %v, %v; want an epoch time since %v", at, ok, before)
	}
	if e.Data == nil || len(e.Data.Children) != 1 {
		t.Fatalf("StartUp data = %+v, want SoftwareVersion", e.Data)
	}
	if v, _ := e.Data.Children[0].Element.Unsigned(); v != 7 {
		t.Fatalf("SoftwareVersion = %d, want 7", v)
	}
	if events[1].Data != nil {
		t.Fatalf("Leave data = %+v, want none", events[1].Data)
	}

	// EventMin leaves out the events before it.
	events, err = ReadEvents(client, []EventRequestPath{{Endpoint: nil, Cluster: nil, Event: nil, IsUrgent: false}}, WithReadEventMin(leave))
	if err != nil || !slices.Equal(eventNumbers(events), []uint64{leave}) {
		t.Fatalf("ReadEvents(EventMin) = %v, %v; want [%d]", eventNumbers(events), err, leave)
	}
}

func TestServerReportsTheStatusOfAnUnsupportedEventPath(t *testing.T) {
	srv := eventTestServer()
	client := startServer(t, srv)
	for _, tc := range []struct {
		path EventRequestPath
		want Status
	}{
		{NewEventRequestPath(0, eventTestCluster, 0x7F), StatusUnsupportedEvent},
		{NewEventRequestPath(0, 0x0006, 0), StatusUnsupportedCluster},
		{NewEventRequestPath(9, eventTestCluster, startUpEvent), StatusUnsupportedEndpoint},
	} {
		events, err := ReadEvents(client, []EventRequestPath{tc.path})
		if err != nil {
			t.Fatalf("ReadEvents(%+v) error = %v", tc.path, err)
		}
		if len(events) != 1 || events[0].Status == nil || events[0].Status.IMStatus != uint8(tc.want) {
			t.Fatalf("ReadEvents(%+v) = %+v, want status 0x%02X", tc.path, events, uint8(tc.want))
		}
	}
}

func TestServerChecksTheAccessToEvents(t *testing.T) {
	srv := eventTestServer()
	srv.HandleEvent(0, eventTestCluster, 0x10, WithPrivilege(PrivilegeAdminister))
	srv.SetAccessChecker(func(req AccessRequest) bool { return req.Privilege <= PrivilegeView })
	emit(t, srv, startUpEvent, EventPriorityCritical, softwareVersion(1))
	admin := emit(t, srv, 0x10, EventPriorityInfo, nil)
	client := startServer(t, srv)

	events, err := ReadEvents(client, []EventRequestPath{{Endpoint: nil, Cluster: nil, Event: nil, IsUrgent: false}})
	if err != nil || len(events) != 1 || events[0].Path.Event != startUpEvent {
		t.Fatalf("a wildcard read = %+v, %v; want the StartUp event only", events, err)
	}
	events, err = ReadEvents(client, []EventRequestPath{NewEventRequestPath(0, eventTestCluster, 0x10)})
	if err != nil || len(events) != 1 || events[0].Status == nil || events[0].Status.IMStatus != uint8(StatusUnsupportedAccess) {
		t.Fatalf("a read of the event %d needing Administer = %+v, %v; want UnsupportedAccess", admin, events, err)
	}
}

func TestServerReportsAFabricSensitiveEventToItsFabricOnly(t *testing.T) {
	srv := eventTestServer()
	srv.SetSessionFabric(func(SecureSession) uint8 { return 1 })
	ours := emit(t, srv, leaveEvent, EventPriorityInfo, nil, WithEventFabricIndex(1))
	emit(t, srv, leaveEvent, EventPriorityInfo, nil, WithEventFabricIndex(2))
	everyone := emit(t, srv, startUpEvent, EventPriorityCritical, softwareVersion(1))
	client := startServer(t, srv)

	events, err := ReadEvents(client, []EventRequestPath{{Endpoint: nil, Cluster: nil, Event: nil, IsUrgent: false}})
	if err != nil || !slices.Equal(eventNumbers(events), []uint64{ours, everyone}) {
		t.Fatalf("ReadEvents() = %v, %v; want [%d %d]", eventNumbers(events), err, ours, everyone)
	}
}

func TestServerNumbersEventsFromWhatItReserved(t *testing.T) {
	srv := eventTestServer()
	var reserved []uint64
	fail := true
	srv.SetEventNumbering(5000, func(upTo uint64) error {
		reserved = append(reserved, upTo)
		if fail {
			fail = false
			return errors.New("the store is full")
		}
		return nil
	})
	first := emit(t, srv, startUpEvent, EventPriorityCritical, nil)
	for range EventNumberReservation - 1 {
		emit(t, srv, leaveEvent, EventPriorityDebug, nil)
	}
	last := emit(t, srv, leaveEvent, EventPriorityDebug, nil)
	if first != 5000 || last != 5000+EventNumberReservation {
		t.Fatalf("event numbers %d to %d, want 5000 to %d", first, last, 5000+EventNumberReservation)
	}
	if !slices.Equal(reserved, []uint64{5000 + EventNumberReservation, 5000 + 2*EventNumberReservation}) {
		t.Fatalf("reserved %v, want a reservation at the first event and when it ran out", reserved)
	}
}

func TestServerKeepsTheLatestEventsOfEachPriority(t *testing.T) {
	saved := eventBufferSizes
	eventBufferSizes = [EventPriorityCritical + 1]int{1, 2, 1}
	t.Cleanup(func() { eventBufferSizes = saved })
	srv := eventTestServer()
	critical := emit(t, srv, startUpEvent, EventPriorityCritical, nil)
	emit(t, srv, leaveEvent, EventPriorityInfo, nil)
	info1 := emit(t, srv, leaveEvent, EventPriorityInfo, nil)
	info2 := emit(t, srv, leaveEvent, EventPriorityInfo, nil)
	client := startServer(t, srv)

	events, err := ReadEvents(client, []EventRequestPath{{Endpoint: nil, Cluster: nil, Event: nil, IsUrgent: false}})
	if err != nil || !slices.Equal(eventNumbers(events), []uint64{critical, info1, info2}) {
		t.Fatalf("ReadEvents() = %v, %v; want [%d %d %d]", eventNumbers(events), err, critical, info1, info2)
	}
}

func TestServerReadsEventsInChunks(t *testing.T) {
	srv := eventTestServer()
	padding := bytes.Repeat([]byte{0xA5}, 200)
	want := make([]uint64, 0, 20)
	for range 20 {
		want = append(want, emit(t, srv, leaveEvent, EventPriorityInfo, func(enc tlv.Encoder, tag tlv.Tag) error {
			enc.BeginStructure(tag)
			if err := enc.PutOctet(tlv.NewContextTag(0), padding); err != nil {
				return err
			}
			return enc.EndContainer()
		}))
	}
	client := startServer(t, srv)
	events, err := ReadEvents(client, []EventRequestPath{{Endpoint: nil, Cluster: nil, Event: nil, IsUrgent: false}})
	if err != nil || !slices.Equal(eventNumbers(events), want) {
		t.Fatalf("ReadEvents() = %v, %v; want the 20 events", eventNumbers(events), err)
	}
}

func TestServerReportsSubscribedEvents(t *testing.T) {
	srv := eventTestServer()
	startUp := emit(t, srv, startUpEvent, EventPriorityCritical, softwareVersion(3))
	mux := newTestMux(t, startServer(t, srv))
	reports := make(reportCollector, 8)
	sub, err := mux.Subscribe(context.Background(),
		[]AttributeRequestPath{NewAttributeRequestPath(0, eventTestCluster, 0x0000)},
		reports.handle,
		WithEvents(
			NewEventRequestPath(0, eventTestCluster, startUpEvent),
			EventRequestPath{Endpoint: endpointPtr(0), Cluster: nil, Event: &[]EventID{leaveEvent}[0], IsUrgent: true},
		),
		WithMinInterval(30*time.Second), WithMaxInterval(60*time.Second))
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	t.Cleanup(func() { _ = sub.Close() })

	priming := reports.next(t)
	if !priming.Priming || !slices.Equal(eventNumbers(priming.Events), []uint64{startUp}) {
		t.Fatalf("priming report events = %v, want [%d]", eventNumbers(priming.Events), startUp)
	}

	// An event the subscription asked for as urgent is reported at once,
	// although MinInterval is 30 seconds; an event it did not ask for is
	// not reported.
	emit(t, srv, shutDownEvent, EventPriorityCritical, nil)
	leave := emit(t, srv, leaveEvent, EventPriorityInfo, nil)
	select {
	case r := <-reports:
		if !slices.Equal(eventNumbers(r.Events), []uint64{leave}) {
			t.Fatalf("report events = %v, want [%d]", eventNumbers(r.Events), leave)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no report of the urgent event")
	}
}

func TestSubscriptionReportsEventsOnce(t *testing.T) {
	srv := eventTestServer()
	mux := newTestMux(t, startServer(t, srv))
	reports := make(reportCollector, 8)
	sub, err := mux.Subscribe(context.Background(),
		[]AttributeRequestPath{NewAttributeRequestPath(0, eventTestCluster, 0x0000)},
		reports.handle,
		WithEvents(EventRequestPath{Endpoint: nil, Cluster: nil, Event: nil, IsUrgent: false}),
		WithMaxInterval(10*time.Second))
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	t.Cleanup(func() { _ = sub.Close() })
	if r := reports.next(t); len(r.Events) != 0 {
		t.Fatalf("priming report events = %v, want none", eventNumbers(r.Events))
	}
	first := emit(t, srv, leaveEvent, EventPriorityInfo, nil)
	if r := reports.next(t); !slices.Equal(eventNumbers(r.Events), []uint64{first}) {
		t.Fatalf("report events = %v, want [%d]", eventNumbers(r.Events), first)
	}
	second := emit(t, srv, leaveEvent, EventPriorityInfo, nil)
	if r := reports.next(t); !slices.Equal(eventNumbers(r.Events), []uint64{second}) {
		t.Fatalf("report events = %v, want [%d] only", eventNumbers(r.Events), second)
	}
}
