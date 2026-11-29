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
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
)

// EventWriter encodes the fields of an event as a structure with tag.
// A nil EventWriter is an event without fields.
type EventWriter func(enc tlv.Encoder, tag tlv.Tag) error

// EventOption sets an option of an emitted event.
type EventOption func(*eventRecord)

// WithEventFabricIndex makes an event fabric-sensitive (7.14.3): it is
// reported only on the sessions of the fabric of fabricIndex, which
// SetSessionFabric tells.
func WithEventFabricIndex(fabricIndex uint8) EventOption {
	return func(r *eventRecord) {
		r.fabricIndex = fabricIndex
	}
}

// EventNumberReserver persists that the event numbers below upTo may have
// been used, so that the numbers continue above it after a restart
// (7.14.2.2).
type EventNumberReserver func(upTo uint64) error

// EventNumberReservation is how many event numbers a server reserves at a
// time with its EventNumberReserver.
const EventNumberReservation = 1000

// eventBufferSizes is how many events of each priority the server keeps;
// the oldest event of a priority goes when a new one comes (7.14.2.1). It
// is a variable for the tests.
var eventBufferSizes = [EventPriorityCritical + 1]int{64, 128, 64}

// eventRecord is an event the server keeps.
type eventRecord struct {
	path        EventPath
	number      uint64
	priority    EventPriority
	timestamp   uint64 // milliseconds since the Unix epoch
	fabricIndex uint8  // 0 when the event is not fabric-sensitive
	data        []byte // the fields with context tag 7, or nil
}

// eventLog holds the events of a server and their numbering.
type eventLog struct {
	mutex    sync.Mutex
	next     uint64
	reserved uint64
	reserve  EventNumberReserver
	buffers  [EventPriorityCritical + 1][]eventRecord
	declared map[EventPath]Privilege
	fabricOf func(SecureSession) uint8
}

func newEventLog() *eventLog {
	return &eventLog{
		mutex:    sync.Mutex{},
		next:     0,
		reserved: 0,
		reserve:  nil,
		buffers:  [EventPriorityCritical + 1][]eventRecord{},
		declared: map[EventPath]Privilege{},
		fabricOf: nil,
	}
}

// HandleEvent declares that an endpoint's cluster emits an event, which
// reading it requires DefaultReadPrivilege for unless WithPrivilege says
// otherwise. A concrete event path which is not declared is answered with
// StatusUnsupportedEvent.
func (s *Server) HandleEvent(endpoint EndpointID, cluster ClusterID, event EventID, opts ...HandlerOption) {
	o := newHandlerOptions(DefaultReadPrivilege, opts)
	s.events.mutex.Lock()
	defer s.events.mutex.Unlock()
	s.events.declared[EventPath{Endpoint: endpoint, Cluster: cluster, Event: event}] = o.privilege
}

// SetEventNumbering sets the number of the next event, and the reserver
// the server persists its event numbers with: before it numbers an event
// at or above what it last reserved, it reserves EventNumberReservation
// more. A node starts from what it reserved before it restarted, so its
// event numbers keep increasing (7.14.2.2).
func (s *Server) SetEventNumbering(next uint64, reserve EventNumberReserver) {
	s.events.mutex.Lock()
	defer s.events.mutex.Unlock()
	s.events.next = next
	s.events.reserved = next
	s.events.reserve = reserve
}

// SetSessionFabric sets how the server tells the fabric of a session, to
// report a fabric-sensitive event only on the sessions of its fabric. A
// server without one reports no fabric-sensitive event.
func (s *Server) SetSessionFabric(f func(SecureSession) uint8) {
	s.events.mutex.Lock()
	defer s.events.mutex.Unlock()
	s.events.fabricOf = f
}

// EmitEvent records an event of path with the fields data writes, numbers
// and timestamps it, and reports it to the subscriptions to it: at once
// to those which asked for it as urgent, otherwise with their next report
// (8.5). It returns the event's number.
func (s *Server) EmitEvent(path EventPath, priority EventPriority, data EventWriter, opts ...EventOption) (uint64, error) {
	if EventPriorityCritical < priority {
		return 0, fmt.Errorf("im: event priority %d", priority)
	}
	var fields []byte
	if data != nil {
		enc := tlv.NewEncoder()
		if err := data(enc, tlv.NewContextTag(tagEventDataData)); err != nil {
			return 0, fmt.Errorf("im: encode the event 0x%04X of cluster 0x%04X: %w", path.Event, path.Cluster, err)
		}
		fields = enc.Bytes()
	}
	record := eventRecord{
		path:        path,
		number:      0,
		priority:    priority,
		timestamp:   uint64(time.Now().UnixMilli()), // nolint: gosec // after 1970
		fabricIndex: 0,
		data:        fields,
	}
	for _, opt := range opts {
		opt(&record)
	}

	l := s.events
	l.mutex.Lock()
	if l.reserved <= l.next {
		upTo := l.next + EventNumberReservation
		if l.reserve != nil {
			if err := l.reserve(upTo); err != nil {
				log.Warnf("im: reserve the event numbers below %d: %v", upTo, err)
			}
		}
		l.reserved = upTo
	}
	record.number = l.next
	l.next++
	l.buffers[priority] = append(l.buffers[priority], record)
	if size := eventBufferSizes[priority]; size < len(l.buffers[priority]) {
		l.buffers[priority] = l.buffers[priority][len(l.buffers[priority])-size:]
	}
	l.mutex.Unlock()

	s.subs.mutex.Lock()
	for _, sub := range s.subs.active {
		sub.eventEmitted(path)
	}
	for _, sub := range s.subs.pending {
		sub.eventEmitted(path)
	}
	s.subs.mutex.Unlock()
	return record.number, nil
}

// eventRequestPath is an EventPathIB of a request (10.6.8); a nil field is
// a wildcard.
type eventRequestPath struct {
	endpoint *EndpointID
	cluster  *ClusterID
	event    *EventID
	urgent   bool
}

func (p eventRequestPath) concrete() bool {
	return p.endpoint != nil && p.cluster != nil && p.event != nil
}

func (p eventRequestPath) matches(ep EventPath) bool {
	return (p.endpoint == nil || *p.endpoint == ep.Endpoint) &&
		(p.cluster == nil || *p.cluster == ep.Cluster) &&
		(p.event == nil || *p.event == ep.Event)
}

func (p eventRequestPath) concretePath() EventPath {
	var ep EventPath
	if p.endpoint != nil {
		ep.Endpoint = *p.endpoint
	}
	if p.cluster != nil {
		ep.Cluster = *p.cluster
	}
	if p.event != nil {
		ep.Event = *p.event
	}
	return ep
}

// decodeEventRequests decodes an array of EventPathIB the decoder has
// just entered.
func decodeEventRequests(dec tlv.Decoder) ([]eventRequestPath, error) {
	var paths []eventRequestPath
	for dec.Next() {
		elem := dec.Element()
		if elem.Type().IsEndOfContainer() {
			return paths, nil
		}
		if !elem.Type().IsList() {
			return nil, errors.New("event-path-IB is not a list")
		}
		var p eventRequestPath
		for dec.Next() {
			field := dec.Element()
			if field.Type().IsEndOfContainer() {
				break
			}
			tag, _ := contextNumber(field)
			if tag == 4 {
				p.urgent, _ = field.Bool()
				continue
			}
			v, ok := field.Unsigned()
			if !ok {
				continue
			}
			switch tag {
			case 1:
				e := EndpointID(v) // nolint: gosec // the decoder bounds it
				p.endpoint = &e
			case 2:
				c := ClusterID(v) // nolint: gosec // the decoder bounds it
				p.cluster = &c
			case 3:
				ev := EventID(v) // nolint: gosec // the decoder bounds it
				p.event = &ev
			}
		}
		paths = append(paths, p)
	}
	return nil, errors.New("unterminated event-requests")
}

// decodeEventFilters decodes an array of EventFilterIB (10.6.6) the
// decoder has just entered, and returns the largest EventMin.
func decodeEventFilters(dec tlv.Decoder) (uint64, error) {
	var eventMin uint64
	depth := 0
	for dec.Next() {
		elem := dec.Element()
		if elem.Type().IsEndOfContainer() {
			if depth == 0 {
				return eventMin, nil
			}
			depth--
			continue
		}
		if elem.Type().IsContainer() {
			depth++
			continue
		}
		if tag, ok := contextNumber(elem); ok && depth == 1 && tag == 1 {
			if v, ok := elem.Unsigned(); ok && eventMin < v {
				eventMin = v
			}
		}
	}
	return 0, errors.New("unterminated event-filters")
}

// eventStatus is the status of a concrete event path a request names but
// the server does not report.
func (s *Server) eventStatus(p EventPath) Status {
	s.mutex.RLock()
	endpointKnown, clusterKnown := false, false
	for known := range s.attributes {
		if known.Endpoint == p.Endpoint {
			endpointKnown = true
			if known.Cluster == p.Cluster {
				clusterKnown = true
			}
		}
	}
	s.mutex.RUnlock()
	switch {
	case !endpointKnown:
		return StatusUnsupportedEndpoint
	case !clusterKnown:
		return StatusUnsupportedCluster
	default:
		return StatusUnsupportedEvent
	}
}

// eventReports encodes the EventReportIBs of the events of paths numbered
// eventMin and up which sess may read, in the order of their numbers.
// With statuses, a concrete path which is not declared, or which sess may
// not read, is reported with its status (8.4.3.2). It returns the number
// the next event will have.
func (s *Server) eventReports(sess SecureSession, paths []eventRequestPath, eventMin uint64, statuses bool) ([][]byte, uint64, error) {
	if len(paths) == 0 {
		s.events.mutex.Lock()
		next := s.events.next
		s.events.mutex.Unlock()
		return nil, next, nil
	}
	l := s.events
	l.mutex.Lock()
	next := l.next
	var records []eventRecord
	for _, buf := range l.buffers {
		for _, r := range buf {
			if eventMin <= r.number {
				records = append(records, r)
			}
		}
	}
	declared := make(map[EventPath]Privilege, len(l.declared))
	for p, privilege := range l.declared {
		declared[p] = privilege
	}
	fabricOf := l.fabricOf
	l.mutex.Unlock()
	sort.Slice(records, func(i, j int) bool { return records[i].number < records[j].number })

	var ibs [][]byte
	allowed := map[EventPath]bool{}
	mayRead := func(p EventPath) bool {
		ok, checked := allowed[p]
		if !checked {
			privilege, isDeclared := declared[p]
			if !isDeclared {
				privilege = DefaultReadPrivilege
			}
			ok = s.allowed(sess, p.Endpoint, p.Cluster, privilege)
			allowed[p] = ok
		}
		return ok
	}
	if statuses {
		for _, p := range paths {
			if !p.concrete() {
				continue
			}
			ep := p.concretePath()
			status := StatusSuccess
			switch _, isDeclared := declared[ep]; {
			case !isDeclared:
				status = s.eventStatus(ep)
			case !mayRead(ep):
				status = StatusUnsupportedAccess
			}
			if status == StatusSuccess {
				continue
			}
			ib, err := encodeEventStatusIB(ep, status)
			if err != nil {
				return nil, 0, err
			}
			ibs = append(ibs, ib)
		}
	}
	for _, r := range records {
		if !eventRequested(paths, r.path) || !mayRead(r.path) {
			continue
		}
		if r.fabricIndex != 0 && (fabricOf == nil || fabricOf(sess) != r.fabricIndex) {
			continue
		}
		ib, err := encodeEventDataIB(r)
		if err != nil {
			return nil, 0, err
		}
		ibs = append(ibs, ib)
	}
	return ibs, next, nil
}

func eventRequested(paths []eventRequestPath, p EventPath) bool {
	for _, rp := range paths {
		if rp.matches(p) {
			return true
		}
	}
	return false
}

func encodeEventPathIB(enc tlv.Encoder, tag tlv.Tag, p EventPath) error {
	enc.BeginList(tag)
	enc.PutUnsigned2(tlv.NewContextTag(1), uint16(p.Endpoint))
	if err := enc.PutUnsigned(tlv.NewContextTag(2), uint64(p.Cluster)); err != nil {
		return err
	}
	if err := enc.PutUnsigned(tlv.NewContextTag(3), uint64(p.Event)); err != nil {
		return err
	}
	return enc.EndContainer()
}

// encodeEventDataIB encodes an EventReportIB of the EventDataIB of r
// (10.6.9, 10.6.10), with an epoch timestamp.
func encodeEventDataIB(r eventRecord) ([]byte, error) {
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag()) // EventReportIB
	enc.BeginStructure(tlv.NewContextTag(1))  // EventDataIB
	if err := encodeEventPathIB(enc, tlv.NewContextTag(tagEventDataPath), r.path); err != nil {
		return nil, err
	}
	enc.PutUnsigned8(tlv.NewContextTag(tagEventDataEventNumber), r.number)
	enc.PutUnsigned1(tlv.NewContextTag(tagEventDataPriority), uint8(r.priority))
	enc.PutUnsigned8(tlv.NewContextTag(tagEventDataEpochTimestamp), r.timestamp)
	if r.data != nil {
		enc.Raw(r.data)
	}
	if err := enc.EndContainer(); err != nil { // EventDataIB
		return nil, err
	}
	if err := enc.EndContainer(); err != nil { // EventReportIB
		return nil, err
	}
	return enc.Bytes(), nil
}

// encodeEventStatusIB encodes an EventReportIB of an EventStatusIB.
func encodeEventStatusIB(p EventPath, status Status) ([]byte, error) {
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag()) // EventReportIB
	enc.BeginStructure(tlv.NewContextTag(0))  // EventStatusIB
	if err := encodeEventPathIB(enc, tlv.NewContextTag(0), p); err != nil {
		return nil, err
	}
	if err := encodeStatusIB(enc, tlv.NewContextTag(1), status, nil); err != nil {
		return nil, err
	}
	if err := enc.EndContainer(); err != nil { // EventStatusIB
		return nil, err
	}
	if err := enc.EndContainer(); err != nil { // EventReportIB
		return nil, err
	}
	return enc.Bytes(), nil
}
