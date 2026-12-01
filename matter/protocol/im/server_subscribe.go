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
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/encoding/message"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
)

// minMaxInterval is the shortest MaxInterval the server grants, so that a
// peer asking for 0 does not make it report without pause.
const minMaxInterval = time.Second

// subscribeRequest is a decoded SubscribeRequestMessage (10.7.4).
type subscribeRequest struct {
	keepSubscriptions bool
	minIntervalFloor  time.Duration
	maxIntervalCeil   time.Duration
	paths             []requestedPath
	eventPaths        []eventRequestPath
	eventMin          uint64
	fabricFiltered    bool
}

func decodeSubscribeRequest(body []byte) (subscribeRequest, error) {
	var req subscribeRequest
	dec, err := openTopLevel(body)
	if err != nil {
		return req, err
	}
	for dec.Next() {
		elem := dec.Element()
		if elem.Type().IsEndOfContainer() {
			break
		}
		tag, _ := contextNumber(elem)
		switch {
		case tag == 0 && !elem.Type().IsContainer():
			req.keepSubscriptions, _ = elem.Bool()
		case tag == 1 && !elem.Type().IsContainer():
			v, _ := elem.Unsigned()
			req.minIntervalFloor = time.Duration(v) * time.Second
		case tag == 2 && !elem.Type().IsContainer():
			v, _ := elem.Unsigned()
			req.maxIntervalCeil = time.Duration(v) * time.Second
		case tag == 3 && elem.Type().IsArray():
			if req.paths, err = decodeAttributeRequests(dec); err != nil {
				return req, err
			}
		case tag == 4 && elem.Type().IsArray():
			if req.eventPaths, err = decodeEventRequests(dec); err != nil {
				return req, err
			}
		case tag == 5 && elem.Type().IsArray():
			if req.eventMin, err = decodeEventFilters(dec); err != nil {
				return req, err
			}
		case tag == 7 && !elem.Type().IsContainer():
			req.fabricFiltered, _ = elem.Bool()
		case elem.Type().IsContainer():
			if err := skipContainer(dec); err != nil {
				return req, err
			}
		}
	}
	return req, dec.Error()
}

// matches reports whether a requested path, whose nil fields are
// wildcards, covers a concrete path.
func (p requestedPath) matches(ap AttributePath) bool {
	return (p.endpoint == nil || *p.endpoint == ap.Endpoint) &&
		(p.cluster == nil || *p.cluster == ap.Cluster) &&
		(p.attribute == nil || *p.attribute == ap.Attribute)
}

// subscription is an active subscription of a peer (8.5): the server
// reports the attributes of its paths which changed, at most every
// minInterval, and at least every maxInterval, empty if nothing did.
type subscription struct {
	id     uint32
	server *Server
	sess   SecureSession
	// fabric is the fabric of the session, and serial orders the
	// subscriptions by age, for the limits.
	fabric         uint8
	serial         uint64
	paths          []requestedPath
	eventPaths     []eventRequestPath
	fabricFiltered bool
	minInterval    time.Duration
	maxInterval    time.Duration

	mutex sync.Mutex
	dirty map[AttributePath]bool
	// nextEvent is the number of the first event not reported yet.
	nextEvent uint64
	// urgent is set when an event the subscription asked for as urgent
	// was emitted, which is reported without waiting for minInterval.
	urgent bool
	// exchange is the exchange of the latest report.
	exchange message.ExchangeID
	// priming holds the chunks of the priming report not sent yet; the
	// subscriptions' mutex guards it.
	priming [][]byte
	// acks takes the status of the StatusResponses to the chunks of a
	// report.
	acks chan uint8
	wake chan struct{}
	done chan struct{}
	once sync.Once
}

type pendingKey struct {
	sess     SecureSession
	exchange message.ExchangeID
}

type subscriptions struct {
	mutex   sync.Mutex
	active  map[uint32]*subscription
	pending map[pendingKey]*subscription
	// reads holds the chunks of the reports of Reads not sent yet, each
	// sent when the peer acknowledges the one before (8.4.3.4).
	reads map[pendingKey][][]byte
	// writes holds the writes whose chunks are still to come (8.7.2.3).
	writes map[pendingKey]*chunkedWrite
	// perFabric and total are the limits of SetSubscriptionLimits; serial
	// numbers the subscriptions.
	perFabric int
	total     int
	serial    uint64
}

func newSubscriptions() *subscriptions {
	return &subscriptions{
		mutex:   sync.Mutex{},
		active:  map[uint32]*subscription{},
		pending: map[pendingKey]*subscription{},
		reads:   map[pendingKey][][]byte{},
		writes:  map[pendingKey]*chunkedWrite{},

		perFabric: 0,
		total:     0,
		serial:    0,
	}
}

// SetSubscriptionLimits limits the subscriptions the server keeps to
// total, of which each fabric is guaranteed perFabric (8.5.1, the minima
// of SubscriptionsPerFabric): a new subscription beyond total ends the
// oldest of its fabric when the fabric has perFabric or more, and
// otherwise the oldest of a fabric which has more than perFabric; when
// there is none, it is refused with RESOURCE_EXHAUSTED. A total of 0, the
// default, does not limit them. The fabric of a session is the one
// SetSessionFabric tells.
func (s *Server) SetSubscriptionLimits(perFabric, total int) {
	s.subs.mutex.Lock()
	defer s.subs.mutex.Unlock()
	s.subs.perFabric = perFabric
	s.subs.total = total
}

// admit makes room for a new subscription within the limits, ending
// another if needed, and when there is room holds it as pending at key,
// so that it counts from then on.
func (s *Server) admit(sub *subscription, key pendingKey) bool {
	s.subs.mutex.Lock()
	defer s.subs.mutex.Unlock()
	if !s.makeRoomLocked(sub) {
		return false
	}
	s.subs.pending[key] = sub
	return true
}

func (s *Server) makeRoomLocked(sub *subscription) bool {
	s.subs.serial++
	sub.serial = s.subs.serial
	if s.subs.total <= 0 {
		return true
	}
	all := make([]*subscription, 0, len(s.subs.active)+len(s.subs.pending))
	counts := map[uint8]int{}
	for _, other := range s.subs.active {
		all = append(all, other)
		counts[other.fabric]++
	}
	for _, other := range s.subs.pending {
		all = append(all, other)
		counts[other.fabric]++
	}
	if len(all) < s.subs.total {
		return true
	}
	over := counts[sub.fabric] >= s.subs.perFabric
	var victim *subscription
	for _, other := range all {
		eligible := other.fabric == sub.fabric
		if !over {
			eligible = other.fabric != sub.fabric && counts[other.fabric] > s.subs.perFabric
		}
		if eligible && (victim == nil || other.serial < victim.serial) {
			victim = other
		}
	}
	if victim == nil {
		return false
	}
	log.Infof("im: subscription %d on fabric %d ends to make room for one on fabric %d", victim.id, victim.fabric, sub.fabric)
	victim.stop()
	delete(s.subs.active, victim.id)
	for key, pending := range s.subs.pending {
		if pending == victim {
			delete(s.subs.pending, key)
		}
	}
	return true
}

// sessionFabric returns the fabric of a session, or 0.
func (s *Server) sessionFabric(sess SecureSession) uint8 {
	s.events.mutex.Lock()
	fabricOf := s.events.fabricOf
	s.events.mutex.Unlock()
	if fabricOf == nil {
		return 0
	}
	return fabricOf(sess)
}

func newSubscriptionID() uint32 {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err == nil {
			if id := binary.LittleEndian.Uint32(b[:]); id != 0 {
				return id
			}
		}
	}
}

// serveSubscribe starts a subscription (8.5.1): it answers the
// SubscribeRequest with a priming report of every subscribed attribute,
// in chunks the peer acknowledges one by one with a StatusResponse, and
// finishes with a SubscribeResponse once the peer acknowledges the last.
func (s *Server) serveSubscribe(sess SecureSession, exchange message.ExchangeID, body []byte) error {
	req, err := decodeSubscribeRequest(body)
	if err != nil {
		if sendErr := sendStatusResponse(sess, exchange, StatusInvalidAction); sendErr != nil {
			return sendErr
		}
		return &decodeError{fmt.Errorf("im: decode SubscribeRequest: %w", err)}
	}
	if !req.keepSubscriptions {
		s.EndSession(sess)
	}
	maxInterval := max(req.maxIntervalCeil, req.minIntervalFloor, minMaxInterval)
	sub := &subscription{
		id:             newSubscriptionID(),
		server:         s,
		sess:           sess,
		fabric:         s.sessionFabric(sess),
		serial:         0,
		paths:          req.paths,
		eventPaths:     req.eventPaths,
		fabricFiltered: req.fabricFiltered,
		minInterval:    req.minIntervalFloor,
		maxInterval:    maxInterval,
		mutex:          sync.Mutex{},
		dirty:          map[AttributePath]bool{},
		nextEvent:      0,
		urgent:         false,
		exchange:       exchange,
		priming:        nil,
		acks:           make(chan uint8, 1),
		wake:           make(chan struct{}, 1),
		done:           make(chan struct{}),
		once:           sync.Once{},
	}
	key := pendingKey{sess: sess, exchange: exchange}
	if !s.admit(sub, key) {
		log.Infof("im: a subscription on fabric %d is refused: the subscriptions are at their limit", sub.fabric)
		return sendStatusResponse(sess, exchange, StatusResourceExhausted)
	}
	events, nextEvent, err := s.eventReports(sess, req.eventPaths, req.eventMin, true)
	if err == nil {
		sub.nextEvent = nextEvent
		var chunks [][]byte
		chunks, err = encodeReportData(s.readReports(sess, req.paths, req.fabricFiltered, nil), events, &sub.id, false)
		if err == nil {
			s.subs.mutex.Lock()
			sub.priming = chunks[1:]
			s.subs.mutex.Unlock()
			return sendIMResponse(sess, exchange, message.ReportDataMessage, chunks[0])
		}
	}
	// The slot the subscription held is free again.
	s.subs.mutex.Lock()
	if s.subs.pending[key] == sub {
		delete(s.subs.pending, key)
	}
	s.subs.mutex.Unlock()
	return err
}

// serveStatusResponse answers a StatusResponse acknowledging a chunk of a
// report (8.4.3.4): with the next chunk of a Read's report or of a
// priming report, or, after the last chunk of a priming report, with the
// SubscribeResponse which finishes the subscription. One for a chunk of a
// report of an active subscription goes to the subscription, which sends
// the next chunk itself.
func (s *Server) serveStatusResponse(sess SecureSession, exchange message.ExchangeID, body []byte) error {
	key := pendingKey{sess: sess, exchange: exchange}
	status, err := parseStatusResponseMessage(body)
	if err != nil {
		s.subs.mutex.Lock()
		delete(s.subs.reads, key)
		delete(s.subs.pending, key)
		s.subs.mutex.Unlock()
		return &decodeError{fmt.Errorf("im: decode StatusResponse: %w", err)}
	}
	s.subs.mutex.Lock()
	if chunks, ok := s.subs.reads[key]; ok {
		delete(s.subs.reads, key)
		if status.IMStatus != uint8(StatusSuccess) || len(chunks) == 0 {
			s.subs.mutex.Unlock()
			log.Infof("im: a read ended its chunked report: status 0x%02X", status.IMStatus)
			return nil
		}
		if 1 < len(chunks) {
			s.subs.reads[key] = chunks[1:]
		}
		s.subs.mutex.Unlock()
		return sendIMResponse(sess, exchange, message.ReportDataMessage, chunks[0])
	}
	sub, ok := s.subs.pending[key]
	if !ok {
		s.subs.mutex.Unlock()
		s.ackReport(sess, exchange, status.IMStatus)
		return nil
	}
	if status.IMStatus != uint8(StatusSuccess) {
		delete(s.subs.pending, key)
		s.subs.mutex.Unlock()
		log.Infof("im: subscription %d refused its priming report: status 0x%02X", sub.id, status.IMStatus)
		return nil
	}
	if 0 < len(sub.priming) {
		next := sub.priming[0]
		sub.priming = sub.priming[1:]
		s.subs.mutex.Unlock()
		return sendIMResponse(sess, exchange, message.ReportDataMessage, next)
	}
	// The subscription is active before the peer learns it is: a change
	// right after the SubscribeResponse is reported, not lost. It stays
	// counted for the limits throughout.
	delete(s.subs.pending, key)
	s.subs.active[sub.id] = sub
	s.subs.mutex.Unlock()
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag())
	enc.PutUnsigned4(tlv.NewContextTag(0), sub.id)
	enc.PutUnsigned2(tlv.NewContextTag(2), uint16(min(sub.maxInterval/time.Second, 0xFFFF))) // nolint: gosec // bounded above
	enc.PutUnsigned1(tlv.NewContextTag(interactionModelRevisionTag), interactionModelRevision)
	if err := enc.EndContainer(); err != nil {
		s.endSubscription(sub.id)
		return err
	}
	if err := sendIMResponse(sess, exchange, message.SubscribeResponseMessage, enc.Bytes()); err != nil {
		s.endSubscription(sub.id)
		return err
	}
	go sub.run()
	return nil
}

// eventEmitted wakes the subscription when it asked for the events of
// path: at once when it asked for them as urgent (8.5).
func (sub *subscription) eventEmitted(path EventPath) {
	requested, urgent := false, false
	for _, p := range sub.eventPaths {
		if p.matches(path) {
			requested = true
			urgent = urgent || p.urgent
		}
	}
	if !requested {
		return
	}
	sub.mutex.Lock()
	sub.urgent = sub.urgent || urgent
	sub.mutex.Unlock()
	select {
	case sub.wake <- struct{}{}:
	default:
	}
}

// ackReport passes the status of a StatusResponse to the active
// subscription of sess whose latest report is on exchange, if any.
func (s *Server) ackReport(sess SecureSession, exchange message.ExchangeID, status uint8) {
	s.subs.mutex.Lock()
	defer s.subs.mutex.Unlock()
	for _, sub := range s.subs.active {
		sub.mutex.Lock()
		match := sub.sess == sess && sub.exchange == exchange
		sub.mutex.Unlock()
		if !match {
			continue
		}
		select {
		case sub.acks <- status:
		default:
		}
		return
	}
}

// NotifyAttributeChanged tells the server an attribute changed, so the
// subscriptions which cover it report it.
func (s *Server) NotifyAttributeChanged(path AttributePath) {
	s.subs.mutex.Lock()
	defer s.subs.mutex.Unlock()
	for _, sub := range s.subs.active {
		sub.changed(path)
	}
	// A change after a priming report is reported once the subscription
	// is established.
	for _, sub := range s.subs.pending {
		sub.changed(path)
	}
}

// EndSession ends the subscriptions of a session, as when it closes.
func (s *Server) EndSession(sess SecureSession) {
	s.subs.mutex.Lock()
	defer s.subs.mutex.Unlock()
	for id, sub := range s.subs.active {
		if sub.sess == sess {
			sub.stop()
			delete(s.subs.active, id)
		}
	}
	for key := range s.subs.pending {
		if key.sess == sess {
			delete(s.subs.pending, key)
		}
	}
	for key := range s.subs.reads {
		if key.sess == sess {
			delete(s.subs.reads, key)
		}
	}
	for key := range s.subs.writes {
		if key.sess == sess {
			delete(s.subs.writes, key)
		}
	}
}

func (sub *subscription) changed(path AttributePath) {
	for _, p := range sub.paths {
		if !p.matches(path) {
			continue
		}
		sub.mutex.Lock()
		sub.dirty[path] = true
		sub.mutex.Unlock()
		select {
		case sub.wake <- struct{}{}:
		default:
		}
		return
	}
}

func (sub *subscription) stop() {
	sub.once.Do(func() { close(sub.done) })
}

// run reports until the subscription ends: the changed attributes once
// minInterval has passed since the last report, and an empty report when
// maxInterval passes without one.
func (sub *subscription) run() {
	last := time.Now()
	keepAlive := time.NewTimer(sub.maxInterval)
	defer keepAlive.Stop()
	for {
		select {
		case <-sub.done:
			return
		case <-keepAlive.C:
		case <-sub.wake:
			sub.mutex.Lock()
			urgent := sub.urgent
			sub.mutex.Unlock()
			if wait := time.Until(last.Add(sub.minInterval)); 0 < wait && !urgent {
				select {
				case <-sub.done:
					return
				case <-time.After(wait):
				}
			}
		}
		sub.mutex.Lock()
		dirty := sub.dirty
		sub.dirty = map[AttributePath]bool{}
		sub.urgent = false
		sub.mutex.Unlock()
		if err := sub.report(dirty); err != nil {
			if errors.Is(err, errSubscriptionEnded) {
				return
			}
			log.Warnf("im: subscription %d: %v", sub.id, err)
			sub.server.endSubscription(sub.id)
			return
		}
		last = time.Now()
		if !keepAlive.Stop() {
			select {
			case <-keepAlive.C:
			default:
			}
		}
		keepAlive.Reset(sub.maxInterval)
	}
}

// report sends a ReportData of the changed attributes and the events
// emitted since the last report on a new exchange, in chunks when they do
// not fit one message: it sends a chunk after the peer acknowledges the
// one before with a StatusResponse (8.4.3.4).
func (sub *subscription) report(dirty map[AttributePath]bool) error {
	var reports []attributeReport
	if 0 < len(dirty) {
		reports = sub.server.readReports(sub.sess, sub.paths, sub.fabricFiltered, func(ap AttributePath) bool { return dirty[ap] })
	}
	sub.mutex.Lock()
	eventMin := sub.nextEvent
	sub.mutex.Unlock()
	events, nextEvent, err := sub.server.eventReports(sub.sess, sub.eventPaths, eventMin, false)
	if err != nil {
		return err
	}
	chunks, err := encodeReportData(reports, events, &sub.id, false)
	if err != nil {
		return err
	}
	exchange := message.NewFirstExchangeID()
	sub.mutex.Lock()
	sub.exchange = exchange
	sub.mutex.Unlock()
	for i, chunk := range chunks {
		// An acknowledgement left from an earlier report is not this one's.
		select {
		case <-sub.acks:
		default:
		}
		if err := transmitOnExchange(sub.sess, message.ReportDataMessage, exchange, chunk); err != nil {
			return err
		}
		if i == len(chunks)-1 {
			break
		}
		select {
		case <-sub.done:
			return errSubscriptionEnded
		case status := <-sub.acks:
			if status != uint8(StatusSuccess) {
				return fmt.Errorf("the peer refused a chunk of a report: status 0x%02X", status)
			}
		case <-time.After(chunkAckTimeout):
			return errors.New("no StatusResponse to a chunk of a report")
		}
	}
	sub.mutex.Lock()
	sub.nextEvent = nextEvent
	sub.mutex.Unlock()
	return nil
}

// Undelivered tells the server the peer of sess did not acknowledge a
// message the server sent it, whose protocol header is hdr. A subscription
// whose report, or priming report, the peer did not take ends (8.5.2,
// 4.12.8.1): the peer is gone, or has to subscribe again to learn what it
// missed.
func (s *Server) Undelivered(sess SecureSession, hdr message.ProtocolHeader) {
	if hdr.ProtocolID() != message.InteractionModel || hdr.Opcode() != message.ReportDataMessage {
		return
	}
	s.subs.mutex.Lock()
	defer s.subs.mutex.Unlock()
	if !hdr.IsInitiator() {
		// A priming report or the report of a Read, on the peer's
		// exchange.
		key := pendingKey{sess: sess, exchange: hdr.ExchangeID()}
		if sub, ok := s.subs.pending[key]; ok {
			log.Infof("im: subscription %d: the priming report was not delivered", sub.id)
			delete(s.subs.pending, key)
		}
		delete(s.subs.reads, key)
		return
	}
	for id, sub := range s.subs.active {
		sub.mutex.Lock()
		match := sub.sess == sess && sub.exchange == hdr.ExchangeID()
		sub.mutex.Unlock()
		if match {
			log.Infof("im: subscription %d: a report was not delivered, ending it", id)
			sub.stop()
			delete(s.subs.active, id)
		}
	}
}

func (s *Server) endSubscription(id uint32) {
	s.subs.mutex.Lock()
	defer s.subs.mutex.Unlock()
	if sub, ok := s.subs.active[id]; ok {
		sub.stop()
		delete(s.subs.active, id)
	}
}
