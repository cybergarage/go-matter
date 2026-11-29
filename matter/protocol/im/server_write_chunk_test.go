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
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergarage/go-matter/matter/encoding/message"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
)

// writeChunk is one WriteRequestMessage of a write in chunks: it replaces
// the list by an empty one when replace is set, appends items to it, and
// writes other when it is not nil.
type writeChunk struct {
	replace    bool
	items      []uint8
	other      *AttributePath
	timed      bool
	moreChunks bool
}

func (c writeChunk) encode(list AttributePath) []byte {
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag())
	enc.PutBool(tlv.NewContextTag(0), false)
	enc.PutBool(tlv.NewContextTag(1), c.timed)
	enc.BeginArray(tlv.NewContextTag(2))
	ib := func(p AttributePath, appendItem bool, data func()) {
		enc.BeginStructure(tlv.NewAnonymousTag())
		enc.BeginList(tlv.NewContextTag(1))
		enc.PutUnsigned2(tlv.NewContextTag(2), uint16(p.Endpoint))
		_ = enc.PutUnsigned(tlv.NewContextTag(3), uint64(p.Cluster))
		_ = enc.PutUnsigned(tlv.NewContextTag(4), uint64(p.Attribute))
		if appendItem {
			enc.PutNull(tlv.NewContextTag(5))
		}
		_ = enc.EndContainer()
		data()
		_ = enc.EndContainer()
	}
	if c.replace {
		ib(list, false, func() {
			enc.BeginArray(tlv.NewContextTag(2))
			_ = enc.EndContainer()
		})
	}
	for _, v := range c.items {
		ib(list, true, func() { enc.PutUnsigned1(tlv.NewContextTag(2), v) })
	}
	if c.other != nil {
		ib(*c.other, false, func() { enc.PutUnsigned1(tlv.NewContextTag(2), 1) })
	}
	_ = enc.EndContainer()
	if c.moreChunks {
		enc.PutBool(tlv.NewContextTag(3), true)
	}
	enc.PutUnsigned1(tlv.NewContextTag(interactionModelRevisionTag), interactionModelRevision)
	_ = enc.EndContainer()
	return enc.Bytes()
}

// writeStatuses returns the status of each write a WriteResponse answers.
func writeStatuses(body []byte) []uint64 {
	var statuses []uint64
	dec := tlv.NewDecoderWithBytes(body)
	for dec.Next() {
		elem := dec.Element()
		// The Status of each StatusIB is its context tag 0 inside tag 1.
		if ct, ok := elem.Tag().(tlv.ContextTag); ok && ct.ContextNumber() == 1 && elem.Type().IsStructure() {
			dec.Next()
			v, _ := dec.Element().Unsigned()
			statuses = append(statuses, v)
		}
	}
	return statuses
}

// listAttribute is a writable list attribute of unsigned items, which the
// tests read back.
type listAttribute struct {
	mutex sync.Mutex
	items []uint64
	// onReplace runs when the list is replaced.
	onReplace func()
}

func (l *listAttribute) register(srv *Server, path AttributePath) {
	srv.HandleAttribute(path.Endpoint, path.Cluster, path.Attribute, func(enc tlv.Encoder, tag tlv.Tag) Status {
		l.mutex.Lock()
		defer l.mutex.Unlock()
		enc.BeginArray(tag)
		for _, v := range l.items {
			enc.PutUnsigned8(tlv.NewAnonymousTag(), v)
		}
		if err := enc.EndContainer(); err != nil {
			return StatusFailure
		}
		return StatusSuccess
	})
	srv.HandleAttributeWrite(path.Endpoint, path.Cluster, path.Attribute, func(req *AttributeWriteRequest) Status {
		_, elem, err := req.Decoder()
		if err != nil {
			return StatusInvalidDataType
		}
		l.mutex.Lock()
		defer l.mutex.Unlock()
		if !req.Append {
			l.items = nil
			if l.onReplace != nil {
				l.onReplace()
			}
			return StatusSuccess
		}
		v, _ := elem.Unsigned()
		l.items = append(l.items, v)
		return StatusSuccess
	})
}

func (l *listAttribute) get() []uint64 {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return slices.Clone(l.items)
}

var (
	chunkListPath  = AttributePath{Endpoint: 0, Cluster: 0x001F, Attribute: 0x0000}
	chunkOtherPath = AttributePath{Endpoint: 0, Cluster: 0x001F, Attribute: 0x0001}
)

// heldWrites returns how many writes in chunks the server holds.
func heldWrites(srv *Server) int {
	srv.subs.mutex.Lock()
	defer srv.subs.mutex.Unlock()
	return len(srv.subs.writes)
}

func writeChunkOn(t *testing.T, client SecureSession, exchange message.ExchangeID, c writeChunk) []uint64 {
	t.Helper()
	if err := transmitOnExchange(client, message.WriteRequestMessage, exchange, c.encode(chunkListPath)); err != nil {
		t.Fatal(err)
	}
	_, body := receiveIM(t, client, message.WriteResponseMessage)
	return writeStatuses(body)
}

// TestServerWriteInChunksKeepsAccess writes a list in two
// WriteRequestMessages whose first revokes the writer's access, as
// replacing an ACL by an empty one does: the second chunk still appends
// to the list, since access is checked once per path for the whole
// write, but writing another path is refused.
func TestServerWriteInChunksKeepsAccess(t *testing.T) {
	srv := testServer()
	var allowed atomic.Bool
	allowed.Store(true)
	list := &listAttribute{mutex: sync.Mutex{}, items: []uint64{9}, onReplace: func() { allowed.Store(false) }}
	list.register(srv, chunkListPath)
	srv.HandleAttributeWrite(chunkOtherPath.Endpoint, chunkOtherPath.Cluster, chunkOtherPath.Attribute, func(*AttributeWriteRequest) Status {
		return StatusSuccess
	})
	srv.SetAccessChecker(func(AccessRequest) bool { return allowed.Load() })
	client := startServer(t, srv)

	exchange := message.NewFirstExchangeID()
	statuses := writeChunkOn(t, client, exchange, writeChunk{replace: true, items: []uint8{5}, other: nil, timed: false, moreChunks: true})
	if want := []uint64{uint64(StatusSuccess), uint64(StatusSuccess)}; !slices.Equal(statuses, want) {
		t.Fatalf("first chunk statuses = %#x, want %#x", statuses, want)
	}
	statuses = writeChunkOn(t, client, exchange, writeChunk{replace: false, items: []uint8{3}, other: &chunkOtherPath, timed: false, moreChunks: false})
	if want := []uint64{uint64(StatusSuccess), uint64(StatusUnsupportedAccess)}; !slices.Equal(statuses, want) {
		t.Fatalf("last chunk statuses = %#x, want %#x", statuses, want)
	}
	if got := list.get(); !slices.Equal(got, []uint64{5, 3}) {
		t.Fatalf("the list is %v, want [5 3]", got)
	}
	if left := heldWrites(srv); left != 0 {
		t.Fatalf("%d writes are still held after the last chunk", left)
	}

	// A new write on another exchange checks the access again.
	statuses = writeChunkOn(t, client, message.NewFirstExchangeID(), writeChunk{replace: false, items: []uint8{1}, other: nil, timed: false, moreChunks: false})
	if want := []uint64{uint64(StatusUnsupportedAccess)}; !slices.Equal(statuses, want) {
		t.Fatalf("a new write's statuses = %#x, want %#x", statuses, want)
	}
}

// TestServerReportsAWriteInChunksAfterItsLastChunk subscribes to a list
// and writes it in chunks on another session: the subscription is
// reported the whole list once, after the last chunk, not the list half
// written.
func TestServerReportsAWriteInChunksAfterItsLastChunk(t *testing.T) {
	srv := testServer()
	list := &listAttribute{mutex: sync.Mutex{}, items: []uint64{9}, onReplace: nil}
	list.register(srv, chunkListPath)
	mux := newTestMux(t, startServer(t, srv))
	writer := startServer(t, srv)

	reports := make(reportCollector, 8)
	sub, err := mux.Subscribe(context.Background(),
		[]AttributeRequestPath{NewAttributeRequestPath(chunkListPath.Endpoint, chunkListPath.Cluster, chunkListPath.Attribute)},
		reports.handle, WithMaxInterval(30*time.Second))
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	t.Cleanup(func() { _ = sub.Close() })
	reports.next(t) // priming

	exchange := message.NewFirstExchangeID()
	writeChunkOn(t, writer, exchange, writeChunk{replace: true, items: []uint8{5}, other: nil, timed: false, moreChunks: true})
	select {
	case r := <-reports:
		t.Fatalf("reported after the first chunk: %+v", r.Attributes)
	case <-time.After(300 * time.Millisecond):
	}
	writeChunkOn(t, writer, exchange, writeChunk{replace: false, items: []uint8{3, 7}, other: nil, timed: false, moreChunks: false})
	r := reports.next(t)
	if len(r.Attributes) != 1 || r.Attributes[0].Value == nil || len(r.Attributes[0].Value.Children) != 3 {
		t.Fatalf("the report after the last chunk = %+v, want the list of 3", r.Attributes)
	}
}

// TestServerRefusesAChunkWithAnotherTimedFlag ends a write in chunks
// whose later chunk does not carry the TimedRequest flag of the first.
func TestServerRefusesAChunkWithAnotherTimedFlag(t *testing.T) {
	srv := testServer()
	list := &listAttribute{mutex: sync.Mutex{}, items: nil, onReplace: nil}
	list.register(srv, chunkListPath)
	client := startServer(t, srv)

	exchange := message.NewFirstExchangeID()
	writeChunkOn(t, client, exchange, writeChunk{replace: true, items: []uint8{5}, other: nil, timed: true, moreChunks: true})
	if err := transmitOnExchange(client, message.WriteRequestMessage, exchange,
		writeChunk{replace: false, items: []uint8{3}, other: nil, timed: false, moreChunks: false}.encode(chunkListPath)); err != nil {
		t.Fatal(err)
	}
	_, body := receiveIM(t, client, message.StatusResponseMessage)
	status, err := parseStatusResponseMessage(body)
	if err != nil || status.IMStatus != uint8(StatusTimedRequestMismatch) {
		t.Fatalf("StatusResponse = %+v, %v; want TimedRequestMismatch", status, err)
	}
	if got := list.get(); !slices.Equal(got, []uint64{5}) {
		t.Fatalf("the list is %v, want [5]: the mismatched chunk is not written", got)
	}
	if left := heldWrites(srv); left != 0 {
		t.Fatalf("%d writes are still held after the mismatch", left)
	}
}
