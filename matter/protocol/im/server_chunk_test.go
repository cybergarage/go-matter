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
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergarage/go-matter/matter/encoding/message"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
)

// bigListPath is a list attribute too large for one message.
var bigListPath = AttributePath{Endpoint: 1, Cluster: 0xFFF1FC01, Attribute: 0x0000}

// bigList serves a list of n structures, as large as an ACL or a
// PartsList of a bridge can get, of the length n holds.
func bigList(n *atomic.Int32) AttributeReader {
	return func(enc tlv.Encoder, tag tlv.Tag) Status {
		enc.BeginArray(tag)
		for i := range n.Load() {
			enc.BeginStructure(tlv.NewAnonymousTag())
			enc.PutUnsigned4(tlv.NewContextTag(1), uint32(i)) // nolint: gosec // a small count
			if err := enc.PutUTF8(tlv.NewContextTag(2), "item"); err != nil {
				return StatusFailure
			}
			_ = enc.EndContainer()
		}
		if err := enc.EndContainer(); err != nil {
			return StatusFailure
		}
		return StatusSuccess
	}
}

func chunkTestServer(n *atomic.Int32) *Server {
	srv := NewServer()
	srv.HandleAttribute(bigListPath.Endpoint, bigListPath.Cluster, bigListPath.Attribute, bigList(n))
	srv.HandleAttribute(bigListPath.Endpoint, bigListPath.Cluster, 0x0001, func(enc tlv.Encoder, tag tlv.Tag) Status {
		enc.PutBool(tag, true)
		return StatusSuccess
	})
	return srv
}

func TestTLVElementLen(t *testing.T) {
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewContextTag(7))
	enc.PutUnsigned8(tlv.NewContextTag(1), 1<<40)
	enc.PutSigned1(tlv.NewContextTag(2), -1)
	_ = enc.PutUTF8(tlv.NewContextTag(3), "hello")
	_ = enc.PutOctet(tlv.NewContextTag(4), bytes.Repeat([]byte{9}, 300))
	enc.PutNull(tlv.NewContextTag(5))
	enc.PutBool(tlv.NewContextTag(6), true)
	enc.PutFloat64(tlv.NewContextTag(8), 1.5)
	enc.PutFloat32(tlv.NewContextTag(10), 2.5)
	_ = enc.PutUTF84(tlv.NewContextTag(11), "x")
	enc.PutUnsigned2(tlv.NewContextTag(12), 7)
	enc.BeginArray(tlv.NewContextTag(9))
	enc.BeginList(tlv.NewAnonymousTag())
	_ = enc.EndContainer()
	_ = enc.EndContainer()
	_ = enc.EndContainer()
	b := enc.Bytes()
	n, err := tlvElementLen(append(b, 0xAA))
	if err != nil || n != len(b) {
		t.Fatalf("tlvElementLen() = (%d, %v), want (%d, nil)", n, err, len(b))
	}
	for i := 1; i < len(b); i++ {
		if _, err := tlvElementLen(b[:i]); err == nil {
			t.Fatalf("tlvElementLen() of the first %d of %d bytes succeeded", i, len(b))
		}
	}
}

func TestPackReportChunksSplitsALargeList(t *testing.T) {
	var n atomic.Int32
	n.Store(300)
	small := func(enc tlv.Encoder, tag tlv.Tag) Status {
		enc.PutBool(tag, true)
		return StatusSuccess
	}
	reports := []attributeReport{
		{path: AttributePath{Endpoint: 0, Cluster: 6, Attribute: 0}, status: StatusSuccess, read: small},
		{path: bigListPath, status: StatusSuccess, read: bigList(&n)},
		{path: AttributePath{Endpoint: 1, Cluster: 6, Attribute: 0}, status: StatusUnsupportedAccess, read: nil},
	}
	payloads, err := encodeReportData(reports, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(payloads) < 2 {
		t.Fatalf("%d chunks, want the list split across several", len(payloads))
	}
	var merged []AttributeReport
	for i, payload := range payloads {
		if maxIMPayloadSize < len(payload) {
			t.Errorf("chunk %d is %d bytes, more than %d", i, len(payload), maxIMPayloadSize)
		}
		rd := decodeTestReportData(t, payload)
		last := i == len(payloads)-1
		if rd.moreChunks == last || rd.suppressResponse != last {
			t.Errorf("chunk %d: MoreChunkedMessages %v SuppressResponse %v", i, rd.moreChunks, rd.suppressResponse)
		}
		if merged, err = mergeAttributeReports(merged, rd.attributes); err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
	}
	if len(merged) != 3 || merged[0].Path != reports[0].path || merged[1].Path != bigListPath || merged[2].Path != reports[2].path {
		t.Fatalf("merged reports = %+v, want the three attributes in order", merged)
	}
	if got := len(merged[1].Value.Children); got != 300 {
		t.Fatalf("the list has %d items, want 300", got)
	}
	if merged[2].Status == nil || merged[2].Status.IMStatus != uint8(StatusUnsupportedAccess) {
		t.Fatalf("the last report = %+v, want UnsupportedAccess", merged[2])
	}
}

func TestPackReportChunksKeepsASmallReportInOneChunk(t *testing.T) {
	var n atomic.Int32
	n.Store(3)
	payloads, err := encodeReportData([]attributeReport{{path: bigListPath, status: StatusSuccess, read: bigList(&n)}}, nil, nil, true)
	if err != nil || len(payloads) != 1 {
		t.Fatalf("encodeReportData() = (%d chunks, %v), want one", len(payloads), err)
	}
	rd := decodeTestReportData(t, payloads[0])
	if rd.moreChunks || !rd.suppressResponse || len(rd.attributes) != 1 || rd.attributes[0].appendItem {
		t.Fatalf("report = %+v, want the whole list in one message", rd)
	}
}

// decodeTestReportData decodes a ReportData payload as the client does.
func decodeTestReportData(t *testing.T, payload []byte) *reportData {
	t.Helper()
	hdr, err := message.NewProtocolHeader(
		message.WithHeaderOpcode(message.ReportDataMessage),
		message.WithHeaderProtocolID(message.InteractionModel),
	).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := decodeReportData(append(hdr, payload...))
	if err != nil {
		t.Fatal(err)
	}
	return rd
}

func TestServerReadsInChunks(t *testing.T) {
	var n atomic.Int32
	n.Store(200)
	client := startServer(t, chunkTestServer(&n))

	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag())
	enc.BeginArray(tlv.NewContextTag(0))
	enc.BeginList(tlv.NewAnonymousTag())
	enc.PutUnsigned2(tlv.NewContextTag(2), uint16(bigListPath.Endpoint))
	_ = enc.EndContainer()
	_ = enc.EndContainer()
	enc.PutBool(tlv.NewContextTag(3), true)
	enc.PutUnsigned1(tlv.NewContextTag(interactionModelRevisionTag), interactionModelRevision)
	_ = enc.EndContainer()
	hdr, exchange, err := buildIMProtocolHeader(nil, message.ReadRequestMessage)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Transmit(append(hdr, enc.Bytes()...)); err != nil {
		t.Fatal(err)
	}

	var merged []AttributeReport
	for chunks := 1; ; chunks++ {
		_, body := receiveIM(t, client, message.ReportDataMessage)
		rd := decodeTestReportData(t, body)
		if merged, err = mergeAttributeReports(merged, rd.attributes); err != nil {
			t.Fatal(err)
		}
		if !rd.moreChunks {
			if !rd.suppressResponse || chunks < 2 {
				t.Fatalf("the last of %d chunks has SuppressResponse %v, want true after several", chunks, rd.suppressResponse)
			}
			break
		}
		if rd.suppressResponse {
			t.Fatalf("chunk %d sets SuppressResponse before the last", chunks)
		}
		if err := transmitOnExchange(client, message.StatusResponseMessage, exchange, buildStatusResponse(StatusSuccess)); err != nil {
			t.Fatal(err)
		}
	}
	if got := listLength(t, &Report{Attributes: merged}); got != 200 || !hasAttribute(merged, 0x0001) {
		t.Fatalf("read the list with %d items in %d attributes; want 200 and the boolean", got, len(merged))
	}
}

func TestServerEndsAChunkedReadTheClientRefuses(t *testing.T) {
	var n atomic.Int32
	n.Store(200)
	srv := chunkTestServer(&n)
	client := startServer(t, srv)
	hdr, exchange, err := buildIMProtocolHeader(nil, message.ReadRequestMessage)
	if err != nil {
		t.Fatal(err)
	}
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag())
	enc.BeginArray(tlv.NewContextTag(0))
	enc.BeginList(tlv.NewAnonymousTag())
	enc.PutUnsigned2(tlv.NewContextTag(2), uint16(bigListPath.Endpoint))
	_ = enc.EndContainer()
	_ = enc.EndContainer()
	enc.PutUnsigned1(tlv.NewContextTag(interactionModelRevisionTag), interactionModelRevision)
	_ = enc.EndContainer()
	if err := client.Transmit(append(hdr, enc.Bytes()...)); err != nil {
		t.Fatal(err)
	}
	receiveIM(t, client, message.ReportDataMessage)
	if err := transmitOnExchange(client, message.StatusResponseMessage, exchange, buildStatusResponse(StatusFailure)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.subs.mutex.Lock()
		left := len(srv.subs.reads)
		srv.subs.mutex.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the chunks of the refused read are still held")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// hasAttribute reports whether the reports hold the attribute of the test
// cluster.
func hasAttribute(reports []AttributeReport, attribute AttributeID) bool {
	for _, a := range reports {
		if a.Path.Cluster == bigListPath.Cluster && a.Path.Attribute == attribute && a.Value != nil {
			return true
		}
	}
	return false
}

func listLength(t *testing.T, r *Report) int {
	t.Helper()
	for _, a := range r.Attributes {
		if a.Path == bigListPath {
			if a.Value == nil {
				t.Fatalf("the list is reported with status %+v", a.Status)
			}
			return len(a.Value.Children)
		}
	}
	t.Fatalf("the report has no list: %+v", r.Attributes)
	return 0
}

func TestSubscribeToALargeListInChunks(t *testing.T) {
	var n atomic.Int32
	n.Store(200)
	srv := chunkTestServer(&n)
	mux := newTestMux(t, startServer(t, srv))
	reports := make(reportCollector, 8)
	endpoint := bigListPath.Endpoint
	sub, err := mux.Subscribe(context.Background(), []AttributeRequestPath{{Endpoint: &endpoint, Cluster: nil, Attribute: nil}},
		reports.handle, WithMaxInterval(10*time.Second))
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	t.Cleanup(func() { _ = sub.Close() })

	priming := reports.next(t)
	if !priming.Priming || listLength(t, priming) != 200 || !hasAttribute(priming.Attributes, 0x0001) {
		t.Fatalf("priming report: %d attributes, want the list of 200 and the boolean", len(priming.Attributes))
	}

	n.Store(150)
	srv.NotifyAttributeChanged(bigListPath)
	change := reports.next(t)
	if change.Priming || listLength(t, change) != 150 {
		t.Fatalf("change report: the list has %d items, want 150", listLength(t, change))
	}

	// A small change after the chunked one is reported too.
	n.Store(2)
	srv.NotifyAttributeChanged(bigListPath)
	if got := listLength(t, reports.next(t)); got != 2 {
		t.Fatalf("the list has %d items, want 2", got)
	}
}
