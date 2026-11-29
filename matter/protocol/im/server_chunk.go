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
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/cybergarage/go-matter/matter/encoding/tlv"
)

// The largest Interaction Model payload a message carries (Matter Core
// 4.4.4, Message Size Requirements): a message fits the IPv6 minimum MTU,
// so the payload is what remains of it after the IPv6 and UDP headers, the
// largest message header without extensions (flags, session ID, security
// flags, counter, source and destination node IDs), the largest protocol
// header (exchange flags, opcode, exchange ID, protocol ID, vendor ID,
// acknowledged counter) and the message integrity check.
const (
	ipv6MinimumMTU            = 1280
	ipv6UDPHeadersSize        = 40 + 8
	maxMessageHeaderSize      = 8 + 8 + 8
	maxProtocolHeaderSize     = 1 + 1 + 2 + 2 + 2 + 4
	messageIntegrityCheckSize = 16
	maxIMPayloadSize          = ipv6MinimumMTU - ipv6UDPHeadersSize - maxMessageHeaderSize - maxProtocolHeaderSize - messageIntegrityCheckSize

	// reportDataOverhead bounds what a ReportDataMessage adds around its
	// AttributeReportIBs and EventReportIBs: the structure, the
	// subscription ID, the attribute-reports and event-reports arrays,
	// MoreChunkedMessages, SuppressResponse and the Interaction Model
	// revision.
	reportDataOverhead = 28
)

// maxReportIBsSize is how many bytes of AttributeReportIBs and
// EventReportIBs one ReportDataMessage carries. It is a variable for the tests.
var maxReportIBsSize = maxIMPayloadSize - reportDataOverhead

// chunkAckTimeout is how long a subscription waits for the
// StatusResponse to a chunk of its report before it ends. It is a
// variable for the tests.
var chunkAckTimeout = 30 * time.Second

const (
	tlvTypeArray        = 0x16
	tlvEndOfContainer   = 0x18
	tlvTagControlShift  = 5
	tlvContextTagFormat = 1
	attributeDataTag    = 2
)

var errMalformedTLV = errors.New("im: malformed TLV")

// errSubscriptionEnded is returned by a report the subscription ended
// in the middle of.
var errSubscriptionEnded = errors.New("im: the subscription ended")

// tlvTagLen is the length of the tag of each tag control (Matter Core
// A.7.2).
var tlvTagLen = [8]int{0, 1, 2, 4, 2, 4, 6, 8}

// tlvElementLen returns the length of the TLV element b begins with,
// a container with its members and end (Matter Core A.7).
func tlvElementLen(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, errMalformedTLV
	}
	ctl := b[0]
	n := 1 + tlvTagLen[ctl>>tlvTagControlShift]
	switch typ := ctl & 0x1F; {
	case typ <= 0x07: // signed and unsigned integers of 1, 2, 4 and 8 bytes
		n += 1 << (typ & 0x03)
	case typ == 0x08, typ == 0x09, typ == 0x14: // booleans, null
	case typ == 0x0A: // single precision float
		n += 4
	case typ == 0x0B: // double precision float
		n += 8
	case 0x0C <= typ && typ <= 0x13: // UTF-8 and octet strings
		lenSize := 1 << ((typ - 0x0C) & 0x03)
		if len(b) < n+lenSize {
			return 0, errMalformedTLV
		}
		var length uint64
		switch lenSize {
		case 1:
			length = uint64(b[n])
		case 2:
			length = uint64(binary.LittleEndian.Uint16(b[n:]))
		case 4:
			length = uint64(binary.LittleEndian.Uint32(b[n:]))
		default:
			length = binary.LittleEndian.Uint64(b[n:])
		}
		if uint64(len(b)) < uint64(n+lenSize)+length {
			return 0, errMalformedTLV
		}
		n += lenSize + int(length) // nolint: gosec // bounded by len(b) above
	case typ == 0x15, typ == 0x16, typ == 0x17: // structure, array, list
		for {
			if len(b) <= n {
				return 0, errMalformedTLV
			}
			if b[n] == tlvEndOfContainer {
				n++
				break
			}
			m, err := tlvElementLen(b[n:])
			if err != nil {
				return 0, err
			}
			n += m
		}
	default:
		return 0, errMalformedTLV
	}
	if len(b) < n {
		return 0, errMalformedTLV
	}
	return n, nil
}

// arrayMembers returns the members of the TLV array data is, each as it is
// encoded, with its anonymous tag, or false when data is not an array.
func arrayMembers(data []byte) ([][]byte, bool) {
	if len(data) < 2 || data[0]&0x1F != tlvTypeArray {
		return nil, false
	}
	n := 1 + tlvTagLen[data[0]>>tlvTagControlShift]
	var members [][]byte
	for n < len(data) && data[n] != tlvEndOfContainer {
		m, err := tlvElementLen(data[n:])
		if err != nil || data[n]>>tlvTagControlShift != 0 {
			return nil, false
		}
		members = append(members, data[n:n+m])
		n += m
	}
	if n != len(data)-1 {
		return nil, false
	}
	return members, true
}

// asAttributeData retags an anonymous list item as the Data of an
// AttributeDataIB (context tag 2).
func asAttributeData(item []byte) []byte {
	data := make([]byte, 0, len(item)+1)
	data = append(data, tlvContextTagFormat<<tlvTagControlShift|item[0]&0x1F, attributeDataTag)
	return append(data, item[1:]...)
}

// encodedReport is one attribute's AttributeReportIBs: whole, and, for a
// list too large for a message, as the list emptied and then its items
// appended one by one (10.5.4.3, List Chunking).
type encodedReport struct {
	whole []byte
	parts [][]byte
}

// encodeAttributeDataIB encodes an AttributeReportIB of AttributeDataIB:
// the value data, or, when listAppend, an item data appends to the list.
func encodeAttributeDataIB(path AttributePath, listAppend bool, data []byte) ([]byte, error) {
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag()) // AttributeReportIB
	enc.BeginStructure(tlv.NewContextTag(1))  // AttributeDataIB
	enc.PutUnsigned4(tlv.NewContextTag(0), 0) // DataVersion
	enc.BeginList(tlv.NewContextTag(1))       // AttributePathIB
	enc.PutUnsigned2(tlv.NewContextTag(2), uint16(path.Endpoint))
	if err := enc.PutUnsigned(tlv.NewContextTag(3), uint64(path.Cluster)); err != nil {
		return nil, err
	}
	if err := enc.PutUnsigned(tlv.NewContextTag(4), uint64(path.Attribute)); err != nil {
		return nil, err
	}
	if listAppend {
		enc.PutNull(tlv.NewContextTag(5)) // ListIndex
	}
	if err := enc.EndContainer(); err != nil { // AttributePathIB
		return nil, err
	}
	enc.Raw(data)
	if err := enc.EndContainer(); err != nil { // AttributeDataIB
		return nil, err
	}
	if err := enc.EndContainer(); err != nil { // AttributeReportIB
		return nil, err
	}
	return enc.Bytes(), nil
}

// encodeAttributeStatusIB encodes an AttributeReportIB of AttributeStatusIB.
func encodeAttributeStatusIB(path AttributePath, status Status) ([]byte, error) {
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag()) // AttributeReportIB
	enc.BeginStructure(tlv.NewContextTag(0))  // AttributeStatusIB
	if err := encodeAttributePathIB(enc, tlv.NewContextTag(0), path); err != nil {
		return nil, err
	}
	if err := encodeStatusIB(enc, tlv.NewContextTag(1), status, nil); err != nil {
		return nil, err
	}
	if err := enc.EndContainer(); err != nil { // AttributeStatusIB
		return nil, err
	}
	if err := enc.EndContainer(); err != nil { // AttributeReportIB
		return nil, err
	}
	return enc.Bytes(), nil
}

// encodeAttributeReport reads r and encodes its AttributeReportIBs.
func encodeAttributeReport(r attributeReport) (encodedReport, error) {
	status := r.status
	var data []byte
	if status == StatusSuccess {
		if r.read == nil {
			status = StatusUnsupportedAttribute
		} else {
			valueEnc := tlv.NewEncoder()
			status = r.read(valueEnc, tlv.NewContextTag(attributeDataTag))
			data = valueEnc.Bytes()
		}
	}
	if status != StatusSuccess {
		ib, err := encodeAttributeStatusIB(r.path, status)
		return encodedReport{whole: ib, parts: nil}, err
	}
	whole, err := encodeAttributeDataIB(r.path, false, data)
	if err != nil {
		return encodedReport{}, err
	}
	report := encodedReport{whole: whole, parts: nil}
	if len(whole) <= maxReportIBsSize {
		return report, nil
	}
	items, ok := arrayMembers(data)
	if !ok {
		return report, nil
	}
	empty := []byte{tlvContextTagFormat<<tlvTagControlShift | tlvTypeArray, attributeDataTag, tlvEndOfContainer}
	first, err := encodeAttributeDataIB(r.path, false, empty)
	if err != nil {
		return encodedReport{}, err
	}
	report.parts = append(report.parts, first)
	for _, item := range items {
		ib, err := encodeAttributeDataIB(r.path, true, asAttributeData(item))
		if err != nil {
			return encodedReport{}, err
		}
		report.parts = append(report.parts, ib)
	}
	return report, nil
}

// reportChunk is what one ReportDataMessage of a report carries.
type reportChunk struct {
	attributes [][]byte
	events     [][]byte
}

// packReportChunks reads the reports and groups their AttributeReportIBs,
// and then the events' EventReportIBs, into chunks of at most
// maxReportIBsSize bytes, in order (8.4.3.4). An attribute goes whole into
// a chunk when it fits one, and a list which does not is split across
// chunks. A single item larger than a chunk goes alone, and may not be
// delivered. There is at least one chunk, which may be empty.
func packReportChunks(reports []attributeReport, events [][]byte) ([]reportChunk, error) {
	chunks := []reportChunk{}
	current := reportChunk{attributes: nil, events: nil}
	size := 0
	add := func(ib []byte, event bool) {
		if (0 < len(current.attributes) || 0 < len(current.events)) && maxReportIBsSize < size+len(ib) {
			chunks = append(chunks, current)
			current, size = reportChunk{attributes: nil, events: nil}, 0
		}
		if event {
			current.events = append(current.events, ib)
		} else {
			current.attributes = append(current.attributes, ib)
		}
		size += len(ib)
	}
	for _, r := range reports {
		encoded, err := encodeAttributeReport(r)
		if err != nil {
			return nil, err
		}
		if len(encoded.whole) <= maxReportIBsSize || encoded.parts == nil {
			add(encoded.whole, false)
			continue
		}
		for _, part := range encoded.parts {
			add(part, false)
		}
	}
	for _, ib := range events {
		add(ib, true)
	}
	return append(chunks, current), nil
}

// encodeReportDataChunk encodes a ReportDataMessage (10.7.3) of the
// AttributeReportIBs and EventReportIBs of one chunk.
func encodeReportDataChunk(chunk reportChunk, subscriptionID *uint32, moreChunks bool, suppressResponse bool) ([]byte, error) {
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag())
	if subscriptionID != nil {
		enc.PutUnsigned4(tlv.NewContextTag(0), *subscriptionID)
	}
	enc.BeginArray(tlv.NewContextTag(1)) // attribute-reports
	for _, ib := range chunk.attributes {
		enc.Raw(ib)
	}
	if err := enc.EndContainer(); err != nil { // attribute-reports
		return nil, err
	}
	if 0 < len(chunk.events) {
		enc.BeginArray(tlv.NewContextTag(2)) // event-reports
		for _, ib := range chunk.events {
			enc.Raw(ib)
		}
		if err := enc.EndContainer(); err != nil { // event-reports
			return nil, err
		}
	}
	if moreChunks {
		enc.PutBool(tlv.NewContextTag(3), true) // more-chunked-messages
	}
	if suppressResponse {
		enc.PutBool(tlv.NewContextTag(4), true) // suppress-response
	}
	enc.PutUnsigned1(tlv.NewContextTag(interactionModelRevisionTag), interactionModelRevision)
	if err := enc.EndContainer(); err != nil {
		return nil, fmt.Errorf("im: encode ReportData: %w", err)
	}
	return enc.Bytes(), nil
}

// encodeReportData encodes the reports and the events' EventReportIBs as
// the ReportDataMessages of a report (8.4.3.4): every chunk but the last
// sets MoreChunkedMessages, and the peer acknowledges it with a
// StatusResponse before the next. The last chunk of a Read sets
// SuppressResponse (readResponse); the chunks of a subscription's report
// do not, as the peer answers each.
func encodeReportData(reports []attributeReport, events [][]byte, subscriptionID *uint32, readResponse bool) ([][]byte, error) {
	chunks, err := packReportChunks(reports, events)
	if err != nil {
		return nil, err
	}
	payloads := make([][]byte, 0, len(chunks))
	for i, chunk := range chunks {
		last := i == len(chunks)-1
		payload, err := encodeReportDataChunk(chunk, subscriptionID, !last, readResponse && last)
		if err != nil {
			return nil, err
		}
		payloads = append(payloads, payload)
	}
	return payloads, nil
}
