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
	"fmt"
	"slices"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/encoding/message"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
)

// ServeGroupMessage serves a decrypted message sent to a group whose
// members on this node are endpoints, with access checked for sess, which
// stands for the group. Each command of an InvokeRequest runs, and each
// attribute of a WriteRequest is written, on every member endpoint which
// serves it, or on the one the path names if it is a member. A group
// message is never answered. Other interactions are not served to groups.
func (s *Server) ServeGroupMessage(sess SecureSession, raw []byte, endpoints []EndpointID) error {
	protHdr, err := message.NewProtocolHeaderFromBytes(raw)
	if err != nil {
		return fmt.Errorf("im: group message: %w", err)
	}
	hdrBytes, err := protHdr.Bytes()
	if err != nil {
		return err
	}
	if protHdr.ProtocolID() != message.InteractionModel {
		log.Debugf("im: group message: ignore protocol 0x%04X", uint16(protHdr.ProtocolID()))
		return nil
	}
	body := raw[len(hdrBytes):]
	switch protHdr.Opcode() {
	case message.InvokeRequestMessage:
		return s.serveGroupInvoke(sess, body, endpoints)
	case message.WriteRequestMessage:
		return s.serveGroupWrite(sess, body, endpoints)
	default:
		log.Debugf("im: group message: ignore opcode 0x%02X", uint8(protHdr.Opcode()))
		return nil
	}
}

// groupTargets returns the endpoints a path of a group message names: the
// group's members when it names none, or the one it names if a member.
func groupTargets(endpoint *EndpointID, endpoints []EndpointID) []EndpointID {
	if endpoint == nil {
		return endpoints
	}
	if slices.Contains(endpoints, *endpoint) {
		return []EndpointID{*endpoint}
	}
	return nil
}

func (s *Server) serveGroupInvoke(sess SecureSession, body []byte, endpoints []EndpointID) error {
	req, err := decodeInvokeRequest(body)
	if err != nil {
		return fmt.Errorf("im: group InvokeRequest: %w", err)
	}
	for _, cmd := range req.commands {
		var named *EndpointID
		if !cmd.anyEndpoint {
			named = &cmd.Endpoint
		}
		for _, ep := range groupTargets(named, endpoints) {
			entry, _ := s.commandHandler(commandPath{ep, cmd.Cluster, cmd.Command})
			if entry.handler == nil || !s.allowed(sess, ep, cmd.Cluster, entry.privilege) {
				continue
			}
			run := *cmd
			run.Session = sess
			run.Endpoint = ep
			run.anyEndpoint = false
			run.Timed = false
			result := entry.handler(&run)
			if result.AfterResponse != nil {
				result.AfterResponse()
			}
		}
	}
	return nil
}

// serveGroupWrite writes the attributes of a group's WriteRequest. A list
// written in chunks keeps the access its first chunk was granted, as a
// unicast write does; a write which fails is not reported to anyone.
func (s *Server) serveGroupWrite(sess SecureSession, body []byte, endpoints []EndpointID) error {
	req, err := decodeWriteRequest(body)
	if err != nil {
		return fmt.Errorf("im: group WriteRequest: %w", err)
	}
	checked := map[AttributePath]bool{}
	for _, w := range req.writes {
		if w.path.cluster == nil || w.path.attribute == nil {
			continue
		}
		for _, ep := range groupTargets(w.path.endpoint, endpoints) {
			concrete := w
			concrete.path.endpoint = &ep
			status := s.write(sess, concrete, false, checked)
			if status != StatusSuccess {
				log.Debugf("im: group write of %d/0x%04X/0x%04X: status 0x%02X", ep, *w.path.cluster, *w.path.attribute, uint8(status))
				continue
			}
			s.NotifyAttributeChanged(concrete.path.concretePath())
		}
	}
	return nil
}

// GroupInvokeMessage encodes the InvokeRequest of a command sent to a
// group, with its protocol header: the path names no endpoint, as the
// command runs on the group's endpoints, and no response is asked for. A
// group message is not sent reliably. commandFields is built as for
// Invoke.
func GroupInvokeMessage(clusterID ClusterID, commandID CommandID, commandFields []byte) ([]byte, error) {
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag())
	enc.PutBool(tlv.NewContextTag(0), true)  // suppress-response
	enc.PutBool(tlv.NewContextTag(1), false) // timed-request
	enc.BeginArray(tlv.NewContextTag(2))
	enc.BeginStructure(tlv.NewAnonymousTag())
	enc.BeginList(tlv.NewContextTag(0))
	if err := enc.PutUnsigned(tlv.NewContextTag(1), uint64(clusterID)); err != nil {
		return nil, err
	}
	if err := enc.PutUnsigned(tlv.NewContextTag(2), uint64(commandID)); err != nil {
		return nil, err
	}
	if err := enc.EndContainer(); err != nil {
		return nil, err
	}
	if len(commandFields) > 0 {
		enc.Raw(commandFields)
	} else {
		enc.BeginStructure(tlv.NewContextTag(1))
		if err := enc.EndContainer(); err != nil {
			return nil, err
		}
	}
	if err := enc.EndContainer(); err != nil { // command-data-IB
		return nil, err
	}
	if err := enc.EndContainer(); err != nil { // invoke-requests
		return nil, err
	}
	enc.PutUnsigned1(tlv.NewContextTag(interactionModelRevisionTag), interactionModelRevision)
	if err := enc.EndContainer(); err != nil {
		return nil, err
	}
	return groupMessage(message.InvokeRequestMessage, enc.Bytes())
}

// GroupWriteMessage encodes the WriteRequest of an attribute written to a
// group, with its protocol header: the path names no endpoint, and no
// response is asked for. encodeData puts the attribute's Data, tagged
// ContextTag(2), as for WriteAttribute.
func GroupWriteMessage(clusterID ClusterID, attributeID AttributeID, encodeData func(enc tlv.Encoder) error) ([]byte, error) {
	if encodeData == nil {
		return nil, fmt.Errorf("im: GroupWriteMessage: encodeData must not be nil")
	}
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag())
	enc.PutBool(tlv.NewContextTag(0), true)  // suppress-response
	enc.PutBool(tlv.NewContextTag(1), false) // timed-request
	enc.BeginArray(tlv.NewContextTag(2))
	enc.BeginStructure(tlv.NewAnonymousTag())
	enc.BeginList(tlv.NewContextTag(1))
	if err := enc.PutUnsigned(tlv.NewContextTag(3), uint64(clusterID)); err != nil {
		return nil, err
	}
	if err := enc.PutUnsigned(tlv.NewContextTag(4), uint64(attributeID)); err != nil {
		return nil, err
	}
	if err := enc.EndContainer(); err != nil {
		return nil, err
	}
	if err := encodeData(enc); err != nil {
		return nil, fmt.Errorf("im: encode attribute Data: %w", err)
	}
	if err := enc.EndContainer(); err != nil { // attribute-data-IB
		return nil, err
	}
	if err := enc.EndContainer(); err != nil { // write-requests
		return nil, err
	}
	enc.PutUnsigned1(tlv.NewContextTag(interactionModelRevisionTag), interactionModelRevision)
	if err := enc.EndContainer(); err != nil {
		return nil, err
	}
	return groupMessage(message.WriteRequestMessage, enc.Bytes())
}

// groupMessage prepends the protocol header of a group message: the
// sender initiates a new exchange and asks for no acknowledgement.
func groupMessage(opcode message.Opcode, payload []byte) ([]byte, error) {
	hdr, err := message.NewProtocolHeader(
		message.WithHeaderExchangeFlags(message.InitiatorFlag),
		message.WithHeaderOpcode(opcode),
		message.WithHeaderExchangeID(message.NewFirstExchangeID()),
		message.WithHeaderProtocolID(message.InteractionModel),
	).Bytes()
	if err != nil {
		return nil, err
	}
	return append(hdr, payload...), nil
}
