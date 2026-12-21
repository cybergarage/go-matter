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
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/datamodel/command"
	"github.com/cybergarage/go-matter/matter/datamodel/conformance"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

const (
	levelControlID  im.ClusterID = 0x0008
	switchClusterID im.ClusterID = 0x003B
	fanControlID    im.ClusterID = 0x0202
)

// DimmableLightDeviceType is the Dimmable Light device type (0x0101).
var dimmableLight = DeviceType{ID: 0x0101, Revision: 3}

func dynamicEndpoint(t *testing.T) (*Device, *Endpoint, im.SecureSession) {
	t.Helper()
	d, sess := startCommissioning(t)
	ep, err := d.AddEndpoint(1, dimmableLight)
	if err != nil {
		t.Fatal(err)
	}
	return d, ep, sess
}

func TestDynamicClusterAttributes(t *testing.T) {
	_, ep, sess := dynamicEndpoint(t)
	if _, err := ep.AddCluster("Level Control", WithFeatures("NoSuchFeature")); !errors.Is(err, ErrUnknownFeature) {
		t.Fatalf("an unknown feature: %v", err)
	}
	if _, err := ep.AddCluster("Warp Drive"); !errors.Is(err, ErrUnknownCluster) {
		t.Fatalf("an unknown cluster: %v", err)
	}
	lc, err := ep.AddCluster("level control", WithFeatures("OnOff", "LT"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ep.AddClusterByID(levelControlID); !errors.Is(err, ErrClusterExists) {
		t.Fatalf("adding Level Control twice: %v", err)
	}
	if got, ok := ep.Cluster("Level Control"); !ok || got != lc || !lc.HasFeature("Lighting") || lc.HasFeature("Frequency") {
		t.Fatalf("Cluster = %v, %v", got, ok)
	}
	if lc.FeatureMap() != 0x03 {
		t.Fatalf("FeatureMap = 0x%X", lc.FeatureMap())
	}

	if err := lc.Set("CurrentLevel", 128); err != nil {
		t.Fatal(err)
	}
	if err := lc.Set("CurrentLevel", 255); !errors.Is(err, ErrInvalidAttributeValue) {
		t.Fatalf("CurrentLevel 255, above its max: %v", err)
	}
	if err := lc.Set("CurrentLevel", nil); err != nil {
		t.Fatalf("CurrentLevel is nullable: %v", err)
	}
	if err := lc.SetByID(0x0000, uint8(200)); err != nil {
		t.Fatal(err)
	}
	if v, err := lc.Get("CurrentLevel"); err != nil || v != uint64(200) {
		t.Fatalf("Get(CurrentLevel) = %#v, %v", v, err)
	}
	if _, err := lc.Get("OnLevel"); !errors.Is(err, ErrNoValue) {
		t.Fatalf("Get of an attribute not set: %v", err)
	}
	// MinLevel is optional without Lighting only.
	if err := lc.Set("MinLevel", 1); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("MinLevel with Lighting: %v", err)
	}
	if err := lc.Set("ClusterRevision", 6); !errors.Is(err, ErrUnsupportedAttribute) {
		t.Fatalf("a global attribute: %v", err)
	}
	if err := lc.Set("Brightness", 1); !errors.Is(err, ErrUnknownName) {
		t.Fatalf("an unknown attribute: %v", err)
	}

	if v, err := im.ReadUnsigned1Attribute(sess, 1, levelControlID, 0x0000); err != nil || v != 200 {
		t.Fatalf("read CurrentLevel = %d, %v", v, err)
	}
	if r, err := im.ReadAttribute(sess, 1, levelControlID, 0xFFFC); err != nil || r.Value == nil {
		t.Fatalf("read FeatureMap = %+v, %v", r, err)
	} else if fm, ok := r.Value.Unsigned(); !ok || fm != 0x03 {
		t.Fatalf("FeatureMap = %v", r.Value)
	}
	if got := readUintList(t, sess, 1, levelControlID, im.AttributeListAttributeID); !slices.Equal(got, []uint64{0x0000, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD}) {
		t.Fatalf("AttributeList = %#x", got)
	}
	if got := readUintList(t, sess, 1, DescriptorClusterID, serverListAttributeID); !slices.Contains(got, uint64(levelControlID)) {
		t.Fatalf("ServerList = %#x", got)
	}
	problems, err := lc.Problems()
	if err != nil {
		t.Fatal(err)
	}
	// Lighting makes RemainingTime mandatory, which is not set.
	if !slices.ContainsFunc(problems, func(p conformance.Problem) bool { return p.Name == "RemainingTime" }) {
		t.Fatalf("problems = %v", problems)
	}
}

func TestDynamicClusterWrites(t *testing.T) {
	_, ep, sess := dynamicEndpoint(t)
	fan, err := ep.AddCluster("Fan Control")
	if err != nil {
		t.Fatal(err)
	}
	if err := fan.Set("FanMode", "Off"); err != nil {
		t.Fatal(err)
	}
	var written []any
	if err := fan.HandleWrite("FanMode", func(_ *im.AttributeWriteRequest, v any) im.Status {
		written = append(written, v)
		if v == uint64(5) { // Auto, which this fan does not do
			return im.StatusConstraintError
		}
		return im.StatusSuccess
	}); err != nil {
		t.Fatal(err)
	}
	if err := fan.HandleWrite("FanModeSequence", nil); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("FanModeSequence is read-only in the SDK 1.6.1: %v", err)
	}
	if err := fan.HandleWrite("PercentCurrent", nil); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("PercentCurrent is not writable: %v", err)
	}
	write := func(v uint64) *im.WriteResponse {
		t.Helper()
		resp, err := im.WriteAttribute(sess, 1, fanControlID, 0x0000, func(enc tlv.Encoder) error {
			return enc.PutUnsigned(tlv.NewContextTag(2), v)
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := write(3); !resp.IsSuccess() {
		t.Fatalf("write FanMode High = %+v", resp.Status)
	}
	if v, _ := fan.Get("FanMode"); v != uint64(3) {
		t.Fatalf("FanMode = %#v", v)
	}
	if resp := write(5); resp.Status.IMStatus != uint8(im.StatusConstraintError) {
		t.Fatalf("write FanMode Auto = %+v", resp.Status)
	}
	if resp := write(9); resp.Status.IMStatus != uint8(im.StatusConstraintError) {
		t.Fatalf("write FanMode 9, out of its max = %+v", resp.Status)
	}
	if v, _ := fan.Get("FanMode"); v != uint64(3) || !slices.Equal(written, []any{uint64(3), uint64(5)}) {
		t.Fatalf("FanMode = %#v after the refused writes; handler saw %v", v, written)
	}
	// An attribute not set is not there to write.
	resp, err := im.WriteAttribute(sess, 1, fanControlID, 0x0002, func(enc tlv.Encoder) error {
		return enc.PutUnsigned(tlv.NewContextTag(2), 10)
	})
	if err != nil || resp.IsSuccess() {
		t.Fatalf("write PercentSetting not set = %+v, %v", resp, err)
	}
}

func TestDynamicClusterCommands(t *testing.T) {
	d, ep, sess := dynamicEndpoint(t)
	lc, err := ep.AddCluster("Level Control", WithFeatures("OnOff", "Lighting"))
	if err != nil {
		t.Fatal(err)
	}
	var got []Fields
	if err := lc.HandleCommand("MoveToLevel", func(req *CommandRequest) im.CommandResult {
		got = append(got, req.Fields)
		level, _ := req.Field("Level")
		if err := lc.Set("CurrentLevel", level); err != nil {
			return im.CommandStatus(im.StatusFailure)
		}
		return im.CommandStatus(im.StatusSuccess)
	}); err != nil {
		t.Fatal(err)
	}
	if err := lc.HandleCommand("Fly", nil); !errors.Is(err, ErrUnknownName) {
		t.Fatalf("an unknown command: %v", err)
	}
	catalog, err := d.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	moveToLevel, err := command.New(catalog, levelControlID, 0x00)
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(fields Fields) *im.InvokeResponse {
		t.Helper()
		b, err := moveToLevel.Encode(fields)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := im.Invoke(sess, 1, levelControlID, 0x00, b)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := invoke(Fields{"Level": 50, "TransitionTime": nil, "OptionsMask": 0, "OptionsOverride": 0}); !resp.IsSuccess() {
		t.Fatalf("MoveToLevel = %+v", resp.Status)
	}
	if v, _ := lc.Get("CurrentLevel"); v != uint64(50) || len(got) != 1 || got[0]["TransitionTime"] != nil {
		t.Fatalf("CurrentLevel = %#v, fields %v", v, got)
	}
	// Level is mandatory.
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewContextTag(1))
	enc.PutUnsigned1(tlv.NewContextTag(2), 0)
	_ = enc.EndContainer()
	if resp, err := im.Invoke(sess, 1, levelControlID, 0x00, enc.Bytes()); err != nil || resp.Status.IMStatus != uint8(im.StatusInvalidCommand) {
		t.Fatalf("MoveToLevel without Level = %+v, %v", resp, err)
	}
	// Level 255 is out of its max.
	enc = tlv.NewEncoder()
	enc.BeginStructure(tlv.NewContextTag(1))
	enc.PutUnsigned1(tlv.NewContextTag(0), 255)
	enc.PutNull(tlv.NewContextTag(1))
	enc.PutUnsigned1(tlv.NewContextTag(2), 0)
	enc.PutUnsigned1(tlv.NewContextTag(3), 0)
	_ = enc.EndContainer()
	if resp, err := im.Invoke(sess, 1, levelControlID, 0x00, enc.Bytes()); err != nil || resp.Status.IMStatus != uint8(im.StatusConstraintError) {
		t.Fatalf("MoveToLevel 255 = %+v, %v", resp, err)
	}
	if len(got) != 1 {
		t.Fatalf("the handler saw refused commands: %v", got)
	}

	// HandleAnyCommand takes the commands the features allow: with OnOff,
	// the WithOnOff ones too; MoveToClosestFrequency needs Frequency.
	var relayed []string
	if err := lc.HandleAnyCommand(func(req *CommandRequest) im.CommandResult {
		relayed = append(relayed, req.Name)
		return im.CommandStatus(im.StatusSuccess)
	}); err != nil {
		t.Fatal(err)
	}
	accepted := readUintList(t, sess, 1, levelControlID, im.AcceptedCommandListAttributeID)
	if !slices.Equal(accepted, []uint64{0, 1, 2, 3, 4, 5, 6, 7}) {
		t.Fatalf("AcceptedCommandList = %v", accepted)
	}
	if resp := invoke(Fields{"Level": 10, "TransitionTime": 0, "OptionsMask": 0, "OptionsOverride": 0}); !resp.IsSuccess() || !slices.Equal(relayed, []string{"MoveToLevel"}) {
		t.Fatalf("relayed = %v, %+v", relayed, resp.Status)
	}
}

func TestDynamicClusterResponsesAndEvents(t *testing.T) {
	_, ep, sess := dynamicEndpoint(t)
	groups, err := ep.AddCluster("Groups", WithFeatures("GroupNames"))
	if err != nil {
		t.Fatal(err)
	}
	if err := groups.HandleCommand("ViewGroup", func(req *CommandRequest) im.CommandResult {
		id, _ := req.Field("GroupID")
		r, err := groups.Response("ViewGroupResponse", Fields{"Status": 0, "GroupID": id, "GroupName": "kitchen"})
		if err != nil {
			t.Error(err)
		}
		return r
	}); err != nil {
		t.Fatal(err)
	}
	if got := readUintList(t, sess, 1, 0x0004, im.GeneratedCommandListAttributeID); !slices.Equal(got, []uint64{0x01}) {
		t.Fatalf("GeneratedCommandList = %v", got)
	}
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewContextTag(1))
	enc.PutUnsigned2(tlv.NewContextTag(0), 7)
	_ = enc.EndContainer()
	resp, err := im.Invoke(sess, 1, 0x0004, 0x01, enc.Bytes())
	if err != nil || !resp.IsSuccess() {
		t.Fatalf("ViewGroup = %+v, %v", resp, err)
	}
	if id, ok := resp.Payload[1].Unsigned(); !ok || id != 7 {
		t.Fatalf("ViewGroupResponse GroupID = %v", resp.Payload[1])
	}
	if name, ok := resp.Payload[2].UTF8(); !ok || name != "kitchen" {
		t.Fatalf("ViewGroupResponse GroupName = %v", resp.Payload[2])
	}
	if resp.CommandID != 0x01 || len(resp.Fields) == 0 {
		t.Fatalf("ViewGroupResponse command 0x%02X, fields %x", uint32(resp.CommandID), resp.Fields)
	}
	// A response with a list: Payload has the fields but the list, Fields
	// all of them.
	if err := groups.HandleCommand("GetGroupMembership", func(*CommandRequest) im.CommandResult {
		r, err := groups.Response("GetGroupMembershipResponse", Fields{"Capacity": 3, "GroupList": []any{1, 2}})
		if err != nil {
			t.Error(err)
		}
		return r
	}); err != nil {
		t.Fatal(err)
	}
	enc = tlv.NewEncoder()
	enc.BeginStructure(tlv.NewContextTag(1))
	enc.BeginArray(tlv.NewContextTag(0))
	_ = enc.EndContainer()
	_ = enc.EndContainer()
	resp, err = im.Invoke(sess, 1, 0x0004, 0x02, enc.Bytes())
	if err != nil || !resp.IsSuccess() || resp.CommandID != 0x02 {
		t.Fatalf("GetGroupMembership = %+v, %v", resp, err)
	}
	if capacity, ok := resp.Payload[0].Unsigned(); !ok || capacity != 3 {
		t.Fatalf("Capacity = %v", resp.Payload[0])
	}
	membership, err := command.NewResponse(mustCatalog(t, ep), 0x0004, 0x02)
	if err != nil {
		t.Fatal(err)
	}
	dec := tlv.NewDecoderWithBytes(resp.Fields)
	dec.Next()
	if fields, err := membership.Decode(dec, dec.Element()); err != nil || !slices.Equal(fields["GroupList"].([]any), []any{uint64(1), uint64(2)}) {
		t.Fatalf("relayed fields = %v, %v", fields, err)
	}
	if _, err := groups.Response("NoSuchResponse", nil); !errors.Is(err, ErrUnknownName) {
		t.Fatalf("an unknown response: %v", err)
	}

	sw, err := ep.AddCluster("Switch", WithFeatures("MomentarySwitch"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.Require("CurrentPosition", "InitialPress", "SwitchLatched"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("SwitchLatched needs LatchingSwitch: %v", err)
	}
	if err := sw.Require("CurrentPosition", "InitialPress", "Tilt"); !errors.Is(err, ErrUnknownName) {
		t.Fatalf("an unknown name: %v", err)
	}
	if err := sw.Require("CurrentPosition", "NumberOfPositions", "InitialPress"); err != nil {
		t.Fatal(err)
	}
	if _, err := sw.Emit("SwitchLatched", Fields{"NewPosition": 1}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("emit SwitchLatched: %v", err)
	}
	if _, err := sw.Emit("InitialPress", Fields{}); !errors.Is(err, ErrInvalidAttributeValue) {
		t.Fatalf("emit InitialPress without NewPosition: %v", err)
	}
	number, err := sw.Emit("initialpress", Fields{"NewPosition": 1})
	if err != nil {
		t.Fatal(err)
	}
	reports, err := im.ReadEvents(sess, []im.EventRequestPath{im.NewEventRequestPath(1, switchClusterID, 0x01)})
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || reports[0].EventNumber != number || reports[0].Priority != im.EventPriorityInfo || reports[0].Data == nil {
		t.Fatalf("events = %+v", reports)
	}
	if v, ok := reports[0].Data.Children[0].Element.Unsigned(); !ok || v != 1 {
		t.Fatalf("InitialPress NewPosition = %v", reports[0].Data.Children[0].Element)
	}
}

func TestDynamicClusterProvisional(t *testing.T) {
	_, ep, _ := dynamicEndpoint(t)
	if _, err := ep.AddCluster("Level Control", WithFeatures("Frequency")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("the provisional Frequency feature: %v", err)
	}
	lc, err := ep.AddCluster("Level Control", WithFeatures("Frequency"), WithProvisional())
	if err != nil {
		t.Fatal(err)
	}
	if err := lc.Set("CurrentFrequency", 50); err != nil {
		t.Fatal(err)
	}
}

func mustCatalog(t *testing.T, ep *Endpoint) *datamodel.Catalog {
	t.Helper()
	c, err := ep.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestWithAllowed serves an attribute the conformance disallows with the
// cluster's features, which Problems does not report.
func TestWithAllowed(t *testing.T) {
	dev, ep, _ := dynamicEndpoint(t)
	strict, err := ep.AddCluster("Level Control", WithFeatures("OnOff", "Lighting"))
	if err != nil {
		t.Fatal(err)
	}
	if err := strict.Set("MinLevel", 1); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("MinLevel with Lighting: %v, want ErrNotAllowed", err)
	}
	ep2, err := dev.AddEndpoint(2, dimmableLight)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ep2.AddCluster("Level Control", WithFeatures("OnOff", "Lighting"), WithAllowed("minlevel"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Set("MinLevel", 1); err != nil {
		t.Fatalf("MinLevel allowed: %v", err)
	}
	problems, err := c.Problems()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		if strings.EqualFold(p.Name, "MinLevel") {
			t.Errorf("Problems reports the allowed MinLevel: %v", p)
		}
	}
}
