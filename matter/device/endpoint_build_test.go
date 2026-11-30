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

	"github.com/cybergarage/go-matter/matter/protocol/im"
)

const (
	onOffID        im.ClusterID = 0x0006
	identifyID     im.ClusterID = 0x0003
	groupsID       im.ClusterID = 0x0004
	scenesID       im.ClusterID = 0x0062
	colorControlID im.ClusterID = 0x0300
)

func problemsOf(t *testing.T, ep *Endpoint) []string {
	t.Helper()
	ps, err := ep.Problems()
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

func hasProblem(problems []string, parts ...string) bool {
	return slices.ContainsFunc(problems, func(p string) bool {
		for _, part := range parts {
			if !strings.Contains(p, part) {
				return false
			}
		}
		return true
	})
}

func TestDeviceTypeByName(t *testing.T) {
	d, _ := startCommissioning(t)
	dt, err := d.DeviceTypeByName("dimmable light")
	if err != nil || dt.ID != 0x0101 || dt.Revision == 0 {
		t.Fatalf("DeviceTypeByName = %+v, %v", dt, err)
	}
	if _, err := d.DeviceTypeByName("Flux Capacitor"); !errors.Is(err, ErrUnknownDeviceType) {
		t.Fatalf("an unknown device type: %v", err)
	}
}

func TestCompleteADimmableLight(t *testing.T) {
	d, sess := startCommissioning(t)
	dt, err := d.DeviceTypeByName("Dimmable Light")
	if err != nil {
		t.Fatal(err)
	}
	ep, err := d.AddEndpoint(1, dt)
	if err != nil {
		t.Fatal(err)
	}
	if got := problemsOf(t, ep); !hasProblem(got, "Dimmable Light", "Level Control", "required server cluster is missing") {
		t.Fatalf("problems of an empty endpoint = %v", got)
	}
	// An On/Off added before, without Lighting, is kept.
	onOff, err := ep.AddCluster("On/Off")
	if err != nil {
		t.Fatal(err)
	}
	if err := ep.Complete(WithOptionalClusters("Occupancy Sensing")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("Occupancy Sensing, which a Dimmable Light may not serve: %v", err)
	}
	if err := ep.Complete(WithOptionalClusters("Fan Control")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("Fan Control, not of a Dimmable Light: %v", err)
	}
	if err := ep.Complete(WithOptionalClusters("Binding")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []im.ClusterID{identifyID, groupsID, scenesID, onOffID, levelControlID, bindingClusterID} {
		if _, ok := ep.ClusterByID(id); !ok {
			t.Errorf("Complete did not add cluster 0x%04X", uint32(id))
		}
	}
	if got, _ := ep.ClusterByID(onOffID); got != onOff {
		t.Fatal("Complete replaced the On/Off added before")
	}
	lc, _ := ep.ClusterByID(levelControlID)
	if !lc.HasFeature("OnOff") || !lc.HasFeature("Lighting") {
		t.Fatalf("Level Control FeatureMap = 0x%X, want OnOff and Lighting, which the device type requires", lc.FeatureMap())
	}
	if v, err := lc.Get("RemainingTime"); err != nil || v != uint64(0) {
		t.Fatalf("Level Control RemainingTime = %#v, %v", v, err)
	}
	if got := readUintList(t, sess, 1, DescriptorClusterID, serverListAttributeID); !slices.Contains(got, uint64(levelControlID)) || !slices.Contains(got, uint64(scenesID)) {
		t.Fatalf("ServerList = %#x", got)
	}

	got := problemsOf(t, ep)
	for _, want := range [][]string{
		{"Dimmable Light", "On/Off", "required feature Lighting is missing"},
		{"Dimmable Light", "Level Control", "required command MoveToLevel is missing"},
		{"Dimmable Light", "On/Off", "required command Toggle is missing"},
		// Lighting's attributes, which this On/Off has not.
		{"Dimmable Light", "On/Off", "required attribute StartUpOnOff is missing"},
		{"Level Control: command MoveToLevel: mandatory but missing"},
	} {
		if !hasProblem(got, want...) {
			t.Errorf("no problem %q in %v", want, got)
		}
	}
	if hasProblem(got, "required server cluster is missing") || hasProblem(got, "Level Control", "required attribute") {
		t.Errorf("problems after Complete = %v", got)
	}
	// A server cluster no device type of the endpoint has.
	if _, err := ep.AddCluster("Fan Control"); err != nil {
		t.Fatal(err)
	}
	if got := problemsOf(t, ep); !hasProblem(got, "Fan Control", "no device type of the endpoint has this server cluster") {
		t.Fatalf("problems = %v", got)
	}
}

func TestCompleteWithFeatures(t *testing.T) {
	d, _ := startCommissioning(t)
	dt, err := d.DeviceTypeByName("Extended Color Light")
	if err != nil {
		t.Fatal(err)
	}
	ep, err := d.AddEndpoint(1, dt)
	if err != nil {
		t.Fatal(err)
	}
	if err := ep.Complete(WithClusterFeatures("Color Control", "HueAndSaturation")); err != nil {
		t.Fatal(err)
	}
	cc, ok := ep.ClusterByID(colorControlID)
	if !ok {
		t.Fatal("no Color Control")
	}
	// The Extended Color Light requires XY and ColorTemperature.
	for _, f := range []string{"HueAndSaturation", "XY", "ColorTemperature"} {
		if !cc.HasFeature(f) {
			t.Errorf("Color Control lacks %s: FeatureMap 0x%X", f, cc.FeatureMap())
		}
	}
	if err := ep.Complete(WithClusterFeatures("Color Control", "Warp")); err != nil {
		t.Fatalf("Complete again, with Color Control there: %v", err)
	}
}

func TestAddEndpointFrom(t *testing.T) {
	d, sess := startCommissioning(t)
	desc := EndpointDescription{
		DeviceTypes: []DeviceType{{ID: 0x010D, Revision: 4}}, // Extended Color Light
		Clusters: []ClusterDescription{
			{ID: DescriptorClusterID, FeatureMap: 0, Attributes: []im.AttributeID{0, 1, 2, 3}, AcceptedCommands: nil},
			{
				ID: onOffID, FeatureMap: 0x01,
				Attributes:       []im.AttributeID{0x0000, 0x4000, 0x4001, 0x4002, 0x4003, 0x4100, 0xFFFC, 0xFFFD},
				AcceptedCommands: []im.CommandID{0x00, 0x01, 0x02, 0x40, 0x41, 0x42, 0x77},
			},
			{ID: colorControlID, FeatureMap: 0x18 | 0x100, Attributes: []im.AttributeID{0x0007, 0x0008, 0x400A}, AcceptedCommands: []im.CommandID{0x0A}},
			{ID: 0xFFF1FC01, FeatureMap: 0, Attributes: []im.AttributeID{0}, AcceptedCommands: nil},
		},
	}
	var relayed []string
	ep, omitted, err := d.AddEndpointFrom(1, desc, func(c *Cluster, req *CommandRequest) im.CommandResult {
		relayed = append(relayed, c.Name()+" "+req.Name)
		return im.CommandStatus(im.StatusSuccess)
	})
	if err != nil {
		t.Fatal(err)
	}
	reasons := make([]string, 0, len(omitted))
	for _, o := range omitted {
		reasons = append(reasons, o.String())
	}
	for _, want := range []string{"cluster 0x0006 attribute 0x4100", "cluster 0x0006 command 0x77", "cluster 0xFFF1FC01 cluster", "cluster 0x0300 FeatureMap bits 0x100"} {
		if !slices.ContainsFunc(reasons, func(r string) bool { return strings.HasPrefix(r, want) }) {
			t.Errorf("not omitted: %s, in %v", want, reasons)
		}
	}
	if got := readUintList(t, sess, 1, onOffID, im.AttributeListAttributeID); !slices.Equal(got, []uint64{0x0000, 0x4000, 0x4001, 0x4002, 0x4003, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD}) {
		t.Fatalf("On/Off AttributeList = %#x", got)
	}
	if got := readUintList(t, sess, 1, onOffID, im.AcceptedCommandListAttributeID); !slices.Equal(got, []uint64{0x00, 0x01, 0x02, 0x40, 0x41, 0x42}) {
		t.Fatalf("On/Off AcceptedCommandList = %#x", got)
	}
	cc, _ := ep.ClusterByID(colorControlID)
	if cc.FeatureMap() != 0x18 {
		t.Fatalf("Color Control FeatureMap = 0x%X", cc.FeatureMap())
	}
	if got := readUintList(t, sess, 1, DescriptorClusterID, serverListAttributeID); !slices.Equal(got, []uint64{uint64(onOffID), uint64(DescriptorClusterID), uint64(colorControlID)}) {
		t.Fatalf("ServerList = %#x", got)
	}
	resp, err := im.Invoke(sess, 1, onOffID, 0x02, nil)
	if err != nil || !resp.IsSuccess() || !slices.Equal(relayed, []string{"On/Off Toggle"}) {
		t.Fatalf("Toggle = %+v, %v; relayed %v", resp, err, relayed)
	}
}
