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
	"net"
	"testing"

	"github.com/cybergarage/go-matter/matter/cluster/generalcommissioning"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/protocol/session"
)

func readRoot(t *testing.T, sess session.SecureSession, cluster im.ClusterID, attr im.AttributeID) tlv.Element {
	t.Helper()
	resp, err := im.ReadAttribute(sess, rootEndpoint, cluster, attr)
	if err != nil || resp.Status != nil {
		t.Fatalf("read 0x%04X/0x%04X: (%+v, %v)", cluster, attr, resp, err)
	}
	return resp.Value
}

func readRootUnsigned(t *testing.T, sess session.SecureSession, cluster im.ClusterID, attr im.AttributeID) uint64 {
	t.Helper()
	v, ok := readRoot(t, sess, cluster, attr).Unsigned()
	if !ok {
		t.Fatalf("0x%04X/0x%04X is not unsigned", cluster, attr)
	}
	return v
}

func TestNetworkCommissioningReportsTheInterface(t *testing.T) {
	d, sess := startCommissioning(t)
	d.networking.interfaces = func() ([]net.Interface, error) {
		return []net.Interface{
			{Index: 1, MTU: 65536, Name: "lo", HardwareAddr: nil, Flags: net.FlagUp | net.FlagLoopback},
			{Index: 2, MTU: 1500, Name: "wlan0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, Flags: 0},
			{Index: 3, MTU: 1500, Name: "eth0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 2}, Flags: net.FlagUp},
		}, nil
	}

	if v := readRootUnsigned(t, sess, NetworkCommissioningClusterID, featureMapAttributeID); v != uint64(ethernetNetworkInterfaceFeature) {
		t.Fatalf("FeatureMap = 0x%X, want Ethernet", v)
	}
	if v := readRootUnsigned(t, sess, NetworkCommissioningClusterID, clusterRevisionAttributeID); v != networkCommissioningClusterRevision {
		t.Fatalf("ClusterRevision = %d, want %d", v, networkCommissioningClusterRevision)
	}
	if v := readRootUnsigned(t, sess, NetworkCommissioningClusterID, maxNetworksAttributeID); v != 1 {
		t.Fatalf("MaxNetworks = %d, want 1", v)
	}
	networks := readRootStructList(t, sess, NetworkCommissioningClusterID, networksAttributeID)
	if len(networks) != 1 {
		t.Fatalf("Networks = %d networks, want one", len(networks))
	}
	id, _ := networks[0][0].Bytes()
	connected, _ := networks[0][1].Bool()
	if string(id) != "eth0" || !connected {
		t.Fatalf("Networks = %q connected %v, want eth0 connected", id, connected)
	}
	for _, attr := range []im.AttributeID{lastNetworkingStatusAttributeID, lastNetworkIDAttributeID, lastConnectErrorValueAttributeID} {
		if v := readRoot(t, sess, NetworkCommissioningClusterID, attr); !v.Type().IsNull() {
			t.Fatalf("attribute 0x%04X = %v, want null", attr, v)
		}
	}

	// InterfaceEnabled keeps what is written.
	resp, err := im.WriteAttribute(sess, rootEndpoint, NetworkCommissioningClusterID, interfaceEnabledAttributeID, func(enc tlv.Encoder) error {
		enc.PutBool(tlv.NewContextTag(2), false)
		return nil
	})
	if err != nil || resp.Status.IMStatus != uint8(im.StatusSuccess) {
		t.Fatalf("write InterfaceEnabled: (%+v, %v)", resp, err)
	}
	if v, _ := readRoot(t, sess, NetworkCommissioningClusterID, interfaceEnabledAttributeID).Bool(); v {
		t.Fatal("InterfaceEnabled = true after writing false")
	}

	// A named interface which is down is reported disconnected.
	d.networking.name = "wlan0"
	networks = readRootStructList(t, sess, NetworkCommissioningClusterID, networksAttributeID)
	if len(networks) != 1 {
		t.Fatalf("Networks of wlan0 = %d networks, want one", len(networks))
	}
	id, _ = networks[0][0].Bytes()
	connected, _ = networks[0][1].Bool()
	if string(id) != "wlan0" || connected {
		t.Fatalf("Networks = %q connected %v, want wlan0 not connected", id, connected)
	}
}

func TestBasicInformationOfTheSDKVersion(t *testing.T) {
	_, sess := startCommissioning(t)
	for _, tc := range []struct {
		attr im.AttributeID
		want uint64
	}{
		{dataModelRevisionAttributeID, dataModelRevision},
		{specificationVersionAttributeID, specificationVersion},
		{maxPathsPerInvokeAttributeID, maxPathsPerInvoke},
		{basicInformationClusterRevisionAttributeID, basicInformationClusterRev},
	} {
		if v := readRootUnsigned(t, sess, BasicInformationClusterID, tc.attr); v != tc.want {
			t.Fatalf("attribute 0x%04X = 0x%X, want 0x%X", tc.attr, v, tc.want)
		}
	}

	location := func() string {
		t.Helper()
		v, _ := readRoot(t, sess, BasicInformationClusterID, locationAttributeID).UTF8()
		return v
	}
	if got := location(); got != "XX" {
		t.Fatalf("Location = %q before it is set, want XX", got)
	}
	if err := generalcommissioning.ArmFailSafe(sess, 0, 60, 1); err != nil {
		t.Fatal(err)
	}
	if err := generalcommissioning.SetRegulatoryConfig(sess, 0, generalcommissioning.RegulatoryLocationType(RegulatoryIndoorOutdoor), "JP", 2); err != nil {
		t.Fatal(err)
	}
	if got := location(); got != "JP" {
		t.Fatalf("Location = %q after SetRegulatoryConfig(JP), want JP", got)
	}
	write := func(country string) uint8 {
		t.Helper()
		resp, err := im.WriteAttribute(sess, rootEndpoint, BasicInformationClusterID, locationAttributeID, func(enc tlv.Encoder) error {
			return enc.PutUTF8(tlv.NewContextTag(2), country)
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Status.IMStatus
	}
	if status := write("USA"); status != uint8(im.StatusConstraintError) {
		t.Fatalf("write Location USA: status 0x%02X, want ConstraintError", status)
	}
	if status := write("US"); status != uint8(im.StatusSuccess) || location() != "US" {
		t.Fatalf("write Location US: status 0x%02X, Location %q", status, location())
	}
}
