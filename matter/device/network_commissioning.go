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
	"sync"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// NetworkCommissioningClusterID is the Network Commissioning cluster
// (11.9).
const NetworkCommissioningClusterID im.ClusterID = 0x0031

// 11.9.6. Network Commissioning Attributes.
const (
	maxNetworksAttributeID           im.AttributeID = 0x0000
	networksAttributeID              im.AttributeID = 0x0001
	interfaceEnabledAttributeID      im.AttributeID = 0x0004
	lastNetworkingStatusAttributeID  im.AttributeID = 0x0005
	lastNetworkIDAttributeID         im.AttributeID = 0x0006
	lastConnectErrorValueAttributeID im.AttributeID = 0x0007

	// ethernetNetworkInterfaceFeature is the Ethernet feature (11.9.4):
	// the device is on the network by a wired, or otherwise already
	// configured, interface, which needs no credentials.
	ethernetNetworkInterfaceFeature uint32 = 0x04

	// networkCommissioningClusterRevision is the revision of the cluster
	// in the Matter SDK 1.6.1.
	networkCommissioningClusterRevision = 2

	// maxNetworkIDLength is the longest NetworkID (11.9.5.5).
	maxNetworkIDLength = 32
)

// WithNetworkInterface sets the network interface the Network
// Commissioning cluster reports, by name, such as "eth0". By default it
// reports the first interface which is up, is not a loopback, and has a
// hardware address.
func WithNetworkInterface(name string) Option {
	return func(d *Device) error {
		d.networkInterface = name
		return nil
	}
}

// networkCommissioning is the server of the Network Commissioning cluster
// with the Ethernet feature (11.9): it reports the interface the device
// is on the network by, which a commissioner over IP has nothing to
// configure. Wi-Fi and Thread are not supported.
type networkCommissioning struct {
	mutex      sync.Mutex
	name       string
	enabled    bool
	interfaces func() ([]net.Interface, error)
}

func newNetworkCommissioning(name string) *networkCommissioning {
	return &networkCommissioning{mutex: sync.Mutex{}, name: name, enabled: true, interfaces: net.Interfaces}
}

// network returns the name of the interface the cluster reports, and
// whether it is connected; an empty name when there is none.
func (nc *networkCommissioning) network() (string, bool) {
	interfaces, err := nc.interfaces()
	if err != nil {
		log.Warnf("device: list the network interfaces: %v", err)
		return nc.name, false
	}
	for _, iface := range interfaces {
		if nc.name != "" {
			if iface.Name == nc.name {
				return iface.Name, iface.Flags&net.FlagUp != 0
			}
			continue
		}
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 && 0 < len(iface.HardwareAddr) {
			return iface.Name, true
		}
	}
	return nc.name, false
}

func (nc *networkCommissioning) register(srv *im.Server) {
	administer := im.WithPrivilege(im.PrivilegeAdminister)
	srv.HandleAttribute(rootEndpoint, NetworkCommissioningClusterID, maxNetworksAttributeID, func(enc tlv.Encoder, tag tlv.Tag) im.Status {
		enc.PutUnsigned1(tag, 1)
		return im.StatusSuccess
	}, administer)
	srv.HandleAttributeRead(rootEndpoint, NetworkCommissioningClusterID, networksAttributeID, nc.readNetworks, administer)
	srv.HandleAttribute(rootEndpoint, NetworkCommissioningClusterID, interfaceEnabledAttributeID, func(enc tlv.Encoder, tag tlv.Tag) im.Status {
		nc.mutex.Lock()
		defer nc.mutex.Unlock()
		enc.PutBool(tag, nc.enabled)
		return im.StatusSuccess
	})
	srv.HandleAttributeWrite(rootEndpoint, NetworkCommissioningClusterID, interfaceEnabledAttributeID, nc.writeInterfaceEnabled, administer)
	// No network was configured with the cluster, so the outcome of the
	// last attempt is null (11.9.6.6 to 11.9.6.8).
	for _, attribute := range []im.AttributeID{lastNetworkingStatusAttributeID, lastNetworkIDAttributeID, lastConnectErrorValueAttributeID} {
		srv.HandleAttribute(rootEndpoint, NetworkCommissioningClusterID, attribute, func(enc tlv.Encoder, tag tlv.Tag) im.Status {
			enc.PutNull(tag)
			return im.StatusSuccess
		}, administer)
	}
	srv.HandleAttribute(rootEndpoint, NetworkCommissioningClusterID, featureMapAttributeID, func(enc tlv.Encoder, tag tlv.Tag) im.Status {
		enc.PutUnsigned4(tag, ethernetNetworkInterfaceFeature)
		return im.StatusSuccess
	})
	srv.HandleAttribute(rootEndpoint, NetworkCommissioningClusterID, clusterRevisionAttributeID, func(enc tlv.Encoder, tag tlv.Tag) im.Status {
		enc.PutUnsigned2(tag, networkCommissioningClusterRevision)
		return im.StatusSuccess
	})
}

// readNetworks reports the interface as the one network (11.9.6.2,
// NetworkInfoStruct), or no network when the device has no interface.
func (nc *networkCommissioning) readNetworks(_ *im.AttributeRequest, enc tlv.Encoder, tag tlv.Tag) im.Status {
	name, connected := nc.network()
	enc.BeginArray(tag)
	if name != "" {
		id := []byte(name)
		if maxNetworkIDLength < len(id) {
			id = id[:maxNetworkIDLength]
		}
		enc.BeginStructure(tlv.NewAnonymousTag())
		if err := enc.PutOctet(tlv.NewContextTag(0), id); err != nil { // NetworkID
			return im.StatusFailure
		}
		enc.PutBool(tlv.NewContextTag(1), connected) // Connected
		if err := enc.EndContainer(); err != nil {
			return im.StatusFailure
		}
	}
	if err := enc.EndContainer(); err != nil {
		return im.StatusFailure
	}
	return im.StatusSuccess
}

// writeInterfaceEnabled takes a write of InterfaceEnabled (11.9.6.5). The
// value is kept and reported, but the device does not turn the host's
// interface off: it is the host's, and the device would no longer be
// reachable to turn it back on.
func (nc *networkCommissioning) writeInterfaceEnabled(req *im.AttributeWriteRequest) im.Status {
	_, elem, err := req.Decoder()
	if err != nil {
		return im.StatusInvalidDataType
	}
	enabled, ok := elem.Bool()
	if !ok {
		return im.StatusInvalidDataType
	}
	nc.mutex.Lock()
	defer nc.mutex.Unlock()
	if !enabled {
		log.Infof("device: InterfaceEnabled was set to false; the network interface stays up")
	}
	nc.enabled = enabled
	return im.StatusSuccess
}
