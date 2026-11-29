// Copyright (C) 2026 The go-matter Authors. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package matter

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cybergarage/go-matter/matter/cluster/networkcommissioning"
	"github.com/cybergarage/go-matter/matter/config"
	"github.com/cybergarage/go-matter/matter/credentials"
	mcrypto "github.com/cybergarage/go-matter/matter/crypto"
	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	mdnspkg "github.com/cybergarage/go-matter/matter/mdns"
	caseprotocol "github.com/cybergarage/go-matter/matter/protocol/case"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/protocol/session"
)

func TestCommissionOperationalCredentialsNilConfig(t *testing.T) {
	_, err := commissionOperationalCredentials(nil, nil, nil, deviceAttestationResult{})
	if err == nil {
		t.Fatal("commissionOperationalCredentials(...) error = nil, want non-nil")
	}
	if !strings.Contains(err.Error(), "operational credentials config is required") {
		t.Fatalf("commissionOperationalCredentials(...) error = %q, want missing config error", err)
	}
}

func TestCommissionOperationalCredentialsMissingRequiredInputs(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config.OperationalCredentialsConfig
		wantErr string
	}{
		{
			name: "missing ipk",
			cfg: config.NewOperationalCredentialConfig(
				config.WithCASEAdminNodeID(1),
				config.WithAdminVendorID(1),
			),
			wantErr: "missing IPK",
		},
		{
			name: "missing case admin node id",
			cfg: config.NewOperationalCredentialConfig(
				config.WithIPK([]byte{0x03}),
				config.WithAdminVendorID(1),
			),
			wantErr: "missing CASE admin node ID",
		},
		{
			name: "missing admin vendor id",
			cfg: config.NewOperationalCredentialConfig(
				config.WithIPK([]byte{0x03}),
				config.WithCASEAdminNodeID(1),
			),
			wantErr: "missing admin vendor ID",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := commissionOperationalCredentials(nil, tt.cfg, nil, deviceAttestationResult{})
			if err == nil {
				t.Fatalf("commissionOperationalCredentials(...) error = nil, want %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("commissionOperationalCredentials(...) error = %q, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestCommissionOperationalCredentialsIssuesNOCAndInstallsIt(t *testing.T) {
	prevAddTrustedRoot := addTrustedRootCertificateCommand
	prevAddNOC := addNOCCommand
	t.Cleanup(func() {
		addTrustedRootCertificateCommand = prevAddTrustedRoot
		addNOCCommand = prevAddNOC
	})

	var gotRootDER, gotNOCDER []byte
	var gotIPK []byte
	var gotCASEAdminSubject uint64
	var gotAdminVendorID uint16
	addTrustedRootCertificateCommand = func(_ session.SecureSession, _ im.EndpointID, rootCertDER []byte) error {
		gotRootDER = rootCertDER
		return nil
	}
	addNOCCommand = func(_ session.SecureSession, _ im.EndpointID, nocDER, icacDER, ipk []byte, caseAdminSubject uint64, adminVendorID uint16) error {
		gotNOCDER = nocDER
		gotIPK = ipk
		gotCASEAdminSubject = caseAdminSubject
		gotAdminVendorID = adminVendorID
		return nil
	}

	adminCfg := validAdministratorConfig()
	opCfg := validOperationalCredentialsConfig()
	csr := generateTestCSR(t)

	identity, err := commissionOperationalCredentials(stubSecureSession{}, opCfg, adminCfg, deviceAttestationResult{csr: csr}, 0x123456789)
	if err != nil {
		t.Fatalf("commissionOperationalCredentials(...) error = %v, want nil", err)
	}
	if identity.nodeID != 0x123456789 {
		t.Error("identity.nodeID = 0, want a non-zero assigned node ID")
	}
	if len(gotRootDER) == 0 {
		t.Error("AddTrustedRootCertificate was not called with a root certificate")
	}
	if len(gotNOCDER) == 0 || !bytes.Equal(gotNOCDER, identity.noc) {
		t.Error("AddNOC was not called with the issued NOC")
	}
	if string(gotIPK) != "0123456789abcdef" {
		t.Errorf("AddNOC IPK = %q, want %q", gotIPK, "0123456789abcdef")
	}
	if gotCASEAdminSubject != 1 || gotAdminVendorID != 1 {
		t.Errorf("AddNOC(caseAdminSubject=%d, adminVendorID=%d), want (1, 1)", gotCASEAdminSubject, gotAdminVendorID)
	}

	nocCert, err := x509.ParseCertificate(gotNOCDER)
	if err != nil {
		t.Fatalf("parse issued NOC: %v", err)
	}
	if !nocCert.PublicKey.(*ecdsa.PublicKey).Equal(csr.PublicKey.(*ecdsa.PublicKey)) {
		t.Error("issued NOC public key does not match the device's CSR public key")
	}
}

func TestCommissionNetworkNilConfig(t *testing.T) {
	if err := commissionNetwork(nil, nil, false); err != nil {
		t.Fatalf("commissionNetwork(nil, nil, false) error = %v, want nil", err)
	}

	err := commissionNetwork(nil, nil, true)
	if err == nil {
		t.Fatal("commissionNetwork(nil, nil, true) error = nil, want non-nil")
	}
	if !strings.Contains(err.Error(), "Wi-Fi network config is required") {
		t.Fatalf("commissionNetwork(nil, nil, true) error = %q, want missing config error", err)
	}
}

func TestCommissionNetworkMissingRequiredInputs(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config.WiFiNetworkConfig
		wantErr string
	}{
		{
			name: "missing ssid",
			cfg: config.NewWiFiNetworkConfig(
				config.WithCredentials([]byte("passphrase")),
			),
			wantErr: "missing SSID",
		},
		{
			name: "missing credentials",
			cfg: config.NewWiFiNetworkConfig(
				config.WithSSID([]byte("ssid")),
			),
			wantErr: "missing credentials",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := commissionNetwork(nil, tt.cfg, true)
			if err == nil {
				t.Fatalf("commissionNetwork(nil, cfg, true) error = nil, want %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("commissionNetwork(nil, cfg, true) error = %q, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestCommissionOverPASEDoesNotInvokeCommissioningComplete(t *testing.T) {
	prevArmFailSafe := armFailSafeCommand
	prevAttestationFn := commissionDeviceAttestationFn
	prevAddTrustedRoot := addTrustedRootCertificateCommand
	prevAddNOC := addNOCCommand
	prevComplete := commissioningCompleteCommand
	t.Cleanup(func() {
		armFailSafeCommand = prevArmFailSafe
		commissionDeviceAttestationFn = prevAttestationFn
		addTrustedRootCertificateCommand = prevAddTrustedRoot
		addNOCCommand = prevAddNOC
		commissioningCompleteCommand = prevComplete
	})

	armFailSafeCommand = func(session.SecureSession, im.EndpointID, uint16, uint64) error { return nil }
	commissionDeviceAttestationFn = func(session.SecureSession, credentials.AttestationVerifier) (deviceAttestationResult, error) {
		return deviceAttestationResult{csr: generateTestCSR(t)}, nil
	}
	addTrustedRootCertificateCommand = func(session.SecureSession, im.EndpointID, []byte) error { return nil }
	addNOCCommand = func(session.SecureSession, im.EndpointID, []byte, []byte, []byte, uint64, uint16) error { return nil }

	calledCommissioningComplete := false
	commissioningCompleteCommand = func(session.SecureSession, im.EndpointID) error {
		calledCommissioningComplete = true
		return nil
	}

	_, err := commissionOverPASE(context.Background(), nil, validOperationalCredentialsConfig(), validAdministratorConfig(), nil, nil, false)
	if err != nil {
		t.Fatalf("commissionOverPASE(...) error = %v, want nil", err)
	}
	if calledCommissioningComplete {
		t.Fatal("commissionOverPASE(...) invoked CommissioningComplete, want false")
	}
}

func TestCommissionWithSessionReturnsExplicitNonConcurrentError(t *testing.T) {
	prevSupportsConcurrent := supportsConcurrentConnectionAttribute
	t.Cleanup(func() {
		supportsConcurrentConnectionAttribute = prevSupportsConcurrent
	})

	supportsConcurrentConnectionAttribute = func(session.SecureSession) (bool, error) {
		return false, nil
	}

	_, err := commissionWithSession(
		context.Background(),
		nil,
		nil,
		validOperationalCredentialsConfig(),
		nil,
		validAdministratorConfig(),
		nil,
		false,
	)
	if err == nil {
		t.Fatal("commissionWithSession(...) error = nil, want non-nil")
	}
	if !strings.Contains(err.Error(), "non-concurrent commissioning not yet supported") {
		t.Fatalf("commissionWithSession(...) error = %q, want non-concurrent error", err)
	}
}

func TestFinalizeCommissioningOverCASERequiresAdministratorConfig(t *testing.T) {
	err := finalizeCommissioningOverCASE(context.Background(), &stubDiscoverer{}, validOperationalCredentialsConfig(), nil, deviceOperationalIdentity{nodeID: 1}, nil)
	if err == nil {
		t.Fatal("finalizeCommissioningOverCASE(...) error = nil, want non-nil")
	}
	if !strings.Contains(err.Error(), "administrator config is required") {
		t.Fatalf("finalizeCommissioningOverCASE(...) error = %q, want missing admin config error", err)
	}
}

// TestDiscoverOperationalNodeBoundsSearchContext guards against a real
// regression: discoverOperationalNode passed the single ctx spanning the
// entire PASE-through-CASE commissioning exchange straight through to
// mdns.Discoverer.Search. Since that ctx already has a (long) deadline,
// Search's own short-default-timeout fallback never kicks in (it only
// applies when the given ctx has no deadline at all), so the underlying
// mDNS query blocked collecting responses for however much of the overall
// commissioning budget was left — observed on a real device taking well
// over 100s to return even though the matching operational record had
// already been seen within about a second.
func TestDiscoverOperationalNodeBoundsSearchContext(t *testing.T) {
	var gotDeadline time.Time
	var gotOK bool

	// A long-lived outer deadline, standing in for
	// DefaultCommissioningTimeout's 120s span.
	outerCtx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()

	disc := &capturingDiscoverer{
		searchFunc: func(ctx context.Context, _ mdnspkg.Query) ([]mdnspkg.CommissionableNode, error) {
			gotDeadline, gotOK = ctx.Deadline()
			// discoverOperationalNode retries an empty result until the
			// outer ctx is done; cancel it now so this single call is
			// enough to exercise the per-attempt bound below instead of
			// retrying every DefaultDiscoveryTimeout for the next hour.
			cancel()
			return nil, nil
		},
	}

	before := time.Now()
	_, _ = discoverOperationalNode(outerCtx, disc, operationalCASEPeer{serviceInstance: "test"})

	if !gotOK {
		t.Fatal("discoverOperationalNode passed Search a context with no deadline, want one bounded to DefaultDiscoveryTimeout")
	}
	maxExpected := before.Add(DefaultDiscoveryTimeout + time.Second)
	if gotDeadline.After(maxExpected) {
		t.Errorf("Search context deadline = %s, want within DefaultDiscoveryTimeout (%s) of now, not the outer ctx's ~1h deadline",
			gotDeadline, DefaultDiscoveryTimeout)
	}
}

func TestFinalizeCommissioningOverCASEPropagatesOperationalDiscoveryFailure(t *testing.T) {
	prevDiscoverOperational := operationalNodeDiscoverer
	prevEstablishCASE := establishOperationalCASESession
	t.Cleanup(func() {
		operationalNodeDiscoverer = prevDiscoverOperational
		establishOperationalCASESession = prevEstablishCASE
	})

	operationalNodeDiscoverer = func(context.Context, mdnspkg.Discoverer, operationalCASEPeer) (mdnspkg.CommissionableNode, error) {
		return nil, fmt.Errorf("operational discovery timeout")
	}
	establishOperationalCASESession = func(context.Context, mdnspkg.CommissionableNode, operationalCASEPeer, config.AdministratorConfig, caseprotocol.Transport) (session.SecureSession, error) {
		t.Fatal("establishOperationalCASESession should not be called when discovery fails")
		return nil, nil
	}

	err := finalizeCommissioningOverCASE(context.Background(), &stubDiscoverer{}, validOperationalCredentialsConfig(), validAdministratorConfig(), deviceOperationalIdentity{nodeID: 1}, nil)
	if err == nil {
		t.Fatal("finalizeCommissioningOverCASE(...) error = nil, want non-nil")
	}
	if !strings.Contains(err.Error(), "operational discovery timeout") {
		t.Fatalf("finalizeCommissioningOverCASE(...) error = %q, want discovery timeout", err)
	}
}

// The fail-safe armed again before ConnectNetwork ends at the device's
// MaxCumulativeFailsafeSeconds from the first arming when that is earlier.
func TestArmFailSafeBeforeConnectNetworkCumulativeLimit(t *testing.T) {
	stubNetworkCommissioning(t, 20, nil)
	prevMaxCumulative := maxCumulativeFailsafeSecondsAttribute
	t.Cleanup(func() { maxCumulativeFailsafeSecondsAttribute = prevMaxCumulative })
	maxCumulativeFailsafeSecondsAttribute = func(session.SecureSession, im.EndpointID) (uint16, error) { return 60, nil }

	firstArmedAt := time.Now().Add(-30 * time.Second)
	expiresBy, _, err := armFailSafeBeforeConnectNetwork(nil, firstArmedAt)
	if err != nil {
		t.Fatal(err)
	}
	if want := firstArmedAt.Add(60 * time.Second); !expiresBy.Equal(want) {
		t.Fatalf("expiry = %v, want the cumulative limit %v", expiresBy, want)
	}

	maxCumulativeFailsafeSecondsAttribute = func(session.SecureSession, im.EndpointID) (uint16, error) { return 0, errors.New("unsupported") }
	before := time.Now()
	expiresBy, _, err = armFailSafeBeforeConnectNetwork(nil, firstArmedAt)
	if err != nil {
		t.Fatal(err)
	}
	if expiresBy.Before(before.Add(140*time.Second)) || expiresBy.After(time.Now().Add(140*time.Second)) {
		t.Fatalf("expiry = %v without the limit, want 140s from now", expiresBy)
	}
}

// A device which does not answer ConnectNetwork in its
// ConnectMaxTimeSeconds and the margin is looked for on its network anyway;
// an answer in time, an error included, is taken.
func TestConnectNetworkOrMoveOn(t *testing.T) {
	prevConnect, prevMargin := connectNetworkCommand, connectNetworkAnswerMargin
	t.Cleanup(func() { connectNetworkCommand, connectNetworkAnswerMargin = prevConnect, prevMargin })
	connectNetworkAnswerMargin = 20 * time.Millisecond

	release := make(chan struct{})
	defer close(release)
	connectNetworkCommand = func(session.SecureSession, im.EndpointID, []byte, uint64) error {
		<-release
		return nil
	}
	start := time.Now()
	unanswered, err := connectNetworkOrMoveOn(context.Background(), nil, []byte("home"), 0)
	if err != nil || !unanswered {
		t.Fatalf("connectNetworkOrMoveOn() = %v, %v; want unanswered", unanswered, err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("waited %v for the answer", elapsed)
	}

	refused := errors.New("NetworkConfigResponse: NetworkNotFound")
	connectNetworkCommand = func(session.SecureSession, im.EndpointID, []byte, uint64) error { return refused }
	connectNetworkAnswerMargin = time.Second
	if unanswered, err := connectNetworkOrMoveOn(context.Background(), nil, []byte("home"), 0); unanswered || !errors.Is(err, refused) {
		t.Fatalf("connectNetworkOrMoveOn() = %v, %v; want the refusal", unanswered, err)
	}

	connectNetworkCommand = func(session.SecureSession, im.EndpointID, []byte, uint64) error {
		<-release
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := connectNetworkOrMoveOn(ctx, nil, []byte("home"), 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("connectNetworkOrMoveOn(cancelled) = %v", err)
	}
}

// What a device which did not answer ConnectNetwork keeps of its last
// connection attempt fails the commissioning with the reason when it tells
// of a failure, and lets it go on otherwise.
func TestLastConnectFailure(t *testing.T) {
	prevRead, prevTimeout := readLastConnectResult, lastConnectResultTimeout
	t.Cleanup(func() { readLastConnectResult, lastConnectResultTimeout = prevRead, prevTimeout })
	lastConnectResultTimeout = 50 * time.Millisecond

	reads := map[string]func() (networkcommissioning.LastConnectResult, error){
		"auth failure": func() (networkcommissioning.LastConnectResult, error) {
			return networkcommissioning.LastConnectResult{Status: 7, HasStatus: true, ErrorValue: 15, HasErrorValue: true}, nil
		},
		"success": func() (networkcommissioning.LastConnectResult, error) {
			return networkcommissioning.LastConnectResult{Status: 0, HasStatus: true}, nil
		},
		"null": func() (networkcommissioning.LastConnectResult, error) {
			return networkcommissioning.LastConnectResult{}, nil
		},
		"read error": func() (networkcommissioning.LastConnectResult, error) {
			return networkcommissioning.LastConnectResult{}, errors.New("unsupported")
		},
		"no answer": func() (networkcommissioning.LastConnectResult, error) {
			time.Sleep(time.Second)
			return networkcommissioning.LastConnectResult{}, nil
		},
	}
	for name, read := range reads {
		readLastConnectResult = func(session.SecureSession, im.EndpointID) (networkcommissioning.LastConnectResult, error) {
			return read()
		}
		err := lastConnectFailure(nil)
		if name == "auth failure" {
			if !errors.Is(err, networkcommissioning.ErrConnectNetworkFailed) || !strings.Contains(err.Error(), "AuthFailure") || !strings.Contains(err.Error(), "15") {
				t.Fatalf("%s: %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v, want nil", name, err)
		}
	}
}

// When the device did not answer ConnectNetwork and is not found before the
// fail-safe time runs out, the error says it may not have joined the
// network.
func TestFailSafeExpiryErrorAfterUnansweredConnectNetwork(t *testing.T) {
	cause := errors.New("operational discovery timeout")
	past := time.Now().Add(-time.Second)
	if err := failSafeExpiryError(deviceOperationalIdentity{failSafeExpiresBy: past, connectNetworkUnanswered: true}, cause); !errors.Is(err, cause) || !strings.Contains(err.Error(), "did not answer ConnectNetwork") {
		t.Fatalf("failSafeExpiryError(unanswered) = %v", err)
	}
	if err := failSafeExpiryError(deviceOperationalIdentity{failSafeExpiresBy: past}, cause); strings.Contains(err.Error(), "ConnectNetwork") {
		t.Fatalf("failSafeExpiryError(answered) = %v", err)
	}
	if err := failSafeExpiryError(deviceOperationalIdentity{failSafeExpiresBy: time.Now().Add(time.Minute), connectNetworkUnanswered: true}, cause); !errors.Is(err, cause) {
		t.Fatalf("failSafeExpiryError(in time) = %v", err)
	}
}

// timeoutError is a network timeout, as a UDP read gives.
type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// stubOperationalCASE replaces the discovery and the CASE of the operational
// node for a test.
func stubOperationalCASE(t *testing.T, discover func(context.Context) (mdnspkg.CommissionableNode, error), establish func(context.Context, mdnspkg.CommissionableNode) (session.SecureSession, error)) {
	t.Helper()
	prevDiscoverOperational := operationalNodeDiscoverer
	prevEstablishCASE := establishOperationalCASESession
	t.Cleanup(func() {
		operationalNodeDiscoverer = prevDiscoverOperational
		establishOperationalCASESession = prevEstablishCASE
	})
	operationalNodeDiscoverer = func(ctx context.Context, _ mdnspkg.Discoverer, _ operationalCASEPeer) (mdnspkg.CommissionableNode, error) {
		return discover(ctx)
	}
	establishOperationalCASESession = func(ctx context.Context, node mdnspkg.CommissionableNode, _ operationalCASEPeer, _ config.AdministratorConfig, _ caseprotocol.Transport) (session.SecureSession, error) {
		return establish(ctx, node)
	}
}

// When Sigma1 gets no answer, the node is discovered again and CASE tried
// with what the discovery finds then: a device which has just joined its
// network was seen to advertise an address of another network first.
func TestReachOperationalNodeRetriesAfterTimeout(t *testing.T) {
	stale := &stubOperationalNode{port: 5540, addrs: []net.IP{net.ParseIP("192.168.1.80")}}
	fresh := &stubOperationalNode{port: 5540, addrs: []net.IP{net.ParseIP("192.168.100.62")}}
	discoveries := 0
	var tried []mdnspkg.CommissionableNode
	stubOperationalCASE(t, func(context.Context) (mdnspkg.CommissionableNode, error) {
		discoveries++
		if discoveries == 1 {
			return stale, nil
		}
		return fresh, nil
	}, func(_ context.Context, node mdnspkg.CommissionableNode) (session.SecureSession, error) {
		tried = append(tried, node)
		if node == stale {
			return nil, fmt.Errorf("case: transmit Sigma1 / receive Sigma2: %w", timeoutError{})
		}
		return nil, errors.New("established")
	})

	_, err := reachOperationalNode(context.Background(), &stubDiscoverer{}, operationalCASEPeer{}, nil, nil)
	if err == nil || err.Error() != "established" {
		t.Fatalf("reachOperationalNode() error = %v, want the result of the second CASE", err)
	}
	if discoveries != 2 || len(tried) != 2 || tried[0] != stale || tried[1] != fresh {
		t.Fatalf("discoveries = %d, CASE tried with %v; want 2, the stale node then the fresh one", discoveries, tried)
	}

	// A refusal by the device is not retried.
	discoveries = 0
	refusal := errors.New("case: expected Sigma2, got StatusReport")
	stubOperationalCASE(t, func(context.Context) (mdnspkg.CommissionableNode, error) {
		discoveries++
		return fresh, nil
	}, func(context.Context, mdnspkg.CommissionableNode) (session.SecureSession, error) {
		return nil, refusal
	})
	if _, err := reachOperationalNode(context.Background(), &stubDiscoverer{}, operationalCASEPeer{}, nil, nil); !errors.Is(err, refusal) || discoveries != 1 {
		t.Fatalf("reachOperationalNode() = %v after %d discoveries; want the refusal after 1", err, discoveries)
	}
}

// Discovery and CASE end when the fail-safe of the commissioning expires,
// and the error says that it did.
func TestFinalizeCommissioningOverCASEEndsWithTheFailSafe(t *testing.T) {
	stubOperationalCASE(t, func(ctx context.Context) (mdnspkg.CommissionableNode, error) {
		<-ctx.Done()
		return nil, fmt.Errorf("commissioning: operational discovery timeout: no operational node found")
	}, func(context.Context, mdnspkg.CommissionableNode) (session.SecureSession, error) {
		t.Fatal("CASE established without a node")
		return nil, nil
	})

	identity := deviceOperationalIdentity{nodeID: 1, failSafeExpiresBy: time.Now().Add(50 * time.Millisecond)}
	start := time.Now()
	err := finalizeCommissioningOverCASE(context.Background(), &stubDiscoverer{}, validOperationalCredentialsConfig(), validAdministratorConfig(), identity, nil)
	if err == nil || !strings.Contains(err.Error(), "fail-safe gives ran out") {
		t.Fatalf("finalizeCommissioningOverCASE() error = %v, want the fail-safe expiry", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("finalizeCommissioningOverCASE() took %v, want it to end with the fail-safe", elapsed)
	}
}

func TestCommissionDeviceAttestationVerifiesSignaturesAndParsesCSR(t *testing.T) {
	prevAttestationReq := attestationRequestCommand
	prevCertChainReq := certificateChainRequestCommand
	prevCSRReq := csrRequestCommand
	t.Cleanup(func() {
		attestationRequestCommand = prevAttestationReq
		certificateChainRequestCommand = prevCertChainReq
		csrRequestCommand = prevCSRReq
	})

	fixture := newDeviceAttestationFixture(t)
	stubBasicInformationIDs(t)
	attestationRequestCommand = fixture.attestationRequestCommand
	certificateChainRequestCommand = fixture.certificateChainRequestCommand
	csrRequestCommand = fixture.csrRequestCommand

	result, err := commissionDeviceAttestation(stubSecureSession{}, signatureOnlyVerifier())
	if err != nil {
		t.Fatalf("commissionDeviceAttestation(...) error = %v, want nil", err)
	}
	if !result.dacPubKey.Equal(&fixture.dacKey.PublicKey) {
		t.Error("commissionDeviceAttestation(...) dacPubKey does not match the fixture's DAC key")
	}
	if !result.csr.PublicKey.(*ecdsa.PublicKey).Equal(fixture.deviceCSR.PublicKey.(*ecdsa.PublicKey)) {
		t.Error("commissionDeviceAttestation(...) csr does not match the fixture's device CSR")
	}
}

func TestCommissionDeviceAttestationRejectsTamperedSignature(t *testing.T) {
	prevAttestationReq := attestationRequestCommand
	prevCertChainReq := certificateChainRequestCommand
	prevCSRReq := csrRequestCommand
	t.Cleanup(func() {
		attestationRequestCommand = prevAttestationReq
		certificateChainRequestCommand = prevCertChainReq
		csrRequestCommand = prevCSRReq
	})

	fixture := newDeviceAttestationFixture(t)
	stubBasicInformationIDs(t)
	// Sign the attestation elements with a different (untrusted) key than the
	// one presented as the DAC, simulating a device that isn't the holder of
	// the DAC private key.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixture.attestationSigner = otherKey

	attestationRequestCommand = fixture.attestationRequestCommand
	certificateChainRequestCommand = fixture.certificateChainRequestCommand
	csrRequestCommand = fixture.csrRequestCommand

	if _, err := commissionDeviceAttestation(stubSecureSession{}, signatureOnlyVerifier()); err == nil {
		t.Fatal("commissionDeviceAttestation(...) error = nil, want signature verification failure")
	}
}

func TestCommissionDeviceAttestationRejectsMismatchedNonces(t *testing.T) {
	prevAttestationReq := attestationRequestCommand
	prevCertChainReq := certificateChainRequestCommand
	prevCSRReq := csrRequestCommand
	t.Cleanup(func() {
		attestationRequestCommand = prevAttestationReq
		certificateChainRequestCommand = prevCertChainReq
		csrRequestCommand = prevCSRReq
	})

	tests := []struct {
		name  string
		setup func(*deviceAttestationFixture)
		want  string
	}{
		{
			name: "attestation nonce",
			setup: func(f *deviceAttestationFixture) {
				f.attestationNonce = bytes.Repeat([]byte{0x11}, attestationNonceLength)
			},
			want: "AttestationNonce",
		},
		{
			name:  "CSR nonce",
			setup: func(f *deviceAttestationFixture) { f.csrNonce = bytes.Repeat([]byte{0x22}, csrNonceLength) },
			want:  "CSRNonce",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newDeviceAttestationFixture(t)
			stubBasicInformationIDs(t)
			tt.setup(fixture)
			attestationRequestCommand = fixture.attestationRequestCommand
			certificateChainRequestCommand = fixture.certificateChainRequestCommand
			csrRequestCommand = fixture.csrRequestCommand

			_, err := commissionDeviceAttestation(stubSecureSession{}, signatureOnlyVerifier())
			if err == nil {
				t.Fatal("commissionDeviceAttestation(...) error = nil, want a nonce mismatch")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("commissionDeviceAttestation(...) error = %q, want it to mention %s", err, tt.want)
			}
		})
	}
}

type stubDiscoverer struct{}

func (*stubDiscoverer) Search(context.Context, mdnspkg.Query) ([]mdnspkg.CommissionableNode, error) {
	return nil, nil
}

// capturingDiscoverer lets a test inspect exactly what ctx/query
// discoverOperationalNode passes to mdns.Discoverer.Search.
type capturingDiscoverer struct {
	searchFunc func(context.Context, mdnspkg.Query) ([]mdnspkg.CommissionableNode, error)
}

func (d *capturingDiscoverer) Search(ctx context.Context, q mdnspkg.Query) ([]mdnspkg.CommissionableNode, error) {
	return d.searchFunc(ctx, q)
}

func (*capturingDiscoverer) Start() error { return nil }
func (*capturingDiscoverer) Stop() error  { return nil }

func (*stubDiscoverer) Start() error { return nil }
func (*stubDiscoverer) Stop() error  { return nil }

// stubSecureSession is a minimal session.SecureSession for tests that only
// need a working SessionKeys().AttestationChallenge(); Transmit/Receive are
// never expected to be called because all cluster-command network I/O is
// routed through this package's swappable function vars in tests.
type stubSecureSession struct{}

func (stubSecureSession) Transmit([]byte) error {
	return fmt.Errorf("stubSecureSession: Transmit unexpectedly called")
}
func (stubSecureSession) Receive() ([]byte, error) {
	return nil, fmt.Errorf("stubSecureSession: Receive unexpectedly called")
}
func (stubSecureSession) Transport() session.Transport     { return nil }
func (stubSecureSession) SessionKeys() session.SessionKeys { return stubSessionKeys{} }

type stubSessionKeys struct{}

func (stubSessionKeys) I2RKey() []byte                        { return nil }
func (stubSessionKeys) R2IKey() []byte                        { return nil }
func (stubSessionKeys) InitiatorSessionID() session.SessionID { return 0 }
func (stubSessionKeys) ResponderSessionID() session.SessionID { return 0 }
func (stubSessionKeys) LocalNodeID() session.NodeID           { return 0 }
func (stubSessionKeys) PeerNodeID() session.NodeID            { return 0 }
func (stubSessionKeys) AttestationChallenge() []byte          { return bytes.Repeat([]byte{0x5A}, 16) }

// deviceAttestationFixture provides fake but cryptographically valid
// AttestationRequest/CertificateChainRequest/CSRRequest responses, signed by
// a locally generated "DAC" key, for exercising commissionDeviceAttestation's
// real verification logic without a real device or wire transport. Like a
// device, it echoes the nonce of each request unless a test overrides it.
type deviceAttestationFixture struct {
	t         *testing.T
	dacKey    *ecdsa.PrivateKey
	dacDER    []byte
	deviceCSR *x509.CertificateRequest
	challenge []byte

	// attestationSigner signs the AttestationResponse; the DAC key unless a
	// test replaces it.
	attestationSigner *ecdsa.PrivateKey
	// attestationNonce and csrNonce, when set, replace the nonces the
	// fixture echoes.
	attestationNonce []byte
	csrNonce         []byte
}

func newDeviceAttestationFixture(t *testing.T) *deviceAttestationFixture {
	t.Helper()
	dacKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dacTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test DAC"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	dacDER, err := x509.CreateCertificate(rand.Reader, dacTmpl, dacTmpl, &dacKey.PublicKey, dacKey)
	if err != nil {
		t.Fatal(err)
	}

	return &deviceAttestationFixture{
		t:                 t,
		dacKey:            dacKey,
		dacDER:            dacDER,
		deviceCSR:         generateTestCSR(t),
		challenge:         bytes.Repeat([]byte{0x5A}, 16), // matches stubSessionKeys.AttestationChallenge
		attestationSigner: dacKey,
		attestationNonce:  nil,
		csrNonce:          nil,
	}
}

func (f *deviceAttestationFixture) attestationRequestCommand(_ session.SecureSession, _ im.EndpointID, nonce []byte) ([]byte, []byte, error) {
	if f.attestationNonce != nil {
		nonce = f.attestationNonce
	}
	elements := encodeAttestationElementsTLV(f.t, []byte{0x01, 0x02}, nonce, 1000)
	sig := signRaw(f.t, f.attestationSigner, append(append([]byte{}, elements...), f.challenge...))
	return elements, sig, nil
}

func (f *deviceAttestationFixture) certificateChainRequestCommand(_ session.SecureSession, _ im.EndpointID, certType uint8) ([]byte, error) {
	if certType == certificateTypePAI {
		return f.dacDER, nil // reuse the DAC cert as a stand-in PAI; not validated.
	}
	return f.dacDER, nil
}

func (f *deviceAttestationFixture) csrRequestCommand(_ session.SecureSession, _ im.EndpointID, nonce []byte) ([]byte, []byte, error) {
	if f.csrNonce != nil {
		nonce = f.csrNonce
	}
	elements := encodeNOCSRElementsTLV(f.t, f.deviceCSR.Raw, nonce)
	sig := signRaw(f.t, f.dacKey, append(append([]byte{}, elements...), f.challenge...))
	return elements, sig, nil
}

func encodeAttestationElementsTLV(t *testing.T, cd, nonce []byte, timestamp uint32) []byte {
	t.Helper()
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag())
	if err := enc.PutOctet(tlv.NewContextTag(1), cd); err != nil {
		t.Fatal(err)
	}
	if err := enc.PutOctet(tlv.NewContextTag(2), nonce); err != nil {
		t.Fatal(err)
	}
	enc.PutUnsigned4(tlv.NewContextTag(3), timestamp)
	if err := enc.EndContainer(); err != nil {
		t.Fatal(err)
	}
	return enc.Bytes()
}

func encodeNOCSRElementsTLV(t *testing.T, csrDER, csrNonce []byte) []byte {
	t.Helper()
	enc := tlv.NewEncoder()
	enc.BeginStructure(tlv.NewAnonymousTag())
	if err := enc.PutOctet(tlv.NewContextTag(1), csrDER); err != nil {
		t.Fatal(err)
	}
	if err := enc.PutOctet(tlv.NewContextTag(2), csrNonce); err != nil {
		t.Fatal(err)
	}
	if err := enc.EndContainer(); err != nil {
		t.Fatal(err)
	}
	return enc.Bytes()
}

func signRaw(t *testing.T, key *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	sig, err := mcrypto.CryptoSign(mcrypto.NewPrivateKey(key), msg)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 64)
	copy(out[32-len(sig.R()):32], sig.R())
	copy(out[64-len(sig.S()):64], sig.S())
	return out
}

func generateTestCSR(t *testing.T) *x509.CertificateRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func validOperationalCredentialsConfig() config.OperationalCredentialsConfig {
	return config.NewOperationalCredentialConfig(
		config.WithIPK([]byte("0123456789abcdef")),
		config.WithCASEAdminNodeID(1),
		config.WithAdminVendorID(1),
	)
}

func validAdministratorConfig() config.AdministratorConfig {
	rootDER, rootPEM, rootKeyPEM, adminNOCDER, adminKeyDER := testAdministratorMaterials()
	_ = rootDER
	return config.NewAdministratorConfig(
		config.WithAdministratorNodeID(1),
		config.WithAdministratorFabricID(2),
		config.WithAdministratorRootCertificate(rootPEM),
		config.WithAdministratorRootPrivateKey(rootKeyPEM),
		config.WithAdministratorNOC(adminNOCDER),
		config.WithAdministratorPrivateKey(adminKeyDER),
	)
}

// Returns (rootDER, rootPEM, rootKeyPEM, adminNOCDER, adminKeyDER).
func testAdministratorMaterials() ([]byte, []byte, []byte, []byte, []byte) {
	rootDER, rootTmpl, rootKey := testRootMaterials()
	adminKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	adminTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(22),
		Subject: pkix.Name{
			CommonName: "Administrator",
			ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 37244, 1, 1}, Value: "0000000000000001"},
				{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 37244, 1, 5}, Value: "0000000000000002"},
			},
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	adminNOCDER, _ := x509.CreateCertificate(rand.Reader, adminTmpl, rootTmpl, &adminKey.PublicKey, rootKey)
	adminKeyDER, _ := x509.MarshalPKCS8PrivateKey(adminKey)
	rootKeyDER, _ := x509.MarshalECPrivateKey(rootKey)
	rootKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: rootKeyDER})
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	return rootDER, rootPEM, rootKeyPEM, adminNOCDER, adminKeyDER
}

func testRootMaterials() ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)
	return rootDER, rootCert, rootKey
}

// signatureOnlyVerifier verifies the fixture's self-signed DAC, which no PAA
// issued, as AttestationNone does: the DAC signature and the nonce only.
func signatureOnlyVerifier() credentials.AttestationVerifier {
	return credentials.NewAttestationVerifier(credentials.AttestationNone, nil)
}

// stubBasicInformationIDs answers the Basic Information read of device
// attestation without a device.
func stubBasicInformationIDs(t *testing.T) {
	t.Helper()
	prev := readBasicInformationIDs
	t.Cleanup(func() { readBasicInformationIDs = prev })
	readBasicInformationIDs = func(session.SecureSession) (uint16, uint16, error) {
		return 0xFFF1, 0x8000, nil
	}
}

// stubNetworkCommissioning replaces the commands of network commissioning
// with stubs which record their order, and the fail-safe expiry armed.
func stubNetworkCommissioning(t *testing.T, connectMax uint8, connectMaxErr error) (*[]string, *[]uint16) {
	t.Helper()
	prevAdd, prevArm, prevMax, prevConnect := addOrUpdateWiFiNetworkCommand, armFailSafeCommand, connectMaxTimeSecondsAttribute, connectNetworkCommand
	t.Cleanup(func() {
		addOrUpdateWiFiNetworkCommand, armFailSafeCommand, connectMaxTimeSecondsAttribute, connectNetworkCommand = prevAdd, prevArm, prevMax, prevConnect
	})
	var calls []string
	var expiries []uint16
	addOrUpdateWiFiNetworkCommand = func(session.SecureSession, im.EndpointID, []byte, []byte, uint64) error {
		calls = append(calls, "AddOrUpdateWiFiNetwork")
		return nil
	}
	armFailSafeCommand = func(_ session.SecureSession, _ im.EndpointID, expiry uint16, _ uint64) error {
		calls = append(calls, "ArmFailSafe")
		expiries = append(expiries, expiry)
		return nil
	}
	connectMaxTimeSecondsAttribute = func(session.SecureSession, im.EndpointID) (uint8, error) {
		calls = append(calls, "ConnectMaxTimeSeconds")
		return connectMax, connectMaxErr
	}
	connectNetworkCommand = func(session.SecureSession, im.EndpointID, []byte, uint64) error {
		calls = append(calls, "ConnectNetwork")
		return nil
	}
	return &calls, &expiries
}

func testWiFiConfig() config.WiFiNetworkConfig {
	return config.NewWiFiNetworkConfig(config.WithSSID([]byte("home")), config.WithCredentials([]byte("correct horse")))
}

// The fail-safe, armed before attestation, is armed again just before
// ConnectNetwork, for the device's ConnectMaxTimeSeconds and the operational
// discovery and CASE which follow. 11.10.7.2, 11.8.6.4.
func TestCommissionNetworkArmsTheFailSafeBeforeConnectNetwork(t *testing.T) {
	calls, expiries := stubNetworkCommissioning(t, 40, nil)
	if err := commissionNetwork(nil, testWiFiConfig(), true); err != nil {
		t.Fatalf("commissionNetwork() error = %v", err)
	}
	want := []string{"AddOrUpdateWiFiNetwork", "ConnectMaxTimeSeconds", "ArmFailSafe", "ConnectNetwork"}
	if strings.Join(*calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls = %v, want %v", *calls, want)
	}
	if len(*expiries) != 1 || (*expiries)[0] != 40+afterNetworkFailSafeSeconds {
		t.Errorf("fail-safe expiry = %v, want %d", *expiries, 40+afterNetworkFailSafeSeconds)
	}
}

// A device which does not tell its ConnectMaxTimeSeconds is given the
// default.
func TestCommissionNetworkWithoutConnectMaxTimeSeconds(t *testing.T) {
	_, expiries := stubNetworkCommissioning(t, 0, errors.New("unsupported attribute"))
	if err := commissionNetwork(nil, testWiFiConfig(), true); err != nil {
		t.Fatalf("commissionNetwork() error = %v", err)
	}
	if len(*expiries) != 1 || (*expiries)[0] != uint16(defaultConnectMaxTimeSeconds)+afterNetworkFailSafeSeconds {
		t.Errorf("fail-safe expiry = %v", *expiries)
	}
}

// A fail-safe which cannot be armed again stops before ConnectNetwork.
func TestCommissionNetworkStopsWhenTheFailSafeIsNotArmed(t *testing.T) {
	calls, _ := stubNetworkCommissioning(t, 40, nil)
	armFailSafeCommand = func(session.SecureSession, im.EndpointID, uint16, uint64) error {
		*calls = append(*calls, "ArmFailSafe")
		return errors.New("BusyWithOtherAdmin")
	}
	err := commissionNetwork(nil, testWiFiConfig(), true)
	if err == nil || !strings.Contains(err.Error(), "ArmFailSafe before ConnectNetwork") {
		t.Fatalf("commissionNetwork() error = %v", err)
	}
	for _, c := range *calls {
		if c == "ConnectNetwork" {
			t.Fatal("ConnectNetwork was sent without the fail-safe")
		}
	}
}
