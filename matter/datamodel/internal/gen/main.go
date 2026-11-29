// Copyright (C) 2026 The go-matter Authors. Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/datamodel/internal/zap"
)

const licenseFile = "LICENSE"

const sourceSHA = "3bcdd56ba54fb88b2afb4bfef575014671df7aa7"

// The audited scope is fixed; changing it requires a source/license review.
var auditedInputs = [...]string{
	"zcl.json", licenseFile,
	"access-control-cluster.xml",
	"access-control-definitions.xml",
	"account-login-cluster.xml",
	"actions-cluster.xml",
	"administrator-commissioning-cluster.xml",
	"air-quality-cluster.xml",
	"ambient-context-sensing-cluster.xml",
	"ambient-sensing-union-cluster.xml",
	"application-basic-cluster.xml",
	"application-launcher-cluster.xml",
	"audio-control-cluster.xml",
	"audio-output-cluster.xml",
	"av-analysis-cluster.xml",
	"ballast-configuration-cluster.xml",
	"basic-information-cluster.xml",
	"binding-cluster.xml",
	"boolean-state-cluster.xml",
	"boolean-state-configuration-cluster.xml",
	"bridged-device-basic-information-cluster.xml",
	"camera-av-settings-user-level-management-cluster.xml",
	"camera-av-stream-management-cluster.xml",
	"channel-cluster.xml",
	"chime-cluster.xml",
	"chip-types.xml",
	"closure-control-cluster.xml",
	"closure-dimension-cluster.xml",
	"color-control-cluster.xml",
	"commissioner-control-cluster.xml",
	"commissioning-proxy-cluster.xml",
	"commodity-metering-cluster.xml",
	"commodity-price-cluster.xml",
	"commodity-tariff-cluster.xml",
	"concentration-measurement-cluster.xml",
	"content-app-observer-cluster.xml",
	"content-control-cluster.xml",
	"content-launch-cluster.xml",
	"descriptor-cluster.xml",
	"device-energy-management-cluster.xml",
	"device-energy-management-mode-cluster.xml",
	"diagnostic-logs-cluster.xml",
	"dishwasher-alarm-cluster.xml",
	"dishwasher-mode-cluster.xml",
	"door-lock-cluster.xml",
	"dynamic-lighting-cluster.xml",
	"ecosystem-information-cluster.xml",
	"electrical-alarm-cluster.xml",
	"electrical-distribution-cluster.xml",
	"electrical-energy-measurement-cluster.xml",
	"electrical-grid-conditions-cluster.xml",
	"electrical-power-measurement-cluster.xml",
	"electrical-protection-alarm-cluster.xml",
	"energy-evse-cluster.xml",
	"energy-evse-mode-cluster.xml",
	"energy-preference-cluster.xml",
	"ethernet-network-diagnostics-cluster.xml",
	"fan-control-cluster.xml",
	"fault-injection-cluster.xml",
	"fixed-label-cluster.xml",
	"flow-measurement-cluster.xml",
	"general-commissioning-cluster.xml",
	"general-diagnostics-cluster.xml",
	"global-attributes.xml",
	"global-bitmaps.xml",
	"global-enums.xml",
	"global-structs.xml",
	"group-key-mgmt-cluster.xml",
	"groupcast-cluster.xml",
	"groups-cluster.xml",
	"humidistat-cluster.xml",
	"icd-management-cluster.xml",
	"identify-cluster.xml",
	"illuminance-measurement-cluster.xml",
	"joint-fabric-administrator-cluster.xml",
	"joint-fabric-datastore-cluster.xml",
	"keypad-input-cluster.xml",
	"laundry-dryer-controls-cluster.xml",
	"laundry-washer-mode-cluster.xml",
	"level-control-cluster.xml",
	"localization-configuration-cluster.xml",
	"low-power-cluster.xml",
	"matter-devices.xml",
	"measurement-and-sensing.xml",
	"media-file-management-cluster.xml",
	"media-input-cluster.xml",
	"media-playback-cluster.xml",
	"messages-cluster.xml",
	"meter-identification-cluster.xml",
	"microwave-oven-control-cluster.xml",
	"microwave-oven-mode-cluster.xml",
	"mode-base-cluster.xml",
	"mode-select-cluster.xml",
	"network-commissioning-cluster.xml",
	"network-identity-management-cluster.xml",
	"occupancy-sensing-cluster.xml",
	"onoff-cluster.xml",
	"operational-credentials-cluster.xml",
	"operational-state-cluster.xml",
	"operational-state-oven-cluster.xml",
	"operational-state-rvc-cluster.xml",
	"ota-provider-cluster.xml",
	"ota-requestor-cluster.xml",
	"oven-mode-cluster.xml",
	"power-source-cluster.xml",
	"power-source-configuration-cluster.xml",
	"power-topology-cluster.xml",
	"pressure-measurement-cluster.xml",
	"proximity-ranging-cluster.xml",
	"proxy-configuration-cluster.xml",
	"proxy-discovery-cluster.xml",
	"proxy-valid-cluster.xml",
	"pump-configuration-and-control-cluster.xml",
	"push-av-stream-transport-cluster.xml",
	"pwm-cluster.xml",
	"refrigerator-alarm.xml",
	"refrigerator-and-temperature-controlled-cabinet-mode-cluster.xml",
	"relative-humidity-measurement-cluster.xml",
	"resource-monitoring-cluster.xml",
	"rvc-clean-mode-cluster.xml",
	"rvc-run-mode-cluster.xml",
	"sample-mei-cluster.xml",
	"scene.xml",
	"semantic-tag-namespace-enums.xml",
	"service-area-cluster.xml",
	"smoke-co-alarm-cluster.xml",
	"software-diagnostics-cluster.xml",
	"soil-measurement-cluster.xml",
	"switch-cluster.xml",
	"target-navigator-cluster.xml",
	"temperature-control-cluster.xml",
	"temperature-controlled-cabinet-topology-cluster.xml",
	"temperature-measurement-cluster.xml",
	"test-cluster.xml",
	"test-hidden-manufacturer-specific-cluster.xml",
	"thermostat-cluster.xml",
	"thermostat-user-interface-configuration-cluster.xml",
	"thread-border-router-management-cluster.xml",
	"thread-network-diagnostics-cluster.xml",
	"thread-network-directory-cluster.xml",
	"time-format-localization-cluster.xml",
	"time-synchronization-cluster.xml",
	"tls-certificate-management-cluster.xml",
	"tls-client-management-cluster.xml",
	"unit-localization-cluster.xml",
	"user-label-cluster.xml",
	"valve-configuration-and-control-cluster.xml",
	"wake-on-lan-cluster.xml",
	"washer-controls-cluster.xml",
	"water-heater-management-cluster.xml",
	"water-heater-mode-cluster.xml",
	"webrtc-provider-cluster.xml",
	"webrtc-requestor-cluster.xml",
	"wifi-network-diagnostics-cluster.xml",
	"wifi-network-management-cluster.xml",
	"window-covering.xml",
	"zone-management-cluster.xml",
}

func validateInputSet(p datamodel.Provenance) error {
	if len(p.Inputs) != len(auditedInputs) {
		return errors.New("incomplete audited input set")
	}
	expected := make(map[string]bool, len(auditedInputs))
	for _, file := range auditedInputs {
		expected[file] = true
	}
	for _, source := range p.Inputs {
		if !expected[source.File] {
			return errors.New("unexpected or duplicate audited input")
		}
		delete(expected, source.File)
	}
	return nil
}

func main() {
	input := flag.String("input", "internal/upstream", "audited offline input directory")
	output := flag.String("output", "catalog.json", "generated catalog")
	flag.Parse()
	if err := run(*input, *output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(input, output string) error {
	data, err := os.ReadFile(filepath.Join(input, "manifest.json"))
	if err != nil {
		return err
	}
	var p datamodel.Provenance
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	if p.SourceSHA != sourceSHA || p.SDKTag != "v1.6.1.0" || p.GeneratorVersion != "1" {
		return errors.New("unsupported provenance; audit source and generator version before changing")
	}
	if err := validateInputSet(p); err != nil {
		return err
	}
	zclData, err := os.ReadFile(filepath.Join(input, "zcl.json"))
	if err != nil {
		return err
	}
	var zcl struct {
		XMLFile []string `json:"xmlFile"`
	}
	if err := json.Unmarshal(zclData, &zcl); err != nil {
		return err
	}
	catalog := datamodel.Catalog{SchemaVersion: datamodel.SchemaVersion, Provenance: p}
	for _, source := range p.Inputs {
		if filepath.Base(source.File) != source.File || source.License != "Apache-2.0" {
			return errors.New("unsupported input/license")
		}
		expected := "src/app/zap-templates/zcl/data-model/chip/" + source.File
		switch source.File {
		case licenseFile:
			expected = licenseFile
		case "zcl.json":
			expected = "src/app/zap-templates/zcl/zcl.json"
		}
		if source.Path != expected {
			return errors.New("input outside audited SDK ZAP tree")
		}
		data, err := os.ReadFile(filepath.Join(input, source.File))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != source.SHA256 {
			return fmt.Errorf("input checksum mismatch: %s", source.File)
		}
		if !strings.HasSuffix(source.File, ".xml") {
			continue
		}
		listed := false
		for _, name := range zcl.XMLFile {
			if name == source.File {
				listed = true
			}
		}
		if !listed {
			return errors.New("XML is absent from SDK manifest")
		}
		if !bytes.Contains(data, []byte("Licensed under the Apache License, Version 2.0")) {
			return errors.New("individual XML Apache notice missing")
		}
		root, err := zap.Parse(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("%s: %w", source.File, err)
		}
		if err := zap.AddDocument(&catalog, source.File, root); err != nil {
			return fmt.Errorf("%s: %w", source.File, err)
		}
	}
	if err := zap.Validate(&catalog); err != nil {
		return err
	}
	data, err = json.MarshalIndent(catalog, "", "  ")
	if err != nil {
		return err
	}
	// Public metadata contains no credential material.
	return os.WriteFile(output, append(data, '\n'), 0644) //nolint:gosec
}
