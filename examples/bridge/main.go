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

// bridge is a Matter Bridge built with go-matter: an Aggregator (device
// type 0x000E) on endpoint 1 with bridged devices under it, as a bridge to
// another protocol shows that protocol's devices (Matter Core 9.12). Here
// they are simulated: On/Off Lights and a Temperature Sensor whose
// reading drifts.
//
// It attests with the public test credentials of the Matter SDK, so a
// commissioner accepts it only in development mode:
//
//	bridge -passcode 20202021 -discriminator 3840 -lights 2
//	chip-tool pairing onnetwork-long 1 20202021 3840
//	chip-tool descriptor read parts-list 1 1
//	chip-tool onoff toggle 1 2
//	chip-tool bridgeddevicebasicinformation read node-label 1 2
//	chip-tool temperaturemeasurement subscribe measured-value 1 10 1 4
package main

import (
	"context"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/credentials/testcreds"
	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/device/cluster"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/store"
	"github.com/cybergarage/go-matter/matter/types"
)

// aggregatorEndpoint is the endpoint of the Aggregator; the bridged
// devices follow it.
const aggregatorEndpoint = 1

// temperatureMeasurement is the Temperature Measurement cluster (2.3).
const temperatureMeasurement im.ClusterID = 0x0402

func main() {
	passcode := flag.Uint("passcode", 20202021, "setup passcode")
	discriminator := flag.Uint("discriminator", 3840, "12-bit discriminator")
	address := flag.String("address", device.DefaultAddress, "UDP address to listen on")
	storeDir := flag.String("store", "", "directory keeping the fabrics and values across restarts (in memory if empty)")
	lights := flag.Int("lights", 2, "number of bridged On/Off Lights")
	interval := flag.Duration("interval", 10*time.Second, "interval of the temperature readings")
	debug := flag.Bool("debug", false, "log debug messages")
	flag.Parse()

	if *debug {
		log.EnableStdoutDebug(true)
	}
	if err := run(*passcode, *discriminator, *address, *storeDir, *lights, *interval); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(passcode, discriminator uint, address, storeDir string, lights int, interval time.Duration) error {
	if device.MaxDiscriminator < discriminator {
		return fmt.Errorf("discriminator %d exceeds 12 bits", discriminator)
	}
	if lights < 0 || 100 < lights {
		return fmt.Errorf("lights %d is not between 0 and 100", lights)
	}
	attestation, err := testcreds.AttestationProvider()
	if err != nil {
		return err
	}
	deviceStore := store.NewMemDeviceStore()
	if storeDir != "" {
		kv, err := store.NewFileKVStore(storeDir)
		if err != nil {
			return err
		}
		deviceStore = store.NewDeviceStore(kv)
	}

	dev, err := device.New(
		device.WithPasscode(types.Passcode(passcode)),
		device.WithDiscriminator(uint16(discriminator)),
		device.WithAddress(address),
		device.WithVendorID(testcreds.VendorID),
		device.WithProductID(testcreds.ProductID),
		device.WithDeviceType(device.AggregatorDeviceType.ID),
		device.WithDeviceName("go-matter Bridge"),
		device.WithDeviceStore(deviceStore),
		device.WithAttestationProvider(attestation),
	)
	if err != nil {
		return err
	}

	// 9.12.4. The Aggregator lists the bridged devices in its PartsList.
	agg, err := dev.AddAggregator(aggregatorEndpoint)
	if err != nil {
		return err
	}
	var bridged []*device.BridgedNode
	id := im.EndpointID(aggregatorEndpoint)
	for i := 1; i <= lights; i++ {
		id++
		light, err := addLight(agg, id, i)
		if err != nil {
			return err
		}
		bridged = append(bridged, light)
	}
	id++
	sensor, sensorNode, err := addTemperatureSensor(dev, agg, id)
	if err != nil {
		return err
	}
	bridged = append(bridged, sensorNode)
	// What a device type needs and is missing, if anything.
	for _, node := range bridged {
		problems, err := node.Problems()
		if err != nil {
			return err
		}
		for _, p := range problems {
			fmt.Fprintf(os.Stderr, "warning: endpoint %d: %v\n", node.ID(), p)
		}
	}

	if err := dev.Start(); err != nil {
		return err
	}
	svc := dev.CommissionableService()
	fmt.Printf("Bridge listening on port %d, discriminator %d, passcode %d: %d lights on endpoints %d-%d, a temperature sensor on endpoint %d\n",
		svc.Port, discriminator, passcode, lights, aggregatorEndpoint+1, aggregatorEndpoint+lights, id)
	if dev.IsCommissioningWindowOpen() {
		fmt.Printf("commission it with: chip-tool pairing onnetwork-long <node-id> %d %d\n", passcode, discriminator)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	drift(ctx, sensor, interval)
	return dev.Stop()
}

// addLight adds a bridged On/Off Light: a Bridged Node which is also the
// light (9.12.5.1, a bridged device of one endpoint).
func addLight(agg *device.Endpoint, id im.EndpointID, n int) (*device.BridgedNode, error) {
	label := fmt.Sprintf("Light %d", n)
	node, err := agg.AddBridgedNode(id, device.BridgedDeviceInfo{
		UniqueID:    fmt.Sprintf("go-matter-bridge-light-%d", n),
		NodeLabel:   label,
		VendorName:  "go-matter",
		ProductName: "Simulated Light",
	}, device.OnOffLightDeviceType)
	if err != nil {
		return nil, err
	}
	light := cluster.NewOnOff(cluster.WithOnOffHandler(func(on bool) {
		if on {
			fmt.Printf("%s: ON\n", label)
		} else {
			fmt.Printf("%s: OFF\n", label)
		}
	}))
	if err := light.Register(node.Endpoint); err != nil {
		return nil, err
	}
	identify := cluster.NewIdentify(cluster.IdentifyTypeLightOutput, cluster.WithIdentifyHandler(func(identifying bool) {
		fmt.Printf("%s: identify %v\n", label, identifying)
	}))
	if err := identify.Register(node.Endpoint); err != nil {
		return nil, err
	}
	scenes := cluster.NewScenes()
	scenes.AddSceneHandler(cluster.OnOffClusterID, light)
	if err := scenes.Register(node.Endpoint); err != nil {
		return nil, err
	}
	if err := cluster.NewGroups(cluster.WithGroupsIdentify(identify), cluster.WithGroupsRemovedHandler(scenes.RemoveGroups)).Register(node.Endpoint); err != nil {
		return nil, err
	}
	return node, nil
}

// addTemperatureSensor adds a bridged Temperature Sensor, built from its
// device type, and returns its Temperature Measurement cluster.
func addTemperatureSensor(dev *device.Device, agg *device.Endpoint, id im.EndpointID) (*device.Cluster, *device.BridgedNode, error) {
	sensorType, err := dev.DeviceTypeByName("Temperature Sensor")
	if err != nil {
		return nil, nil, err
	}
	node, err := agg.AddBridgedNode(id, device.BridgedDeviceInfo{
		UniqueID:    "go-matter-bridge-temperature",
		NodeLabel:   "Temperature",
		VendorName:  "go-matter",
		ProductName: "Simulated Temperature Sensor",
	}, sensorType)
	if err != nil {
		return nil, nil, err
	}
	identify := cluster.NewIdentify(cluster.IdentifyTypeNone, cluster.WithIdentifyHandler(func(identifying bool) {
		fmt.Printf("Temperature: identify %v\n", identifying)
	}))
	if err := identify.Register(node.Endpoint); err != nil {
		return nil, nil, err
	}
	if err := node.Complete(); err != nil {
		return nil, nil, err
	}
	c, ok := node.ClusterByID(temperatureMeasurement)
	if !ok {
		return nil, nil, fmt.Errorf("the temperature sensor has no Temperature Measurement")
	}
	// 2.3.5. In 0.01 °C, between -273.15 °C and 327.67 °C.
	if err := c.Set("MinMeasuredValue", -1000); err != nil {
		return nil, nil, err
	}
	if err := c.Set("MaxMeasuredValue", 5000); err != nil {
		return nil, nil, err
	}
	if err := c.Set("MeasuredValue", 2150); err != nil {
		return nil, nil, err
	}
	return c, node, nil
}

// drift moves the temperature by up to 0.25 °C at every interval until
// ctx is done; the subscribers get a report of each reading.
func drift(ctx context.Context, c *device.Cluster, interval time.Duration) {
	value := 2150
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		value += rand.IntN(51) - 25 // #nosec G404 -- a simulated reading
		value = max(1500, min(value, 3000))
		if err := c.Set("MeasuredValue", value); err != nil {
			fmt.Fprintf(os.Stderr, "temperature: %v\n", err)
			continue
		}
		fmt.Printf("temperature: %.2f °C\n", float64(value)/100)
	}
}
