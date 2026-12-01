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
//	chip-tool onoff toggle 1 3
//	chip-tool bridgeddevicebasicinformation read node-label 1 3
//	chip-tool temperaturemeasurement subscribe measured-value 1 10 1 2
//
// The bridged devices get a UniqueID each, made at the first start and
// kept with -store.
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

// The endpoints of the Aggregator, the temperature sensor and the lights.
const (
	aggregatorEndpoint im.EndpointID = 1
	sensorEndpoint     im.EndpointID = 2
	firstLightEndpoint im.EndpointID = 3
	maxLights                        = 100
)

// temperatureMeasurement is the Temperature Measurement cluster (2.3).
const temperatureMeasurement im.ClusterID = 0x0402

// config is what the flags set.
type config struct {
	passcode      uint
	discriminator uint
	address       string
	storeDir      string
	lights        int
	interval      time.Duration
}

func main() {
	var cfg config
	flag.UintVar(&cfg.passcode, "passcode", 20202021, "setup passcode")
	flag.UintVar(&cfg.discriminator, "discriminator", 3840, "12-bit discriminator")
	flag.StringVar(&cfg.address, "address", device.DefaultAddress, "UDP address to listen on")
	flag.StringVar(&cfg.storeDir, "store", "", "directory keeping the fabrics and values across restarts (in memory if empty)")
	flag.IntVar(&cfg.lights, "lights", 2, "number of bridged On/Off Lights")
	flag.DurationVar(&cfg.interval, "interval", 10*time.Second, "interval of the temperature readings")
	debug := flag.Bool("debug", false, "log debug messages")
	flag.Parse()

	if *debug {
		log.EnableStdoutDebug(true)
	}
	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func (cfg config) check() error {
	switch {
	case device.MaxDiscriminator < cfg.discriminator:
		return fmt.Errorf("discriminator %d exceeds 12 bits", cfg.discriminator)
	case cfg.lights < 0 || maxLights < cfg.lights:
		return fmt.Errorf("lights %d is not between 0 and %d", cfg.lights, maxLights)
	case cfg.interval <= 0:
		return fmt.Errorf("interval %v is not positive", cfg.interval)
	}
	return nil
}

// newDevice returns the bridge's node, which keeps its state in
// cfg.storeDir if given.
func newDevice(cfg config) (*device.Device, error) {
	attestation, err := testcreds.AttestationProvider()
	if err != nil {
		return nil, err
	}
	opts := []device.Option{
		device.WithPasscode(types.Passcode(cfg.passcode)),
		device.WithDiscriminator(uint16(cfg.discriminator)),
		device.WithAddress(cfg.address),
		device.WithVendorID(testcreds.VendorID),
		device.WithProductID(testcreds.ProductID),
		device.WithDeviceType(device.AggregatorDeviceType.ID),
		device.WithDeviceName("go-matter Bridge"),
		device.WithAttestationProvider(attestation),
	}
	if cfg.storeDir != "" {
		kv, err := store.NewFileKVStore(cfg.storeDir)
		if err != nil {
			return nil, err
		}
		opts = append(opts, device.WithDeviceStore(store.NewDeviceStore(kv)))
	}
	return device.New(opts...)
}

func run(cfg config) error {
	if err := cfg.check(); err != nil {
		return err
	}
	dev, err := newDevice(cfg)
	if err != nil {
		return err
	}

	// 9.12.4. The Aggregator lists the bridged devices in its PartsList.
	// Each keeps its endpoint whatever the number of lights, as a bridge
	// does not give a device's endpoint to another.
	agg, err := dev.AddAggregator(aggregatorEndpoint)
	if err != nil {
		return err
	}
	sensor, sensorNode, err := addTemperatureSensor(dev, agg, sensorEndpoint)
	if err != nil {
		return err
	}
	bridged := []*device.BridgedNode{sensorNode}
	for i := 1; i <= cfg.lights; i++ {
		light, err := addLight(agg, firstLightEndpoint+im.EndpointID(i-1), i)
		if err != nil {
			return err
		}
		bridged = append(bridged, light)
	}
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
	fmt.Printf("Bridge listening on port %d: a temperature sensor on endpoint %d, %d lights from endpoint %d\n",
		dev.CommissionableService().Port, sensorEndpoint, cfg.lights, firstLightEndpoint)
	if dev.IsCommissioningWindowOpen() {
		fmt.Printf("commission it with: chip-tool pairing onnetwork-long <node-id> %d %d\n", cfg.passcode, cfg.discriminator)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	drift(ctx, sensor, cfg.interval)
	return dev.Stop()
}

// addLight adds a bridged On/Off Light: a Bridged Node which is also the
// light (9.12.5.1, a bridged device of one endpoint).
func addLight(agg *device.Endpoint, id im.EndpointID, n int) (*device.BridgedNode, error) {
	label := fmt.Sprintf("Light %d", n)
	node, err := agg.AddBridgedNode(id, device.BridgedDeviceInfo{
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
