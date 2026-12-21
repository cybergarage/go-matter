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

// sensehat is a Matter node built with go-matter on a Raspberry Pi with a
// Sense HAT: its LED matrix is a light, and its sensors and joystick are
// sensors and switches, each on an endpoint of its own.
//
//	EP 1      Extended Color Light (0x010D)  the 8x8 LED matrix, in one color
//	EP 2      Temperature Sensor (0x0302)    HTS221
//	EP 3      Humidity Sensor (0x0307)       HTS221
//	EP 4      Pressure Sensor (0x0305)       LPS25H
//	EP 5      Light Sensor (0x0106)          TCS34725 or TCS3400, Sense HAT v2 only
//	EP 5/6-   Generic Switch (0x000F) x 5    the joystick: up, down, left,
//	                                         right and press, each with
//	                                         InitialPress, ShortRelease,
//	                                         LongPress and LongRelease
//
// The switches follow the sensors, from endpoint 5 on a Sense HAT and 6 on
// a Sense HAT v2. The accelerometer, the gyroscope and the magnetometer
// are not used: Matter has no device type for them.
//
// -hat auto, the default, drives the Sense HAT when there is one and
// simulates it otherwise; -hat on requires one, and -hat off always
// simulates it, on any system. The simulated HAT drifts its readings,
// shows the LEDs as a line on the terminal, and takes the joystick from
// the standard input: u, d, l, r or p, a line each, and "p!" for a long
// press.
//
// On a Raspberry Pi, enable I2C (raspi-config, Interface Options), and run
// it as a member of the i2c, video and input groups, or as root, for
// /dev/i2c-1, the LED frame buffer and the joystick. The HTS221 sits next
// to the CPU, so its temperature reads high; -temp-offset corrects it.
//
// It attests with the public test credentials of the Matter SDK, so a
// commissioner accepts it only in development mode:
//
//	sensehat -passcode 20202021 -discriminator 3840 -store ~/.sensehat
//	chip-tool pairing onnetwork-long 1 20202021 3840
//	chip-tool colorcontrol move-to-hue-and-saturation 170 254 10 0 0 1 1
//	chip-tool temperaturemeasurement read measured-value 1 2
//	chip-tool switch subscribe-event initial-press 1 10 1 5
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cybergarage/go-logger/log"
	"github.com/cybergarage/go-matter/matter/credentials/testcreds"
	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/store"
	"github.com/cybergarage/go-matter/matter/types"
)

// lightEndpoint is the endpoint of the light; the sensors and the
// switches follow it.
const lightEndpoint im.EndpointID = 1

// extendedColorLight is the device type the node advertises over mDNS.
const extendedColorLight = 0x010D

// options are the flags.
type options struct {
	hat           string
	passcode      uint
	discriminator uint
	address       string
	storeDir      string
	interval      time.Duration
	tempOffset    float64
}

func main() {
	var o options
	flag.StringVar(&o.hat, "hat", "auto", "the Sense HAT: auto, on (required) or off (simulated)")
	flag.UintVar(&o.passcode, "passcode", 20202021, "setup passcode")
	flag.UintVar(&o.discriminator, "discriminator", 3840, "12-bit discriminator")
	flag.StringVar(&o.address, "address", device.DefaultAddress, "UDP address to listen on")
	flag.StringVar(&o.storeDir, "store", "", "directory keeping the fabrics, the light's state and its scenes across restarts (in memory if empty)")
	flag.DurationVar(&o.interval, "interval", 10*time.Second, "interval of the sensors' readings")
	flag.Float64Var(&o.tempOffset, "temp-offset", 0, "°C added to the temperature, such as -5 for the CPU's heat")
	debug := flag.Bool("debug", false, "log debug messages")
	flag.Parse()

	if *debug {
		log.EnableStdoutDebug(true)
	}
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// selectHAT opens the Sense HAT, or the simulated one, as -hat says.
func selectHAT(mode string) (hat, error) {
	switch mode {
	case "off":
		return newSimHAT(), nil
	case "on":
		return openHAT()
	case "auto":
		h, err := openHAT()
		if errors.Is(err, errNoHAT) {
			fmt.Printf("%v: simulating it\n", err)
			return newSimHAT(), nil
		}
		return h, err
	}
	return nil, fmt.Errorf("-hat %q: auto, on or off", mode)
}

func run(o options) error {
	if device.MaxDiscriminator < o.discriminator {
		return fmt.Errorf("discriminator %d exceeds 12 bits", o.discriminator)
	}
	if o.interval <= 0 {
		return fmt.Errorf("interval %v is not positive", o.interval)
	}
	h, err := selectHAT(o.hat)
	if err != nil {
		return err
	}
	defer h.Close()

	attestation, err := testcreds.AttestationProvider()
	if err != nil {
		return err
	}
	opts := []device.Option{
		device.WithPasscode(types.Passcode(o.passcode)),
		device.WithDiscriminator(uint16(o.discriminator)),
		device.WithAddress(o.address),
		device.WithVendorID(testcreds.VendorID),
		device.WithProductID(testcreds.ProductID),
		device.WithDeviceType(extendedColorLight),
		device.WithDeviceName("go-matter Sense HAT"),
		device.WithAttestationProvider(attestation),
	}
	if o.storeDir != "" {
		kv, err := store.NewFileKVStore(o.storeDir)
		if err != nil {
			return err
		}
		opts = append(opts, device.WithDeviceStore(store.NewDeviceStore(kv)))
	}
	dev, err := device.New(opts...)
	if err != nil {
		return err
	}
	if err := addLight(dev, h); err != nil {
		return err
	}
	sens, next, err := addSensors(dev, h, lightEndpoint+1, o.tempOffset)
	if err != nil {
		return err
	}
	buttons, err := addButtons(dev, next)
	if err != nil {
		return err
	}

	if err := dev.Start(); err != nil {
		return err
	}
	fmt.Printf("%s: light on endpoint %d, sensors from %d, joystick on %d to %d; port %d, discriminator %d, passcode %d\n",
		h.Name(), lightEndpoint, lightEndpoint+1, next, next+im.EndpointID(len(keys))-1,
		dev.CommissionableService().Port, o.discriminator, o.passcode)
	if dev.IsCommissioningWindowOpen() {
		fmt.Printf("commission it with: chip-tool pairing onnetwork-long <node-id> %d %d\n", o.passcode, o.discriminator)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go sens.run(ctx, o.interval)
	go runButtons(ctx, h, buttons)
	<-ctx.Done()
	return dev.Stop()
}
