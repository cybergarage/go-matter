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

//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The Sense HAT on a Raspberry Pi: its sensors on the I2C bus 1, its LED
// matrix as the frame buffer "RPi-Sense FB", and its joystick as the input
// device "Raspberry Pi Sense HAT Joystick", which the kernel's rpi-sense
// drivers provide when the HAT is on (Raspberry Pi OS reads its EEPROM).

const (
	i2cBus = "/dev/i2c-1"
	// i2cSlaveForce is I2C_SLAVE_FORCE of linux/i2c-dev.h: the kernel's
	// own drivers of the sensors, when loaded, hold their addresses.
	i2cSlaveForce = 0x0706

	hts221Address  = 0x5F
	lps25hAddress  = 0x5C
	whoAmI         = 0x0F
	hts221WhoAmI   = 0xBC
	lps25hWhoAmI   = 0xBD
	ctrlReg1       = 0x20
	autoIncrement  = 0x80
	ledFrameBuffer = "RPi-Sense FB"
	joystickName   = "Raspberry Pi Sense HAT Joystick"
)

// The color sensor of the Sense HAT v2: a TCS34725 at 0x29 or a TCS3400 at
// 0x39, whose registers are both 0x80 and up (python-sense-hat's
// colour.py).
const (
	tcsEnable  = 0x80
	tcsATime   = 0x81
	tcsControl = 0x8F
	tcsID      = 0x92
	tcsCData   = 0x94
	tcsPON     = 0x01
	tcsAEN     = 0x02
	// 64 integration cycles of 2.4 ms (2.75 ms on a TCS3400) and a gain
	// of 4: about 0.15 s, up to some thousands of lux indoors.
	tcsCycles  = 64
	tcsGainReg = 0x01
	tcsGain    = 4
)

// i2cDevice is a device on the I2C bus.
type i2cDevice struct {
	file *os.File
}

func openI2C(address int) (*i2cDevice, error) {
	f, err := os.OpenFile(i2cBus, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), i2cSlaveForce, uintptr(address)); errno != 0 {
		f.Close()
		return nil, errno
	}
	return &i2cDevice{file: f}, nil
}

// read reads n registers from reg on.
func (d *i2cDevice) read(reg byte, n int) ([]byte, error) {
	if _, err := d.file.Write([]byte{reg}); err != nil {
		return nil, err
	}
	b := make([]byte, n)
	if _, err := d.file.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func (d *i2cDevice) write(reg, value byte) error {
	_, err := d.file.Write([]byte{reg, value})
	return err
}

func (d *i2cDevice) close() {
	if d != nil {
		d.file.Close()
	}
}

// probe opens the device at address if its ID register reads want.
func probe(address int, idReg, want, mask byte) (*i2cDevice, bool) {
	d, err := openI2C(address)
	if err != nil {
		return nil, false
	}
	b, err := d.read(idReg, 1)
	if err != nil || b[0]&mask != want {
		d.close()
		return nil, false
	}
	return d, true
}

// realHAT is a Sense HAT.
type realHAT struct {
	mutex       sync.Mutex
	hts221      *i2cDevice
	lps25h      *i2cDevice
	tcs         *i2cDevice
	tcsStep     float64 // ms per integration cycle
	calibration hts221Calibration
	fb          *os.File
	joystick    *os.File
}

// openHAT opens the Sense HAT: the HTS221, the LPS25H, the frame buffer
// and the joystick must be there, the color sensor may.
func openHAT() (hat, error) {
	h := &realHAT{mutex: sync.Mutex{}}
	ok := false
	defer func() {
		if !ok {
			h.Close()
		}
	}()
	var found bool
	if h.hts221, found = probe(hts221Address, whoAmI, hts221WhoAmI, 0xFF); !found {
		return nil, fmt.Errorf("%w: no HTS221 at 0x%02X on %s", errNoHAT, hts221Address, i2cBus)
	}
	if h.lps25h, found = probe(lps25hAddress, whoAmI, lps25hWhoAmI, 0xFF); !found {
		return nil, fmt.Errorf("%w: no LPS25H at 0x%02X on %s", errNoHAT, lps25hAddress, i2cBus)
	}
	fb, err := openByName("/sys/class/graphics/fb*", "name", ledFrameBuffer, os.O_RDWR)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoHAT, err)
	}
	h.fb = fb
	js, err := openByName("/sys/class/input/event*", "device/name", joystickName, os.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoHAT, err)
	}
	h.joystick = js
	if err := h.start(); err != nil {
		return nil, err
	}
	ok = true
	return h, nil
}

// start powers the sensors on and reads the HTS221's calibration.
func (h *realHAT) start() error {
	// HTS221: powered, block data update, 1 Hz (CTRL_REG1 PD, BDU, ODR).
	if err := h.hts221.write(ctrlReg1, 0x85); err != nil {
		return err
	}
	cal, err := h.hts221.read(hts221CalibrationReg|autoIncrement, 16)
	if err != nil {
		return err
	}
	h.calibration = parseHTS221Calibration(cal)
	// LPS25H: powered, 1 Hz, block data update.
	if err := h.lps25h.write(ctrlReg1, 0x94); err != nil {
		return err
	}
	// The color sensor, if any.
	for _, address := range []int{0x39, 0x29} {
		if d, found := probe(address, tcsID, 0x90, 0xF8); found {
			h.tcs, h.tcsStep = d, 2.75 // TCS3400
			break
		}
		if d, found := probe(address, tcsID, 0x44, 0xF4); found {
			h.tcs, h.tcsStep = d, 2.4 // TCS34725
			break
		}
	}
	if h.tcs != nil {
		err := errors.Join(
			h.tcs.write(tcsATime, byte(256-tcsCycles)),
			h.tcs.write(tcsControl, tcsGainReg),
			h.tcs.write(tcsEnable, tcsPON))
		time.Sleep(3 * time.Millisecond) // the warm-up after PON
		if err = errors.Join(err, h.tcs.write(tcsEnable, tcsPON|tcsAEN)); err != nil {
			return err
		}
	}
	return h.Fill(0, 0, 0)
}

// openByName opens /dev/<name> of the device under pattern whose name
// file reads want.
func openByName(pattern, nameFile, want string, flag int) (*os.File, error) {
	paths, _ := filepath.Glob(pattern)
	for _, p := range paths {
		name, err := os.ReadFile(filepath.Join(p, nameFile))
		if err != nil || strings.TrimSpace(string(name)) != want {
			continue
		}
		dev := "/dev/" + filepath.Base(p)
		if strings.Contains(pattern, "input") {
			dev = "/dev/input/" + filepath.Base(p)
		}
		return os.OpenFile(dev, flag, 0)
	}
	return nil, fmt.Errorf("no %q device", want)
}

func (h *realHAT) Name() string {
	if h.tcs != nil {
		return "Sense HAT v2"
	}
	return "Sense HAT"
}

func (h *realHAT) Environment() (environment, error) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	// HUMIDITY_OUT and TEMP_OUT, 0x28 to 0x2B.
	b, err := h.hts221.read(0x28|autoIncrement, 4)
	if err != nil {
		return environment{}, err
	}
	rawH := int16(binary.LittleEndian.Uint16(b[0:])) //nolint:gosec // two's complement
	rawT := int16(binary.LittleEndian.Uint16(b[2:])) //nolint:gosec // two's complement
	// PRESS_OUT_XL, _L and _H, 0x28 to 0x2A.
	p, err := h.lps25h.read(0x28|autoIncrement, 3)
	if err != nil {
		return environment{}, err
	}
	return environment{
		Celsius:  h.calibration.celsius(rawT),
		Humidity: h.calibration.humidity(rawH),
		HPa:      lps25hHPa(p[0], p[1], p[2]),
	}, nil
}

func (h *realHAT) HasLightSensor() bool {
	return h.tcs != nil
}

func (h *realHAT) Illuminance() (float64, error) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if h.tcs == nil {
		return 0, errors.New("no color sensor")
	}
	// Each channel low byte first, which latches its high byte.
	var v [4]uint16
	for i := range v {
		b := make([]byte, 2)
		for j := range b {
			r, err := h.tcs.read(byte(tcsCData+2*i+j), 1) //nolint:gosec // registers 0x94 to 0x9B
			if err != nil {
				return 0, err
			}
			b[j] = r[0]
		}
		v[i] = binary.LittleEndian.Uint16(b)
	}
	c, r, g, b := v[0], v[1], v[2], v[3]
	return rgbcLux(r, g, b, c, tcsCycles*h.tcsStep, tcsGain), nil
}

func (h *realHAT) Fill(r, g, b uint8) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if h.fb == nil {
		return nil
	}
	// 64 pixels of RGB565, little-endian.
	frame := make([]byte, 128)
	pixel := rgb565(r, g, b)
	for i := 0; i < len(frame); i += 2 {
		binary.LittleEndian.PutUint16(frame[i:], pixel)
	}
	_, err := h.fb.WriteAt(frame, 0)
	return err
}

// timevalSize is the size of the struct timeval which begins struct
// input_event of linux/input.h: two longs, so 16 bytes on a 64-bit
// Raspberry Pi OS and 8 on a 32-bit one. Type, code and value follow.
const timevalSize = 2 * strconv.IntSize / 8

// The key codes of the joystick (linux/input-event-codes.h).
var joystickKeys = map[uint16]key{103: keyUp, 108: keyDown, 105: keyLeft, 106: keyRight, 28: keyPress}

func (h *realHAT) Keys(ctx context.Context) <-chan keyEvent {
	ch := make(chan keyEvent)
	go func() {
		defer close(ch)
		const evKey = 1
		buf := make([]byte, timevalSize+8)
		for {
			if _, err := h.joystick.Read(buf); err != nil {
				return
			}
			typ := binary.LittleEndian.Uint16(buf[timevalSize:])
			code := binary.LittleEndian.Uint16(buf[timevalSize+2:])
			value := int32(binary.LittleEndian.Uint32(buf[timevalSize+4:])) //nolint:gosec // two's complement
			k, ok := joystickKeys[code]
			// 1 pressed, 0 released, 2 repeated while held.
			if typ != evKey || !ok || value == 2 {
				continue
			}
			select {
			case ch <- keyEvent{key: k, pressed: value == 1}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch
}

func (h *realHAT) Close() error {
	_ = h.Fill(0, 0, 0)
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if h.tcs != nil {
		_ = h.tcs.write(tcsEnable, 0)
	}
	for _, d := range []*i2cDevice{h.hts221, h.lps25h, h.tcs} {
		d.close()
	}
	for _, f := range []*os.File{h.fb, h.joystick} {
		if f != nil {
			f.Close()
		}
	}
	h.fb = nil
	return nil
}
