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

package main

import (
	"context"
	"errors"
)

// errNoHAT is returned when no Sense HAT is found, or on a system which
// cannot drive one.
var errNoHAT = errors.New("no Sense HAT found")

// environment is a reading of the environmental sensors.
type environment struct {
	// Celsius is the temperature, from the HTS221.
	Celsius float64
	// Humidity is the relative humidity in percent, from the HTS221.
	Humidity float64
	// HPa is the air pressure in hectopascals, from the LPS25H.
	HPa float64
}

// key is a direction of the joystick.
type key int

const (
	keyUp key = iota
	keyDown
	keyLeft
	keyRight
	keyPress
)

// keys are the joystick's directions, in the order of their endpoints.
var keys = []key{keyUp, keyDown, keyLeft, keyRight, keyPress}

func (k key) String() string {
	return [...]string{"up", "down", "left", "right", "press"}[k]
}

// keyEvent is the joystick pressed or released in a direction.
type keyEvent struct {
	key     key
	pressed bool
}

// hat is a Sense HAT, real or simulated.
type hat interface {
	// Name tells what it is.
	Name() string
	// Environment reads the temperature, the humidity and the pressure.
	Environment() (environment, error)
	// HasLightSensor tells whether it has the color sensor of the Sense
	// HAT v2, which Illuminance reads.
	HasLightSensor() bool
	// Illuminance reads the illuminance in lux.
	Illuminance() (float64, error)
	// Fill lights the 8x8 LED matrix in one color.
	Fill(r, g, b uint8) error
	// Keys sends the joystick's events until ctx is done.
	Keys(ctx context.Context) <-chan keyEvent
	// Close turns the LEDs off and releases the HAT.
	Close() error
}
