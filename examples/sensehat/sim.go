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
	"bufio"
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"time"
)

// simHAT is a simulated Sense HAT, for running without one: its sensors
// drift around typical indoor readings, its LEDs are a line on the
// terminal, and its joystick is typed on the standard input.
type simHAT struct {
	mutex   sync.Mutex
	started time.Time
	color   [3]uint8
	shown   bool
}

func newSimHAT() *simHAT {
	return &simHAT{mutex: sync.Mutex{}, started: time.Now(), color: [3]uint8{}, shown: false}
}

func (s *simHAT) Name() string {
	return "simulated Sense HAT v2"
}

// wave is a slow sine of the time since the start, plus a little noise.
func (s *simHAT) wave(period time.Duration, amplitude float64) float64 {
	phase := 2 * math.Pi * float64(time.Since(s.started)) / float64(period)
	return amplitude*math.Sin(phase) + amplitude/10*(rand.Float64()*2-1) //nolint:gosec // a simulation
}

func (s *simHAT) Environment() (environment, error) {
	return environment{
		Celsius:  22 + s.wave(10*time.Minute, 1.5),
		Humidity: 45 + s.wave(15*time.Minute, 5),
		HPa:      1013 + s.wave(30*time.Minute, 3),
	}, nil
}

func (s *simHAT) HasLightSensor() bool {
	return true
}

// Illuminance is an indoor light, brighter while the LEDs are lit.
func (s *simHAT) Illuminance() (float64, error) {
	s.mutex.Lock()
	led := float64(int(s.color[0])+int(s.color[1])+int(s.color[2])) / 765
	s.mutex.Unlock()
	return max(300+s.wave(5*time.Minute, 100)+200*led, 0), nil
}

// Fill shows the LEDs' color as a line on the terminal, in 24-bit color
// where the terminal has it.
func (s *simHAT) Fill(r, g, b uint8) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.shown && s.color == [3]uint8{r, g, b} {
		return nil
	}
	s.color, s.shown = [3]uint8{r, g, b}, true
	swatch := strings.Repeat("█", 8)
	fmt.Printf("led: \x1b[38;2;%d;%d;%dm%s\x1b[0m #%02X%02X%02X\n", r, g, b, swatch, r, g, b)
	return nil
}

// simulatedKeys are the words typed for the joystick's directions.
var simulatedKeys = map[string]key{
	"u": keyUp, "up": keyUp, "d": keyDown, "down": keyDown,
	"l": keyLeft, "left": keyLeft, "r": keyRight, "right": keyRight,
	"p": keyPress, "press": keyPress,
}

// Keys reads the joystick from the standard input, a direction a line:
// u, d, l, r or p (or up, down, left, right, press) for a short press,
// and the same with "!" after it, such as "p!", for a long one.
func (s *simHAT) Keys(ctx context.Context) <-chan keyEvent {
	ch := make(chan keyEvent)
	send := func(ev keyEvent) bool {
		select {
		case ch <- ev:
			return true
		case <-ctx.Done():
			return false
		}
	}
	go func() {
		defer close(ch)
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			word := strings.ToLower(strings.TrimSpace(scanner.Text()))
			long := strings.HasSuffix(word, "!")
			k, ok := simulatedKeys[strings.TrimSuffix(word, "!")]
			if !ok {
				if word != "" {
					fmt.Println("joystick: type u, d, l, r or p, with ! for a long press")
				}
				continue
			}
			hold := 100 * time.Millisecond
			if long {
				hold = longPressDelay + 500*time.Millisecond
			}
			if !send(keyEvent{key: k, pressed: true}) {
				return
			}
			select {
			case <-time.After(hold):
			case <-ctx.Done():
				return
			}
			if !send(keyEvent{key: k, pressed: false}) {
				return
			}
		}
	}()
	return ch
}

func (s *simHAT) Close() error {
	return nil
}
