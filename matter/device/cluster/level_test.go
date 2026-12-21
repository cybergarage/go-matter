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

package cluster

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cybergarage/go-matter/matter/encoding/tlv"
	"github.com/cybergarage/go-matter/matter/protocol/im"
	"github.com/cybergarage/go-matter/matter/store"
)

// null is a field encoded as null.
type null struct{}

// invokeLevel calls a Level Control command with fields by context tag:
// unsigned numbers, or null.
func (ep *fakeEndpoint) invokeLevel(t *testing.T, cmd im.CommandID, fields map[uint8]any) im.Status {
	t.Helper()
	r := ep.invokeWith(t, LevelControlClusterID, cmd, func(enc tlv.Encoder) {
		for tag, v := range fields {
			switch v := v.(type) {
			case null:
				enc.PutNull(tlv.NewContextTag(tag))
			case int:
				if err := enc.PutUnsigned(tlv.NewContextTag(tag), uint64(v)); err != nil { //nolint:gosec // test values
					t.Fatal(err)
				}
			}
		}
	})
	return r.Status
}

type levelLight struct {
	onOff *OnOff
	level *LevelControl
	ep    *fakeEndpoint
	mutex sync.Mutex
	steps []uint8
}

func newLevelLight(t *testing.T, attributes store.AttributeStore, opts ...LevelControlOption) *levelLight {
	t.Helper()
	l := &levelLight{}
	l.ep = newFakeEndpoint()
	if attributes != nil {
		l.ep.attributes = attributes
	}
	l.onOff = NewOnOff()
	if err := l.onOff.Register(l.ep); err != nil {
		t.Fatal(err)
	}
	opts = append([]LevelControlOption{WithLevelOnOff(l.onOff), WithLevelHandler(func(level uint8) {
		l.mutex.Lock()
		defer l.mutex.Unlock()
		l.steps = append(l.steps, level)
	})}, opts...)
	l.level = NewLevelControl(opts...)
	if err := l.level.Register(l.ep); err != nil {
		t.Fatal(err)
	}
	l.ep.takeChanged()
	return l
}

func (l *levelLight) takeSteps() []uint8 {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	steps := l.steps
	l.steps = nil
	return steps
}

func (l *levelLight) waitLevel(t *testing.T, want uint8) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for l.level.Level() != want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := l.level.Level(); got != want {
		t.Fatalf("CurrentLevel = %d, want %d", got, want)
	}
}

func TestLevelControl(t *testing.T) {
	l := newLevelLight(t, nil, WithInitialLevel(100))
	ep := l.ep
	if v := unsignedOf(ep.read(t, LevelControlClusterID, featureMapAttributeID)); v != uint64(LevelControlFeatureOnOff|LevelControlFeatureLighting) {
		t.Fatalf("FeatureMap = %#x, want OnOff and Lighting", v)
	}
	for _, tc := range []struct {
		attribute im.AttributeID
		want      uint64
	}{
		{CurrentLevelAttributeID, 100},
		{MinLevelAttributeID, 1},
		{MaxLevelAttributeID, 254},
		{RemainingTimeAttributeID, 0},
	} {
		if v := unsignedOf(ep.read(t, LevelControlClusterID, tc.attribute)); v != tc.want {
			t.Fatalf("attribute 0x%04X = %d, want %d", tc.attribute, v, tc.want)
		}
	}

	// Off, a command without On/Off does nothing, unless ExecuteIfOff.
	if s := ep.invokeLevel(t, MoveToLevelCommandID, map[uint8]any{0: 50, 1: 0, 2: 0, 3: 0}); s != im.StatusSuccess {
		t.Fatalf("MoveToLevel: status %#x", uint8(s))
	}
	if l.level.Level() != 100 {
		t.Fatal("MoveToLevel moved a light which is off")
	}
	ep.invokeLevel(t, MoveToLevelCommandID, map[uint8]any{0: 50, 1: 0, 2: 1, 3: 1})
	if l.level.Level() != 50 || l.onOff.On() {
		t.Fatalf("MoveToLevel with ExecuteIfOff: level %d, on %v; want 50, off", l.level.Level(), l.onOff.On())
	}
	if steps := l.takeSteps(); len(steps) != 1 || steps[0] != 50 {
		t.Fatalf("handler calls %v, want [50]", steps)
	}
	if changed := ep.takeChanged(); !slices.Contains(changed, attrKey{LevelControlClusterID, CurrentLevelAttributeID}) {
		t.Fatalf("CurrentLevel is not reported: %v", changed)
	}

	// With On/Off, the light turns on, and off at MinLevel.
	ep.invokeLevel(t, MoveToLevelWithOnOffCommandID, map[uint8]any{0: 200, 1: null{}, 2: 0, 3: 0})
	if l.level.Level() != 200 || !l.onOff.On() {
		t.Fatalf("MoveToLevelWithOnOff 200: level %d, on %v", l.level.Level(), l.onOff.On())
	}
	ep.invokeLevel(t, StepWithOnOffCommandID, map[uint8]any{0: 1, 1: 250, 2: 0, 3: 0, 4: 0})
	if l.level.Level() != 1 || l.onOff.On() {
		t.Fatalf("StepWithOnOff down 250: level %d, on %v; want 1, off", l.level.Level(), l.onOff.On())
	}
	// Down while off, the light stays off.
	ep.invokeLevel(t, MoveToLevelWithOnOffCommandID, map[uint8]any{0: 100, 1: 0, 2: 0, 3: 0})
	l.onOff.Set(false)
	ep.invokeLevel(t, StepWithOnOffCommandID, map[uint8]any{0: 1, 1: 10, 2: 0, 3: 0, 4: 0})
	if l.level.Level() != 90 || l.onOff.On() {
		t.Fatalf("StepWithOnOff down 10 while off: level %d, on %v; want 90, off", l.level.Level(), l.onOff.On())
	}
	ep.invokeLevel(t, MoveToLevelWithOnOffCommandID, map[uint8]any{0: 120, 1: 0, 2: 0, 3: 0})

	// A transition: steps, RemainingTime, the end reported.
	l.takeSteps()
	ep.takeChanged()
	ep.invokeLevel(t, MoveToLevelCommandID, map[uint8]any{0: 140, 1: 5, 2: 0, 3: 0})
	if v := unsignedOf(ep.read(t, LevelControlClusterID, RemainingTimeAttributeID)); v == 0 || 5 < v {
		t.Fatalf("RemainingTime = %d, want 1 to 5", v)
	}
	l.waitLevel(t, 140)
	time.Sleep(50 * time.Millisecond)
	if steps := l.takeSteps(); len(steps) < 3 || steps[len(steps)-1] != 140 {
		t.Fatalf("handler calls %v, want several steps to 140", steps)
	}
	if v := unsignedOf(ep.read(t, LevelControlClusterID, RemainingTimeAttributeID)); v != 0 {
		t.Fatalf("RemainingTime = %d at the end", v)
	}

	// Move: rate 0 is refused; Stop stops a move.
	if s := ep.invokeLevel(t, MoveCommandID, map[uint8]any{0: 0, 1: 0, 2: 0, 3: 0}); s != im.StatusInvalidCommand {
		t.Fatalf("Move rate 0: status %#x, want INVALID_COMMAND", uint8(s))
	}
	ep.invokeLevel(t, MoveCommandID, map[uint8]any{0: 0, 1: 20, 2: 0, 3: 0})
	time.Sleep(350 * time.Millisecond)
	ep.invokeLevel(t, StopCommandID, map[uint8]any{0: 0, 1: 0})
	stopped := l.level.Level()
	if stopped <= 140 || 254 <= stopped {
		t.Fatalf("Move up then Stop: level %d", stopped)
	}
	time.Sleep(250 * time.Millisecond)
	if l.level.Level() != stopped {
		t.Fatal("the level moves after Stop")
	}

	// On moves to OnLevel.
	l.onOff.Set(false)
	if s := ep.write(t, LevelControlClusterID, OnLevelAttributeID, func(enc tlv.Encoder, tag tlv.Tag) { enc.PutUnsigned1(tag, 30) }); s != im.StatusSuccess {
		t.Fatalf("write OnLevel: status %#x", uint8(s))
	}
	ep.invoke(t, OnOffClusterID, OnCommandID, nil)
	l.waitLevel(t, 30)
}

func TestLevelControlStartUp(t *testing.T) {
	attributes := store.NewMemDeviceStore().(store.AttributeStore)
	l := newLevelLight(t, attributes, WithInitialLevel(80))
	if l.level.Level() != 80 {
		t.Fatalf("starts at %d, want 80", l.level.Level())
	}
	l.level.Set(60)
	if l = newLevelLight(t, attributes); l.level.Level() != 60 {
		t.Fatalf("restarts at %d, want the level before, 60", l.level.Level())
	}
	if s := l.ep.write(t, LevelControlClusterID, StartUpCurrentLevelAttributeID, func(enc tlv.Encoder, tag tlv.Tag) { enc.PutUnsigned1(tag, 0) }); s != im.StatusSuccess {
		t.Fatalf("write StartUpCurrentLevel: status %#x", uint8(s))
	}
	if l = newLevelLight(t, attributes, WithLevelRange(10, 200)); l.level.Level() != 10 {
		t.Fatalf("StartUpCurrentLevel 0 restarts at %d, want MinLevel 10", l.level.Level())
	}
	if v := unsignedOf(l.ep.read(t, LevelControlClusterID, MinLevelAttributeID)); v != 10 {
		t.Fatalf("MinLevel = %d, want 10", v)
	}
	if values := l.level.SceneValues(); len(values) != 1 || values[0].Value != 10 {
		t.Fatalf("scene values %v", values)
	}
	l.level.RecallScene([]SceneAttributeValue{{Attribute: CurrentLevelAttributeID, Value: 250, Bits: 8}}, 0)
	if l.level.Level() != 200 {
		t.Fatalf("a scene recalled at 250 sets %d, want MaxLevel 200", l.level.Level())
	}
}

// TestLevelControlScene recalls a scene over a transition, which leaves
// it valid.
func TestLevelControlScene(t *testing.T) {
	l := newLevelLight(t, nil)
	scenes := NewScenes()
	scenes.AddSceneHandler(OnOffClusterID, l.onOff)
	scenes.AddSceneHandler(LevelControlClusterID, l.level)
	if err := scenes.Register(l.ep); err != nil {
		t.Fatal(err)
	}
	l.onOff.Set(true)
	l.level.Set(200)
	if s := responseStatus(t, l.ep.invoke(t, ScenesManagementClusterID, StoreSceneCommandID, map[uint8]uint64{0: 0, 1: 3})); s != im.StatusSuccess {
		t.Fatalf("StoreScene: status %#x", uint8(s))
	}
	l.level.Set(50)
	if r := l.ep.invoke(t, ScenesManagementClusterID, RecallSceneCommandID, map[uint8]uint64{0: 0, 1: 3, 2: 300}); r.Status != im.StatusSuccess {
		t.Fatalf("RecallScene: status %#x", uint8(r.Status))
	}
	l.waitLevel(t, 200)
	if valid, _ := sceneInfo(t, l.ep)[3].Bool(); !valid {
		t.Fatal("the scene recalled over a transition is not valid")
	}
	l.level.Set(100)
	if valid, _ := sceneInfo(t, l.ep)[3].Bool(); valid {
		t.Fatal("the scene stayed valid after the level changed")
	}
}

// TestLevelControlOffHandlerTurnsOn has the On/Off handler turn the light
// back on when a StepWithOnOff turns it off at the lowest level: the On
// moves to OnLevel, without a deadlock between the two clusters.
func TestLevelControlOffHandlerTurnsOn(t *testing.T) {
	var onOff *OnOff
	once := sync.Once{}
	onOff = NewOnOff(WithOnOffHandler(func(on bool) {
		if !on {
			once.Do(func() { onOff.Set(true) })
		}
	}))
	ep := newFakeEndpoint()
	if err := onOff.Register(ep); err != nil {
		t.Fatal(err)
	}
	level := NewLevelControl(WithLevelOnOff(onOff), WithInitialLevel(100))
	if err := level.Register(ep); err != nil {
		t.Fatal(err)
	}
	if s := ep.write(t, LevelControlClusterID, OnLevelAttributeID, func(enc tlv.Encoder, tag tlv.Tag) { enc.PutUnsigned1(tag, 30) }); s != im.StatusSuccess {
		t.Fatalf("write OnLevel: status %#x", uint8(s))
	}
	onOff.Set(true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ep.invokeLevel(t, StepWithOnOffCommandID, map[uint8]any{0: 1, 1: 250, 2: 0, 3: 0, 4: 0})
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("StepWithOnOff down to the lowest level did not return")
	}
	deadline := time.Now().Add(3 * time.Second)
	for level.Level() != 30 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !onOff.On() || level.Level() != 30 {
		t.Fatalf("on %v, level %d; want on at OnLevel 30", onOff.On(), level.Level())
	}
}
