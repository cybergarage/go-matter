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

package store

import (
	"bytes"
	"testing"
)

func TestAttributeStore(t *testing.T) {
	kv := NewMemKVStore()
	s, ok := NewDeviceStore(kv).(AttributeStore)
	if !ok {
		t.Fatal("the DeviceStore of NewDeviceStore is no AttributeStore")
	}
	if _, ok, err := s.LoadAttribute(1, 0x0006, 0x4003); ok || err != nil {
		t.Fatalf("an attribute never saved: %v, %v", ok, err)
	}
	if err := s.SaveAttribute(1, 0x0006, 0x4003, []byte{0x24, 0x01}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAttribute(2, 0x0006, 0x4003, []byte{0x34}); err != nil {
		t.Fatal(err)
	}
	// Another store on the same KVStore, as after a restart.
	again := NewDeviceStore(kv).(AttributeStore)
	if b, ok, err := again.LoadAttribute(1, 0x0006, 0x4003); !ok || err != nil || !bytes.Equal(b, []byte{0x24, 0x01}) {
		t.Fatalf("LoadAttribute = %x, %v, %v", b, ok, err)
	}
	if err := again.RemoveAttribute(1, 0x0006, 0x4003); err != nil {
		t.Fatal(err)
	}
	if err := again.RemoveAttribute(1, 0x0006, 0x4003); err != nil {
		t.Fatalf("removing an attribute twice: %v", err)
	}
	if _, ok, _ := again.LoadAttribute(1, 0x0006, 0x4003); ok {
		t.Fatal("a removed attribute loads")
	}
	if _, ok, _ := again.LoadAttribute(2, 0x0006, 0x4003); !ok {
		t.Fatal("removing one endpoint's attribute removed another's")
	}
	// The device's attributes are not a fabric of it.
	if recs, err := NewDeviceStore(kv).ListDeviceFabrics(); err != nil || len(recs) != 0 {
		t.Fatalf("ListDeviceFabrics = %v, %v", recs, err)
	}
}
