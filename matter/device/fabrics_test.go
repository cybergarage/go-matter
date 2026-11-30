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

package device

import (
	"errors"
	"testing"
)

func TestFabricsAndRemoveFabric(t *testing.T) {
	d, adv, _, _, sess := commissionedDevice(t)
	_, _ = adv, sess
	fabrics, err := d.Fabrics()
	if err != nil {
		t.Fatal(err)
	}
	if len(fabrics) != 1 || fabrics[0].Index != 1 || fabrics[0].FabricID != testFabricID {
		t.Fatalf("Fabrics = %+v", fabrics)
	}
	if d.IsCommissioningWindowOpen() {
		t.Fatal("the window is open on a commissioned device")
	}
	if err := d.RemoveFabric(9); !errors.Is(err, ErrNoFabric) {
		t.Fatalf("removing a fabric the device is not on: %v", err)
	}
	if err := d.RemoveFabric(1); err != nil {
		t.Fatal(err)
	}
	if fabrics, _ := d.Fabrics(); len(fabrics) != 0 {
		t.Fatalf("Fabrics after removing = %+v", fabrics)
	}
	if !d.IsCommissioningWindowOpen() {
		t.Fatal("a device on no fabric does not open its window again")
	}
}
