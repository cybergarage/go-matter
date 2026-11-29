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
	"errors"
	"fmt"
)

const deviceAttributesPrefix = deviceKeyPrefix + "attributes/"

// AttributeStore persists the values of a device's nonvolatile attributes,
// such as StartUpOnOff, each as one TLV element. A DeviceStore implements
// it when it can; the DeviceStore NewDeviceStore returns does, and a
// device whose store does not keeps those values in memory only.
type AttributeStore interface {
	// LoadAttribute reads the value stored for an attribute. ok is false,
	// with a nil error, when none is stored.
	LoadAttribute(endpoint uint16, cluster, attribute uint32) (value []byte, ok bool, err error)
	// SaveAttribute stores the value of an attribute, replacing any
	// previous one.
	SaveAttribute(endpoint uint16, cluster, attribute uint32, value []byte) error
	// RemoveAttribute removes the value stored for an attribute; removing
	// none is not an error.
	RemoveAttribute(endpoint uint16, cluster, attribute uint32) error
}

func deviceAttributeKey(endpoint uint16, cluster, attribute uint32) string {
	return fmt.Sprintf("%s%04X/%08X/%08X", deviceAttributesPrefix, endpoint, cluster, attribute)
}

func (s *deviceStore) LoadAttribute(endpoint uint16, cluster, attribute uint32) ([]byte, bool, error) {
	b, err := s.kv.Get(deviceAttributeKey(endpoint, cluster, attribute))
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	return b, true, nil
}

func (s *deviceStore) SaveAttribute(endpoint uint16, cluster, attribute uint32, value []byte) error {
	return s.kv.Set(deviceAttributeKey(endpoint, cluster, attribute), value)
}

func (s *deviceStore) RemoveAttribute(endpoint uint16, cluster, attribute uint32) error {
	err := s.kv.Delete(deviceAttributeKey(endpoint, cluster, attribute))
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}
