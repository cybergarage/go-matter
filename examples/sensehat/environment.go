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
	"fmt"
	"time"

	"github.com/cybergarage/go-matter/matter/device"
	"github.com/cybergarage/go-matter/matter/device/cluster"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// measurement is a sensor's endpoint: its device type, the cluster of its
// value, and the value's range.
type measurement struct {
	what       string
	deviceType string
	cluster    im.ClusterID
	min, max   int64
}

// The sensors' endpoints (Matter Device Library 7.4, 7.5, 7.7, 7.2) and
// their measurement clusters (Matter Application Cluster 2.3, 2.6, 2.4,
// 2.2). The ranges are the sensors': the HTS221 measures -40 to 120 °C
// and 0 to 100 %, the LPS25H 260 to 1260 hPa.
var (
	temperatureSensor = measurement{"temperature", "Temperature Sensor", 0x0402, -4000, 12000}
	humiditySensor    = measurement{"humidity", "Humidity Sensor", 0x0405, 0, 10000}
	pressureSensor    = measurement{"pressure", "Pressure Sensor", 0x0403, 260, 1260}
	lightSensor       = measurement{"illuminance", "Light Sensor", 0x0400, 1, 0xFFFE}
)

// addSensor serves a sensor on an endpoint, built from its device type
// with Identify, and returns the cluster of its value.
func addSensor(dev *device.Device, id im.EndpointID, m measurement) (*device.Cluster, error) {
	deviceType, err := dev.DeviceTypeByName(m.deviceType)
	if err != nil {
		return nil, err
	}
	ep, err := dev.AddEndpoint(id, deviceType)
	if err != nil {
		return nil, err
	}
	identify := cluster.NewIdentify(cluster.IdentifyTypeNone, cluster.WithIdentifyHandler(func(identifying bool) {
		fmt.Printf("%s: identify %v\n", m.what, identifying)
	}))
	if err := identify.Register(ep); err != nil {
		return nil, err
	}
	// The other clusters the device type needs, with their defaults.
	if err := ep.Complete(); err != nil {
		return nil, err
	}
	c, ok := ep.ClusterByID(m.cluster)
	if !ok {
		return nil, fmt.Errorf("%s: no measurement cluster", m.what)
	}
	if err := errors.Join(c.Set("MinMeasuredValue", m.min), c.Set("MaxMeasuredValue", m.max)); err != nil {
		return nil, fmt.Errorf("%s: %w", m.what, err)
	}
	return c, checkEndpoint(ep, m.what)
}

// sensors are the measurement clusters the readings go to.
type sensors struct {
	hat         hat
	offset      float64
	temperature *device.Cluster
	humidity    *device.Cluster
	pressure    *device.Cluster
	illuminance *device.Cluster
}

// addSensors serves the sensors from endpoint first on: temperature,
// humidity, pressure, and illuminance if the HAT has the color sensor.
// It returns the next free endpoint.
func addSensors(dev *device.Device, h hat, first im.EndpointID, offset float64) (*sensors, im.EndpointID, error) {
	s := &sensors{hat: h, offset: offset}
	id := first
	for _, sensor := range []struct {
		m       measurement
		cluster **device.Cluster
	}{
		{temperatureSensor, &s.temperature},
		{humiditySensor, &s.humidity},
		{pressureSensor, &s.pressure},
	} {
		c, err := addSensor(dev, id, sensor.m)
		if err != nil {
			return nil, id, err
		}
		*sensor.cluster = c
		id++
	}
	if h.HasLightSensor() {
		c, err := addSensor(dev, id, lightSensor)
		if err != nil {
			return nil, id, err
		}
		s.illuminance = c
		id++
	}
	return s, id, nil
}

// read reads the sensors once and sets their values, which the
// subscribers get when they change.
func (s *sensors) read() {
	env, err := s.hat.Environment()
	if err != nil {
		fmt.Printf("sensors: %v\n", err)
		return
	}
	env.Celsius += s.offset
	line := fmt.Sprintf("sensors: %.2f °C  %.2f %%  %.1f hPa", env.Celsius, env.Humidity, env.HPa)
	errs := []error{
		s.temperature.Set("MeasuredValue", temperatureValue(env.Celsius)),
		s.humidity.Set("MeasuredValue", humidityValue(env.Humidity)),
		s.pressure.Set("MeasuredValue", pressureValue(env.HPa)),
	}
	if s.illuminance != nil {
		lux, err := s.hat.Illuminance()
		if err == nil {
			line += fmt.Sprintf("  %.0f lx", lux)
			err = s.illuminance.Set("MeasuredValue", illuminanceValue(lux))
		}
		errs = append(errs, err)
	}
	fmt.Println(line)
	if err := errors.Join(errs...); err != nil {
		fmt.Printf("sensors: %v\n", err)
	}
}

// run reads the sensors every interval until ctx is done.
func (s *sensors) run(ctx context.Context, interval time.Duration) {
	s.read()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.read()
		}
	}
}
