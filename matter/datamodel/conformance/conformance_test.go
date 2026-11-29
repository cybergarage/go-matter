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

package conformance

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cybergarage/go-matter/matter/datamodel"
	"github.com/cybergarage/go-matter/matter/datamodel/internal/zap"
	"github.com/cybergarage/go-matter/matter/protocol/im"
)

// definition parses the XML of an element's definition.
func definition(t *testing.T, xml string) datamodel.Element {
	t.Helper()
	root, err := zap.Parse(strings.NewReader("<configurator>" + xml + "</configurator>"))
	if err != nil {
		t.Fatal(err)
	}
	return root.Children[0]
}

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

func TestEvaluate(t *testing.T) {
	ctx := Context{
		Features:   set("LT"),
		Attributes: set("HoldTime"),
		Commands:   set("On"),
		Events:     nil,
		Values:     map[string]int64{"NumberOfPrimaries": 3},
		Conditions: set("Matter"),
		Revision:   5,
	}
	for _, tc := range []struct {
		xml  string
		want Kind
	}{
		{`<attribute code="0" name="A" type="int8u"/>`, Mandatory},
		{`<attribute code="0" name="A" type="int8u" optional="true"/>`, Optional},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform/></attribute>`, Mandatory},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><feature name="LT"/></mandatoryConform></attribute>`, Mandatory},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><feature name="DF"/></mandatoryConform></attribute>`, Disallowed},
		{`<attribute code="0" name="A" type="int8u"><optionalConform><notTerm><feature name="DF"/></notTerm></optionalConform></attribute>`, Optional},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><andTerm><feature name="LT"/><attribute name="HoldTime"/></andTerm></mandatoryConform></attribute>`, Mandatory},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><andTerm><feature name="LT"/><command name="Off"/></andTerm></mandatoryConform></attribute>`, Disallowed},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><orTerm><feature name="DF"/><command name="On"/></orTerm></mandatoryConform></attribute>`, Mandatory},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><condition name="Matter"/></mandatoryConform></attribute>`, Mandatory},
		{`<attribute code="0" name="A" type="int8u"><provisionalConform/></attribute>`, Provisional},
		{`<attribute code="0" name="A" type="int8u"><deprecateConform/></attribute>`, Deprecated},
		{`<attribute code="0" name="A" type="int8u"><disallowConform/></attribute>`, Disallowed},
		{`<attribute code="0" name="A" type="int8u"><describedConform/></attribute>`, Described},
		// The first conformance of an otherwise which applies.
		{`<attribute code="0" name="A" type="int8u"><otherwiseConform><provisionalConform/><mandatoryConform/></otherwiseConform></attribute>`, Provisional},
		{`<attribute code="0" name="A" type="int8u"><otherwiseConform><mandatoryConform><feature name="DF"/></mandatoryConform><optionalConform/></otherwiseConform></attribute>`, Optional},
		{`<attribute code="0" name="A" type="int8u"><otherwiseConform><mandatoryConform><feature name="DF"/></mandatoryConform></otherwiseConform></attribute>`, Disallowed},
		// Comparisons with the revision, attribute values and literals.
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><greaterOrEqualTerm><revision value="current"/><revision value="5"/></greaterOrEqualTerm></mandatoryConform></attribute>`, Mandatory},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><greaterTerm><revision value="current"/><revision value="5"/></greaterTerm></mandatoryConform></attribute>`, Disallowed},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><greaterTerm><attribute name="NumberOfPrimaries"/><literal value="2"/></greaterTerm></mandatoryConform></attribute>`, Mandatory},
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><greaterTerm><attribute name="Unknown"/><literal value="0"/></greaterTerm></mandatoryConform></attribute>`, Undetermined},
		// A term an or's other term decides needs no value.
		{`<attribute code="0" name="A" type="int8u"><mandatoryConform><orTerm><feature name="LT"/><greaterTerm><attribute name="Unknown"/><literal value="0"/></greaterTerm></orTerm></mandatoryConform></attribute>`, Mandatory},
	} {
		r, err := Evaluate(definition(t, tc.xml), ctx)
		if err != nil || r.Kind != tc.want {
			t.Errorf("Evaluate(%s) = (%v, %v), want %v", tc.xml, r.Kind, err, tc.want)
		}
	}

	r, err := Evaluate(definition(t, `<feature bit="0" code="HEAT" name="Heating"><optionalConform choice="a" more="true" min="1"/></feature>`), ctx)
	if err != nil || r.Kind != Optional || r.Choice != "a" || !r.More || r.Min != 1 {
		t.Fatalf("a choice = (%+v, %v)", r, err)
	}
	if _, err := Evaluate(definition(t, `<attribute code="0" name="A" type="int8u"><mandatoryConform><feature name="LT"/><feature name="DF"/></mandatoryConform></attribute>`), ctx); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("a conformance with two terms: %v, want ErrUnsupported", err)
	}
}

func catalog(t *testing.T) *datamodel.Catalog {
	t.Helper()
	c, err := datamodel.Load()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func cluster(t *testing.T, c *datamodel.Catalog, id im.ClusterID) datamodel.Cluster {
	t.Helper()
	cl, ok := c.Cluster(id)
	if !ok {
		t.Fatalf("cluster 0x%04X is not in the catalog", uint32(id))
	}
	return cl
}

func ids(values ...uint32) map[uint32]bool {
	m := map[uint32]bool{}
	for _, v := range values {
		m[v] = true
	}
	return m
}

// TestEveryElementOfTheCatalogEvaluates evaluates the conformance of
// every feature, attribute, command and event of every cluster, and the
// requirements of every device type.
func TestEveryElementOfTheCatalogEvaluates(t *testing.T) {
	c := catalog(t)
	for _, cl := range c.Clusters {
		if _, err := Check(cl, Instance{FeatureMap: 0, Attributes: nil, Commands: nil, Events: nil, Values: nil, Conditions: nil}); err != nil {
			t.Errorf("%s: %v", cl.Name, err)
		}
	}
	for _, dt := range c.DeviceTypes {
		if _, err := Requirements(c, dt); err != nil {
			t.Errorf("%s: %v", dt.Name, err)
		}
	}
}

// onOffLight is the On/Off cluster as matter/device/cluster serves it,
// with the Lighting feature.
func onOffLight() Instance {
	return Instance{
		FeatureMap: 0x01, // LT
		Attributes: ids(0x0000, 0x4000, 0x4001, 0x4002, 0x4003, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD),
		Commands:   ids(0x00, 0x01, 0x02, 0x40, 0x41, 0x42),
		Events:     nil,
		Values:     nil,
		Conditions: nil,
	}
}

func TestCheckTheOnOffClusterOfALight(t *testing.T) {
	c := catalog(t)
	onOff := cluster(t, c, 0x0006)
	if problems, err := Check(onOff, onOffLight()); err != nil || len(problems) != 0 {
		t.Fatalf("Check(On/Off with Lighting) = %v, %v; want it to conform", problems, err)
	}

	// Without OnTime, which Lighting makes mandatory.
	in := onOffLight()
	delete(in.Attributes, 0x4001)
	problems, err := Check(onOff, in)
	if err != nil || len(problems) != 1 || problems[0].Name != "OnTime" || problems[0].Conformance != Mandatory {
		t.Fatalf("Check(without OnTime) = %v, %v", problems, err)
	}

	// Without Lighting, its attributes and commands are disallowed.
	in = onOffLight()
	in.FeatureMap = 0
	problems, err = Check(onOff, in)
	if err != nil {
		t.Fatal(err)
	}
	var disallowed []string
	for _, p := range problems {
		if p.Conformance == Disallowed {
			disallowed = append(disallowed, p.Name)
		}
	}
	slices.Sort(disallowed)
	want := []string{"GlobalSceneControl", "OffWaitTime", "OffWithEffect", "OnTime", "OnWithRecallGlobalScene", "OnWithTimedOff", "StartUpOnOff"}
	if !slices.Equal(disallowed, want) {
		t.Fatalf("disallowed without Lighting = %v, want %v", disallowed, want)
	}

	// A FeatureMap bit the cluster does not define.
	in = onOffLight()
	in.FeatureMap |= 1 << 20
	if problems, err := Check(onOff, in); err != nil || len(problems) != 1 || problems[0].Element != "feature" {
		t.Fatalf("Check(an undefined feature) = %v, %v", problems, err)
	}
}

func TestCheckAChoiceOfFeatures(t *testing.T) {
	c := catalog(t)
	thermostat := cluster(t, c, 0x0201)
	features, err := Features(thermostat)
	if err != nil || len(features) < 2 || features[0].Code != "HEAT" || features[1].Code != "COOL" {
		t.Fatalf("Thermostat features = %+v, %v", features, err)
	}
	hasChoiceProblem := func(featureMap uint32) bool {
		t.Helper()
		problems, err := Check(thermostat, Instance{FeatureMap: featureMap, Attributes: nil, Commands: nil, Events: nil, Values: nil, Conditions: nil})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range problems {
			if p.Element == "feature" && strings.Contains(p.Name, "HEAT") && strings.Contains(p.Name, "COOL") {
				return true
			}
		}
		return false
	}
	// Heating or Cooling, at least one.
	if !hasChoiceProblem(0) {
		t.Fatal("a thermostat without Heating or Cooling conforms")
	}
	for _, featureMap := range []uint32{0x01, 0x02, 0x03} {
		if hasChoiceProblem(featureMap) {
			t.Fatalf("a thermostat with FeatureMap 0x%X breaks the choice of Heating and Cooling", featureMap)
		}
	}
}

func TestRequirementsOfADimmableLight(t *testing.T) {
	c := catalog(t)
	dt, ok := c.DeviceType(0x0101)
	if !ok {
		t.Fatal("no Dimmable Light")
	}
	reqs, err := Requirements(c, dt)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]ClusterRequirement{}
	for _, r := range reqs {
		byName[r.Cluster.Name] = r
	}
	level, ok := byName["Level Control"]
	if !ok || !level.ServerRequired {
		t.Fatalf("Level Control requirement = %+v, want a required server", level)
	}
	features, err := Features(level.Cluster)
	if err != nil {
		t.Fatal(err)
	}
	ctx := Context{Features: nil, Attributes: nil, Commands: nil, Events: nil, Values: nil, Conditions: nil, Revision: level.Cluster.Revision}
	for _, f := range features {
		r, err := level.FeatureConformance(f, ctx)
		if err != nil {
			t.Fatal(err)
		}
		// The device type makes On/Off and Lighting mandatory.
		if (f.Code == "OO" || f.Code == "LT") != (r.Kind == Mandatory) {
			t.Errorf("Level Control feature %s is %v for a Dimmable Light", f.Code, r.Kind)
		}
	}
	identify, ok := byName["Identify"]
	if !ok || !slices.Contains(identify.Commands, 0x00) || !slices.Contains(identify.Attributes, 0x0000) {
		t.Fatalf("Identify requirement = %+v, want Identify and IdentifyTime", identify)
	}
	descriptor := byName["Descriptor"]
	if !slices.Contains(descriptor.Unresolved, "attribute DEVICE_TYPE_LIST") {
		t.Fatalf("Descriptor requirement = %+v, want the old name kept unresolved", descriptor)
	}
	if binding, ok := byName["Binding"]; !ok || binding.Server || binding.ServerRequired {
		t.Fatalf("Binding requirement = %+v, want neither a server nor required", binding)
	}
}

func TestEventsOfACluster(t *testing.T) {
	c := catalog(t)
	events, err := Events(cluster(t, c, 0x0028)) // Basic Information
	if err != nil || len(events) < 3 || events[0].Name != "StartUp" || events[0].ID != 0 {
		t.Fatalf("Basic Information events = %+v, %v", events, err)
	}
	r, err := Evaluate(events[0].Definition, Context{Features: nil, Attributes: nil, Commands: nil, Events: nil, Values: nil, Conditions: nil, Revision: 6})
	if err != nil || r.Kind != Mandatory {
		t.Fatalf("StartUp is %v, %v; want mandatory", r.Kind, err)
	}
}
