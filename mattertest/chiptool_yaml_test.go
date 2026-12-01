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

//go:build unix

package mattertest

// The certification tests of the Matter SDK are YAML files which its
// Python runner, chiptool.py, plays through chip-tool's interactive
// server. MATTER_YAML_RUNNER is chiptool.py of an SDK checkout of
// chip-tool's version, with the SDK's YAML packages installed for
// MATTER_YAML_PYTHON (python3 by default); the CI job sets them up.

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cybergarage/go-matter/matter/device/cluster"
)

const (
	toolYAMLRunner = "yaml-runner"
	yamlRunnerEnv  = "MATTER_YAML_RUNNER"
	yamlPythonEnv  = "MATTER_YAML_PYTHON"
	// yamlTestTimeout bounds a test; Test_TC_OO_2_3 alone waits 308 s.
	yamlTestTimeout = 10 * time.Minute
	yamlLightPICS   = "testdata/light-pics-values"
)

// certificationTests are the certification tests of the clusters of an
// Extended Color Light which the device passes. Left out: the tests whose
// steps are all manual, Test_TC_S_2_2, which reboots the device, and
// Test_TC_LVL_2_1, Test_TC_LVL_4_1 and
// Test_TC_LVL_9_1, which read MinLevel, which the SDK 1.6.1's data model
// does not allow with the Lighting feature.
var certificationTests = []string{
	"Test_TC_OO_2_1",
	"Test_TC_OO_2_2",
	"Test_TC_OO_2_3",
	"Test_TC_OO_2_7",
	"Test_TC_LVL_2_2",
	"Test_TC_LVL_3_1",
	"Test_TC_LVL_5_1",
	"Test_TC_LVL_6_1",
	"Test_TC_CC_3_1",
	"Test_TC_CC_3_2",
	"Test_TC_CC_3_3",
	"Test_TC_CC_4_1",
	"Test_TC_CC_4_2",
	"Test_TC_CC_4_3",
	"Test_TC_CC_4_4",
	"Test_TC_CC_5_1",
	"Test_TC_CC_5_2",
	"Test_TC_CC_5_3",
	"Test_TC_CC_6_1",
	"Test_TC_CC_6_2",
	"Test_TC_CC_6_3",
	"Test_TC_CC_8_1",
	"Test_TC_I_2_1",
	"Test_TC_I_2_2",
	"Test_TC_I_2_3",
	"Test_TC_G_2_1",
	"Test_TC_G_2_4",
	"Test_TC_S_2_1",
	"Test_TC_S_2_3",
	"Test_TC_S_2_4",
}

// yamlRunner is chiptool.py and the Python which runs it.
type yamlRunner struct {
	python string
	script string
}

// lookupYAMLRunner returns the YAML runner, skipping the test when it is
// not set up, or failing it when GO_MATTER_TEST_REQUIRE lists it.
func lookupYAMLRunner(t *testing.T) *yamlRunner {
	t.Helper()
	script := os.Getenv(yamlRunnerEnv)
	if script == "" {
		if isToolRequired(toolYAMLRunner) {
			t.Fatalf("the YAML runner is required by %s: %s is not set", requireToolEnv, yamlRunnerEnv)
		}
		t.Skipf("%s is not set", yamlRunnerEnv)
	}
	python := os.Getenv(yamlPythonEnv)
	if python == "" {
		python = "python3"
	}
	return &yamlRunner{python: python, script: script}
}

// run runs a YAML test against a node chip-tool commissioned, logging its
// output, and returns whether it passed. The tests keep their own
// endpoints: 1, the light, for most; 0 and the PIXIT endpoints 1 and 2 for
// Test_TC_G_2_4.
func (r *yamlRunner) run(t *testing.T, chipTool *chipTool, test, pics string, nodeID uint64) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), yamlTestTimeout)
	defer cancel()
	args := []string{
		r.script, "tests", test,
		"--server_path", chipTool.path,
		"--server_arguments", "interactive server --storage-directory " + chipTool.storage,
		"--PICS", pics,
		"--nodeId", nodeArg(nodeID),
	}
	t.Logf("$ %s %s", r.python, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, r.python, args...)
	// The runner starts chip-tool's interactive server, on port 9002,
	// which must not outlive the test: the next one could not start its
	// own. Both are in a process group of their own, killed at the end.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second
	// The runner finds the SDK's files from its own checkout.
	cmd.Dir = filepath.Join(filepath.Dir(r.script), "..", "..", "..")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		t.Log(stripANSI(scanner.Text()))
	}
	err = cmd.Wait()
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	return err == nil
}

// TestChipToolCertification runs the certification tests of the Matter SDK
// against an Extended Color Light built with matter/device/cluster, each
// on a new device, as the SDK's CI runs each against a new app.
func TestChipToolCertification(t *testing.T) {
	lookupChipTool(t)
	runner := lookupYAMLRunner(t)
	pics, err := filepath.Abs(yamlLightPICS)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range certificationTests {
		t.Run(test, func(t *testing.T) {
			chipTool := lookupChipTool(t)
			d := startChipToolDevice(t)
			addColorLight(t, d.dev, lightEndpoint, "Extended Color Light", cluster.WithXY(), cluster.WithHueSaturation())
			// A second light, PIXIT.G.ENDPOINT2 of Test_TC_G_2_4.
			addDimmableLight(t, d.dev, lightEndpoint+1, "Dimmable Light")
			chipTool.pair(t, d.nodeID, chipToolPasscode, d.discriminator)
			if !runner.run(t, chipTool, test, pics, d.nodeID) {
				t.Errorf("%s failed", test)
			}
		})
	}
}
