/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package versions

import "testing"

func TestGetWazuh5VersionInfo(t *testing.T) {
	info, err := GetWazuh5VersionInfo("v5.0.0")
	if err != nil {
		t.Fatalf("5.0.0: %v", err)
	}
	if info.OpenSearchVersion != "3.6.0" || info.PrometheusExporterPluginVersion != "3.6.0.0" {
		t.Errorf("5.0.0: got %+v", info)
	}
	for _, v := range []string{"5.0.1", "5.1.0", "4.14.11", "6.0.0", "bad"} {
		if _, err := GetWazuh5VersionInfo(v); err == nil {
			t.Errorf("%s: expected an error", v)
		}
	}
}

func TestWazuh5VersionsStayOutOfV4Matrix(t *testing.T) {
	for _, v := range GetAllSupportedWazuh5Versions() {
		if _, ok := wazuhVersionMapping[v]; ok {
			t.Errorf("%s is in the Wazuh 4 matrix, which drives version-sync and the chart default", v)
		}
		if IsWazuhVersionSupported(v) {
			t.Errorf("%s must not be deployable by a WazuhCluster", v)
		}
		if !IsWazuh5VersionSupported(v) {
			t.Errorf("%s: not supported", v)
		}
	}
}
