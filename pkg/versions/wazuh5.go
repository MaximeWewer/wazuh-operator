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

import (
	"fmt"
	"sort"
	"strings"
)

// WazuhClusterV5MajorVersion is the only Wazuh major a WazuhClusterV5 deploys.
const WazuhClusterV5MajorVersion = 5

// wazuh5VersionMapping lists the Wazuh 5 releases a WazuhClusterV5 can deploy. It is kept
// apart from wazuhVersionMapping on purpose: hack/version-sync and the chart default
// version read that table, and they must stay on Wazuh 4 (see docs/dev/architecture/wazuh-v5-plan.md).
var wazuh5VersionMapping = map[string]WazuhVersionInfo{
	"5.0.0": {WazuhVersion: "5.0.0", OpenSearchVersion: "3.6.0", PrometheusExporterPluginVersion: "3.6.0.0"},
}

// GetWazuh5VersionInfo returns the version information of a Wazuh 5 release. Unlike
// GetWazuhVersionInfo it never falls back to a neighboring release: a WazuhClusterV5
// only deploys versions that were checked.
func GetWazuh5VersionInfo(wazuhVersion string) (*WazuhVersionInfo, error) {
	wazuhVersion = strings.TrimPrefix(wazuhVersion, "v")
	info, ok := wazuh5VersionMapping[wazuhVersion]
	if !ok {
		return nil, fmt.Errorf("unsupported Wazuh 5 version %q (supported: %s)",
			wazuhVersion, strings.Join(GetAllSupportedWazuh5Versions(), ", "))
	}
	return &info, nil
}

// IsWazuh5VersionSupported reports whether a WazuhClusterV5 can deploy the version.
func IsWazuh5VersionSupported(wazuhVersion string) bool {
	_, err := GetWazuh5VersionInfo(wazuhVersion)
	return err == nil
}

// GetAllSupportedWazuh5Versions returns the supported Wazuh 5 versions, sorted.
func GetAllSupportedWazuh5Versions() []string {
	out := make([]string, 0, len(wazuh5VersionMapping))
	for v := range wazuh5VersionMapping {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
