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
	"strconv"
	"strings"
)

// Version represents a semantic version
type Version struct {
	Major int
	Minor int
	Patch int
}

// ParseVersion parses a version string like "4.9.0" into a Version struct
func ParseVersion(version string) (*Version, error) {
	// Remove any leading 'v' if present
	version = strings.TrimPrefix(version, "v")

	// Split by dots
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid version format: %s", version)
	}

	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid major version: %s", parts[0])
	}

	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid minor version: %s", parts[1])
	}

	patch := 0
	if len(parts) >= 3 {
		// Handle patch version which might have additional suffixes like "0-rc1"
		patchStr, _, _ := strings.Cut(parts[2], "-")
		patch, err = strconv.Atoi(patchStr)
		if err != nil {
			// If patch can't be parsed, default to 0
			patch = 0
		}
	}

	return &Version{
		Major: major,
		Minor: minor,
		Patch: patch,
	}, nil
}

// Compare compares two versions
// Returns: -1 if v < other, 0 if v == other, 1 if v > other
func (v *Version) Compare(other *Version) int {
	if v.Major != other.Major {
		if v.Major < other.Major {
			return -1
		}
		return 1
	}
	if v.Minor != other.Minor {
		if v.Minor < other.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != other.Patch {
		if v.Patch < other.Patch {
			return -1
		}
		return 1
	}
	return 0
}

// GreaterThanOrEqual returns true if v >= other
func (v *Version) GreaterThanOrEqual(other *Version) bool {
	return v.Compare(other) >= 0
}

// LessThan returns true if v < other
func (v *Version) LessThan(other *Version) bool {
	return v.Compare(other) < 0
}

// String returns the version as a string
func (v *Version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// WazuhToOpenSearchVersion maps Wazuh versions to corresponding OpenSearch versions
// Based on Wazuh documentation:
// - Wazuh 4.9.x uses OpenSearch 2.13.x
// - Wazuh 4.10.x-4.11.x uses OpenSearch 2.16.x
// - Wazuh 4.12.x+ uses OpenSearch 2.19.x+
func WazuhToOpenSearchVersion(wazuhVersion string) (*Version, error) {
	// First try to get exact version from the mapping table
	info, err := GetWazuhVersionInfo(wazuhVersion)
	if err == nil {
		return ParseVersion(info.OpenSearchVersion)
	}
	if info5, err5 := GetWazuh5VersionInfo(wazuhVersion); err5 == nil {
		return ParseVersion(info5.OpenSearchVersion)
	}

	// Fallback to approximate mapping for older/unknown versions
	wv, parseErr := ParseVersion(wazuhVersion)
	if parseErr != nil {
		return nil, fmt.Errorf("failed to parse Wazuh version: %w", parseErr)
	}

	// Mapping table based on Wazuh releases
	// https://documentation.wazuh.com/current/release-notes/index.html
	switch {
	case wv.Major == 4 && wv.Minor >= 12:
		// Wazuh 4.12.x+ → OpenSearch 2.19.x
		return &Version{Major: 2, Minor: 19, Patch: 1}, nil
	case wv.Major == 4 && wv.Minor >= 10:
		// Wazuh 4.10.x-4.11.x → OpenSearch 2.16.x
		return &Version{Major: 2, Minor: 16, Patch: 0}, nil
	case wv.Major == 4 && wv.Minor >= 9:
		// Wazuh 4.9.x → OpenSearch 2.13.x
		return &Version{Major: 2, Minor: 13, Patch: 0}, nil
	case wv.Major == 4 && wv.Minor >= 7:
		// Wazuh 4.7.x-4.8.x → OpenSearch 2.10.x
		return &Version{Major: 2, Minor: 10, Patch: 0}, nil
	case wv.Major == 4 && wv.Minor >= 4:
		// Wazuh 4.4.x-4.6.x → OpenSearch 2.6.x
		return &Version{Major: 2, Minor: 6, Patch: 0}, nil
	case wv.Major >= 5:
		// A 5.x release missing from the 5.x table: OpenSearch 3.x, taken as 3.0.0 so
		// that JWKS stays on the openid authenticator (>= 3.3 has the native jwt one).
		return &Version{Major: 3, Minor: 0, Patch: 0}, nil
	default:
		// Older versions → OpenSearch 1.x or earlier
		return &Version{Major: 1, Minor: 0, Patch: 0}, nil
	}
}

// HotReloadSupport represents the level of hot reload support for a version
type HotReloadSupport int

const (
	// HotReloadNotSupported indicates the version doesn't support hot reload
	HotReloadNotSupported HotReloadSupport = iota
	// HotReloadWithAPICall indicates hot reload is supported but requires API call
	// This applies to OpenSearch 2.13 - 2.18.x
	HotReloadWithAPICall
	// HotReloadAutomatic indicates fully automatic hot reload via config only
	// This applies to OpenSearch 2.19+
	HotReloadAutomatic
)

// String returns a human-readable description of the hot reload support level
func (h HotReloadSupport) String() string {
	switch h {
	case HotReloadNotSupported:
		return "not supported"
	case HotReloadWithAPICall:
		return "supported (requires API call)"
	case HotReloadAutomatic:
		return "fully automatic"
	default:
		return "unknown"
	}
}

// MinOpenSearchVersionForHotReload is the minimum OpenSearch version that supports hot reload
var MinOpenSearchVersionForHotReload = &Version{Major: 2, Minor: 13, Patch: 0}

// MinOpenSearchVersionForAutoHotReload is the minimum version for automatic hot reload
var MinOpenSearchVersionForAutoHotReload = &Version{Major: 2, Minor: 19, Patch: 0}

// MinOpenSearchVersionForJwtJwks is the first OpenSearch version whose native `jwt`
// authenticator accepts a `jwks_uri` (dynamic key retrieval). Below this, JWKS-based
// JWT validation must go through the `openid` authenticator instead (jwks_uri replaces
// openid_connect_url). See the JWT authentication backend docs (3.2 vs 3.3).
var MinOpenSearchVersionForJwtJwks = &Version{Major: 3, Minor: 3, Patch: 0}

// MinOpenSearchVersionForMultiAuthJWT is the first OpenSearch Dashboards version whose
// security plugin accepts "jwt" in a multiple authentication auth.type list. Older
// dashboards (Wazuh 4.9 to 4.11) only combine basicauth, openid and saml, and fail to
// start with "Unsupported authentication type: jwt".
var MinOpenSearchVersionForMultiAuthJWT = &Version{Major: 2, Minor: 18, Patch: 0}

// MinWazuhVersionForHotReload is the minimum Wazuh version that supports hot reload
var MinWazuhVersionForHotReload = &Version{Major: 4, Minor: 9, Patch: 0}

// GetHotReloadSupport returns the hot reload support level for a given OpenSearch version
func GetHotReloadSupport(openSearchVersion *Version) HotReloadSupport {
	if openSearchVersion == nil {
		return HotReloadNotSupported
	}

	if openSearchVersion.LessThan(MinOpenSearchVersionForHotReload) {
		return HotReloadNotSupported
	}

	if openSearchVersion.GreaterThanOrEqual(MinOpenSearchVersionForAutoHotReload) {
		return HotReloadAutomatic
	}

	return HotReloadWithAPICall
}

// GetHotReloadSupportForWazuh returns the hot reload support level for a given Wazuh version
func GetHotReloadSupportForWazuh(wazuhVersion string) (HotReloadSupport, error) {
	osVersion, err := WazuhToOpenSearchVersion(wazuhVersion)
	if err != nil {
		return HotReloadNotSupported, err
	}
	return GetHotReloadSupport(osVersion), nil
}

// SupportsHotReload returns true if the given Wazuh version supports hot reload
func SupportsHotReload(wazuhVersion string) bool {
	support, err := GetHotReloadSupportForWazuh(wazuhVersion)
	if err != nil {
		return false
	}
	return support != HotReloadNotSupported
}

// RequiresAPIReload returns true if the given Wazuh version requires API call for hot reload
func RequiresAPIReload(wazuhVersion string) bool {
	support, err := GetHotReloadSupportForWazuh(wazuhVersion)
	if err != nil {
		return false
	}
	return support == HotReloadWithAPICall
}

// SupportsAutomaticHotReload returns true if the Wazuh version supports fully automatic hot reload
func SupportsAutomaticHotReload(wazuhVersion string) bool {
	support, err := GetHotReloadSupportForWazuh(wazuhVersion)
	if err != nil {
		return false
	}
	return support == HotReloadAutomatic
}

// WazuhVersionInfo contains version information for a Wazuh release
// including the corresponding OpenSearch version and Prometheus exporter plugin version
type WazuhVersionInfo struct {
	// WazuhVersion is the Wazuh version (e.g., "4.9.0")
	WazuhVersion string
	// OpenSearchVersion is the corresponding OpenSearch version (e.g., "2.13.0")
	OpenSearchVersion string
	// PrometheusExporterPluginVersion is the OpenSearch Prometheus exporter plugin version (e.g., "2.13.0.0")
	// Format: OpenSearchVersion.PatchVersion (X.X.X.X)
	PrometheusExporterPluginVersion string
}

// wazuhVersionMapping maps Wazuh versions to OpenSearch and Prometheus exporter plugin versions
// Based on Wazuh compatibility matrix
// The plugin version format is: OpenSearchVersion.PatchVersion (e.g., 2.19.1.0)
//
// The rows between the BEGIN/END generated-mapping markers are maintained by
// hack/version-sync (run weekly by .github/workflows/version-sync.yml). New rows
// are appended automatically when a new Wazuh indexer tag ships and its matching
// OpenSearch prometheus-exporter plugin release exists. Hand-editing inside the
// markers is fine - the tool only inserts missing rows, it never rewrites yours.
var wazuhVersionMapping = map[string]WazuhVersionInfo{
	// BEGIN generated-mapping (managed by hack/version-sync - do not remove markers)
	// Wazuh 4.14.x - OpenSearch 2.19.3+
	"4.14.12": {WazuhVersion: "4.14.12", OpenSearchVersion: "2.19.8", PrometheusExporterPluginVersion: "2.19.8.0"},
	"4.14.11": {WazuhVersion: "4.14.11", OpenSearchVersion: "2.19.7", PrometheusExporterPluginVersion: "2.19.7.0"},
	"4.14.10": {WazuhVersion: "4.14.10", OpenSearchVersion: "2.19.6", PrometheusExporterPluginVersion: "2.19.6.0"},
	"4.14.9":  {WazuhVersion: "4.14.9", OpenSearchVersion: "2.19.6", PrometheusExporterPluginVersion: "2.19.6.0"},
	"4.14.8":  {WazuhVersion: "4.14.8", OpenSearchVersion: "2.19.6", PrometheusExporterPluginVersion: "2.19.6.0"},
	"4.14.7":  {WazuhVersion: "4.14.7", OpenSearchVersion: "2.19.5", PrometheusExporterPluginVersion: "2.19.5.0"},
	"4.14.6":  {WazuhVersion: "4.14.6", OpenSearchVersion: "2.19.5", PrometheusExporterPluginVersion: "2.19.5.0"},
	"4.14.5":  {WazuhVersion: "4.14.5", OpenSearchVersion: "2.19.5", PrometheusExporterPluginVersion: "2.19.5.0"},
	"4.14.4":  {WazuhVersion: "4.14.4", OpenSearchVersion: "2.19.4", PrometheusExporterPluginVersion: "2.19.4.0"},
	"4.14.3":  {WazuhVersion: "4.14.3", OpenSearchVersion: "2.19.4", PrometheusExporterPluginVersion: "2.19.4.0"},
	"4.14.2":  {WazuhVersion: "4.14.2", OpenSearchVersion: "2.19.4", PrometheusExporterPluginVersion: "2.19.4.0"},
	"4.14.1":  {WazuhVersion: "4.14.1", OpenSearchVersion: "2.19.3", PrometheusExporterPluginVersion: "2.19.3.0"},
	"4.14.0":  {WazuhVersion: "4.14.0", OpenSearchVersion: "2.19.3", PrometheusExporterPluginVersion: "2.19.3.0"},
	// Wazuh 4.13.x - OpenSearch 2.19.2
	"4.13.1": {WazuhVersion: "4.13.1", OpenSearchVersion: "2.19.2", PrometheusExporterPluginVersion: "2.19.2.0"},
	"4.13.0": {WazuhVersion: "4.13.0", OpenSearchVersion: "2.19.2", PrometheusExporterPluginVersion: "2.19.2.0"},
	// Wazuh 4.12.x - OpenSearch 2.19.1
	"4.12.0": {WazuhVersion: "4.12.0", OpenSearchVersion: "2.19.1", PrometheusExporterPluginVersion: "2.19.1.0"},
	// Wazuh 4.11.x - OpenSearch 2.16.0
	"4.11.2": {WazuhVersion: "4.11.2", OpenSearchVersion: "2.16.0", PrometheusExporterPluginVersion: "2.16.0.0"},
	"4.11.1": {WazuhVersion: "4.11.1", OpenSearchVersion: "2.16.0", PrometheusExporterPluginVersion: "2.16.0.0"},
	"4.11.0": {WazuhVersion: "4.11.0", OpenSearchVersion: "2.16.0", PrometheusExporterPluginVersion: "2.16.0.0"},
	// Wazuh 4.10.x - OpenSearch 2.16.0
	"4.10.4": {WazuhVersion: "4.10.4", OpenSearchVersion: "2.16.0", PrometheusExporterPluginVersion: "2.16.0.0"},
	"4.10.3": {WazuhVersion: "4.10.3", OpenSearchVersion: "2.16.0", PrometheusExporterPluginVersion: "2.16.0.0"},
	"4.10.2": {WazuhVersion: "4.10.2", OpenSearchVersion: "2.16.0", PrometheusExporterPluginVersion: "2.16.0.0"},
	"4.10.1": {WazuhVersion: "4.10.1", OpenSearchVersion: "2.16.0", PrometheusExporterPluginVersion: "2.16.0.0"},
	"4.10.0": {WazuhVersion: "4.10.0", OpenSearchVersion: "2.16.0", PrometheusExporterPluginVersion: "2.16.0.0"},
	// Wazuh 4.9.x - OpenSearch 2.13.0
	"4.9.2": {WazuhVersion: "4.9.2", OpenSearchVersion: "2.13.0", PrometheusExporterPluginVersion: "2.13.0.0"},
	"4.9.1": {WazuhVersion: "4.9.1", OpenSearchVersion: "2.13.0", PrometheusExporterPluginVersion: "2.13.0.0"},
	"4.9.0": {WazuhVersion: "4.9.0", OpenSearchVersion: "2.13.0", PrometheusExporterPluginVersion: "2.13.0.0"},
	// END generated-mapping
}

// GetWazuhVersionInfo returns complete version information for a given Wazuh version
// including the corresponding OpenSearch version and Prometheus exporter plugin version.
// Returns an error if the Wazuh version is not supported.
func GetWazuhVersionInfo(wazuhVersion string) (*WazuhVersionInfo, error) {
	// Normalize version (remove leading 'v' if present)
	wazuhVersion = strings.TrimPrefix(wazuhVersion, "v")

	// Direct lookup in mapping table
	if info, exists := wazuhVersionMapping[wazuhVersion]; exists {
		return &info, nil
	}

	// Try to find the closest matching version based on major.minor
	wv, err := ParseVersion(wazuhVersion)
	if err != nil {
		return nil, fmt.Errorf("invalid Wazuh version format: %s", wazuhVersion)
	}

	// Find the best match based on major.minor version
	var bestMatch *WazuhVersionInfo
	var bestMatchVersion *Version

	for verStr, info := range wazuhVersionMapping {
		mappedVer, _ := ParseVersion(verStr)
		if mappedVer == nil {
			continue
		}

		// Must match major version
		if mappedVer.Major != wv.Major {
			continue
		}

		// Must match minor version
		if mappedVer.Minor != wv.Minor {
			continue
		}

		// Select the highest patch version that doesn't exceed the requested version
		if bestMatchVersion == nil || mappedVer.Patch > bestMatchVersion.Patch {
			if mappedVer.Patch <= wv.Patch {
				infoCopy := info
				bestMatch = &infoCopy
				bestMatchVersion = mappedVer
			}
		}
	}

	if bestMatch != nil {
		// Update with the actual requested version
		bestMatch.WazuhVersion = wazuhVersion
		return bestMatch, nil
	}

	return nil, fmt.Errorf("unsupported Wazuh version %s: only versions 4.9.0 and above are supported", wazuhVersion)
}

// GetOpenSearchVersionFromWazuh maps Wazuh versions to their corresponding OpenSearch versions
// Returns: openSearchVersion (X.X.X format), error
// This is a convenience wrapper around GetWazuhVersionInfo
func GetOpenSearchVersionFromWazuh(wazuhVersion string) (string, error) {
	info, err := GetWazuhVersionInfo(wazuhVersion)
	if err != nil {
		return "", err
	}
	return info.OpenSearchVersion, nil
}

// GetPrometheusExporterPluginVersion maps Wazuh versions to their corresponding
// OpenSearch Prometheus exporter plugin versions
// Returns: pluginVersion (X.X.X.X format), error
// This is used for installing the prometheus-exporter plugin in the indexer
func GetPrometheusExporterPluginVersion(wazuhVersion string) (string, error) {
	info, err := GetWazuhVersionInfo(wazuhVersion)
	if err != nil {
		return "", err
	}
	return info.PrometheusExporterPluginVersion, nil
}

// GetPrometheusExporterDownloadURL returns the download URL for the OpenSearch Prometheus exporter plugin
// based on the Wazuh version
func GetPrometheusExporterDownloadURL(wazuhVersion string) (string, error) {
	pluginVersion, err := GetPrometheusExporterPluginVersion(wazuhVersion)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(
		"https://github.com/opensearch-project/opensearch-prometheus-exporter/releases/download/%s/prometheus-exporter-%s.zip",
		pluginVersion,
		pluginVersion,
	), nil
}

// ExtractOpenSearchVersionFromPluginVersion extracts the OpenSearch version (X.X.X) from
// the plugin version (X.X.X.X)
func ExtractOpenSearchVersionFromPluginVersion(pluginVersion string) string {
	// Split by dots and take first 3 parts
	parts := strings.Split(pluginVersion, ".")
	if len(parts) >= 3 {
		return strings.Join(parts[:3], ".")
	}
	return pluginVersion
}

// OpenSearchFeatureSupport describes feature support for an OpenSearch version
type OpenSearchFeatureSupport struct {
	// Version is the OpenSearch version
	Version string
	// SupportsHotReload indicates if hot reload is supported
	SupportsHotReload bool
	// HotReloadMethod describes how hot reload works
	HotReloadMethod string
	// SecurityAPIVersion is the security API version (1 or 2)
	SecurityAPIVersion int
	// ReloadCertAPIPath is the path for the reload certificates API
	ReloadCertAPIPath string
}

// openSearchFeatureMapping maps OpenSearch major.minor versions to their feature support
var openSearchFeatureMapping = map[string]OpenSearchFeatureSupport{
	// OpenSearch 2.19.x - Automatic hot reload via file watching
	"2.19": {
		Version:            "2.19",
		SupportsHotReload:  true,
		HotReloadMethod:    "automatic-file-watch",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "/_plugins/_security/api/ssl/certs/reload",
	},
	// OpenSearch 2.18.x - API-based hot reload
	"2.18": {
		Version:            "2.18",
		SupportsHotReload:  true,
		HotReloadMethod:    "api-call",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "/_plugins/_security/api/ssl/certs/reload",
	},
	// OpenSearch 2.17.x - API-based hot reload
	"2.17": {
		Version:            "2.17",
		SupportsHotReload:  true,
		HotReloadMethod:    "api-call",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "/_plugins/_security/api/ssl/certs/reload",
	},
	// OpenSearch 2.16.x - API-based hot reload
	"2.16": {
		Version:            "2.16",
		SupportsHotReload:  true,
		HotReloadMethod:    "api-call",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "/_plugins/_security/api/ssl/certs/reload",
	},
	// OpenSearch 2.13.x-2.15.x - API-based hot reload
	"2.15": {
		Version:            "2.15",
		SupportsHotReload:  true,
		HotReloadMethod:    "api-call",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "/_plugins/_security/api/ssl/certs/reload",
	},
	"2.14": {
		Version:            "2.14",
		SupportsHotReload:  true,
		HotReloadMethod:    "api-call",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "/_plugins/_security/api/ssl/certs/reload",
	},
	"2.13": {
		Version:            "2.13",
		SupportsHotReload:  true,
		HotReloadMethod:    "api-call",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "/_plugins/_security/api/ssl/certs/reload",
	},
	// OpenSearch 2.10.x-2.12.x - No hot reload support
	"2.12": {
		Version:            "2.12",
		SupportsHotReload:  false,
		HotReloadMethod:    "restart-required",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "",
	},
	"2.11": {
		Version:            "2.11",
		SupportsHotReload:  false,
		HotReloadMethod:    "restart-required",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "",
	},
	"2.10": {
		Version:            "2.10",
		SupportsHotReload:  false,
		HotReloadMethod:    "restart-required",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "",
	},
}

// GetOpenSearchFeatureSupport returns the feature support for a given OpenSearch version
func GetOpenSearchFeatureSupport(version string) (*OpenSearchFeatureSupport, error) {
	v, err := ParseVersion(version)
	if err != nil {
		return nil, err
	}

	// Try to find exact major.minor match
	key := fmt.Sprintf("%d.%d", v.Major, v.Minor)
	if support, exists := openSearchFeatureMapping[key]; exists {
		return &support, nil
	}

	// For versions not in the map, make reasonable assumptions
	if v.Major == 2 {
		if v.Minor >= 19 {
			// 2.19+ supports automatic hot reload
			return &OpenSearchFeatureSupport{
				Version:            version,
				SupportsHotReload:  true,
				HotReloadMethod:    "automatic-file-watch",
				SecurityAPIVersion: 2,
				ReloadCertAPIPath:  "/_plugins/_security/api/ssl/certs/reload",
			}, nil
		}
		if v.Minor >= 13 {
			// 2.13-2.18 supports API-based hot reload
			return &OpenSearchFeatureSupport{
				Version:            version,
				SupportsHotReload:  true,
				HotReloadMethod:    "api-call",
				SecurityAPIVersion: 2,
				ReloadCertAPIPath:  "/_plugins/_security/api/ssl/certs/reload",
			}, nil
		}
	}

	// Default: no hot reload support
	return &OpenSearchFeatureSupport{
		Version:            version,
		SupportsHotReload:  false,
		HotReloadMethod:    "restart-required",
		SecurityAPIVersion: 2,
		ReloadCertAPIPath:  "",
	}, nil
}

// GetHotReloadAPIPath returns the API path for certificate hot reload
// Returns empty string if hot reload is not supported via API
func GetHotReloadAPIPath(openSearchVersion string) string {
	support, err := GetOpenSearchFeatureSupport(openSearchVersion)
	if err != nil {
		return ""
	}
	return support.ReloadCertAPIPath
}

// WazuhClusterMajorVersion is the only Wazuh major a WazuhCluster deploys. Wazuh 5 is
// not an in-place upgrade of 4.x: it is deployed through its own WazuhClusterV5 kind.
const WazuhClusterMajorVersion = 4

// IsWazuhVersionSupported returns true if a WazuhCluster can deploy the given Wazuh
// version: 4.9.0 or later within the 4.x line.
func IsWazuhVersionSupported(wazuhVersion string) bool {
	v, err := ParseVersion(wazuhVersion)
	if err != nil {
		return false
	}
	return v.Major == WazuhClusterMajorVersion && v.Minor >= 9
}

// GetSupportedWazuhVersionRange returns the Wazuh version range a WazuhCluster supports
func GetSupportedWazuhVersionRange() (minVersion, maxVersion string) {
	return "4.9.0", "4.x.x"
}

// GetAllSupportedWazuhVersions returns all explicitly supported Wazuh versions
func GetAllSupportedWazuhVersions() []string {
	versions := make([]string, 0, len(wazuhVersionMapping))
	for v := range wazuhVersionMapping {
		versions = append(versions, v)
	}
	return versions
}
