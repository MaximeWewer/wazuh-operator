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

package validation

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

// CDBListValidator validates WazuhCDBList resources.
type CDBListValidator struct {
	client client.Client
}

// NewCDBListValidator creates a new CDBListValidator.
func NewCDBListValidator(c client.Client) *CDBListValidator {
	return &CDBListValidator{client: c}
}

// cdbListNameRegex allows a single name or a subdirectory path
// (e.g. "blocked-ips" or "threat-intel/blocked-ips"). Each segment is a safe
// name; leading/trailing/double slashes, ".", and ".." are rejected.
var cdbListNameRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$`)

// imageManagedCDBLists are the list files the Wazuh manager image (4.14+) copies over the
// volume on every start (0-wazuh-init, PERMANENT_DATA_EXCP), after the operator installed
// its lists: a WazuhCDBList at one of these paths would report Applied while the manager
// serves the stock file. They stay usable as the stock lists (see config.StockRulesetLists).
var imageManagedCDBLists = map[string]struct{}{
	"malicious-ioc/malicious-ip":      {},
	"malicious-ioc/malicious-domains": {},
	"malicious-ioc/malware-hashes":    {},
}

// cdbListMaxFetchTimeout caps source.timeout at the max-time of the init container fetch.
const cdbListMaxFetchTimeout = 10 * time.Minute

// Validate performs validation of a WazuhCDBList.
func (v *CDBListValidator) Validate(ctx context.Context, list *wazuhv1.WazuhCDBList) *ValidationResult {
	result := &ValidationResult{Valid: true, Errors: []string{}}
	validateCDBListName(result, list.Spec.ListName)
	validateCDBListSources(result, list)
	validateCDBListEntries(result, list)
	if src := list.Spec.Source; src != nil {
		if !strings.HasPrefix(src.URL, "http://") && !strings.HasPrefix(src.URL, "https://") {
			result.addError(fmt.Sprintf("source.url '%s' must start with http:// or https://", src.URL))
		}
		if t := src.Timeout; t != nil && (t.Duration <= 0 || t.Duration > cdbListMaxFetchTimeout) {
			result.addError(fmt.Sprintf("source.timeout '%s' must be greater than 0 and at most %s", t.Duration, cdbListMaxFetchTimeout))
		}
	}
	return result
}

// validateCDBListName checks the list name is a safe filename the image does not manage.
func validateCDBListName(result *ValidationResult, name string) {
	switch {
	case name == "":
		result.addError("listName cannot be empty")
	case len(name) > 128:
		result.addError(fmt.Sprintf("listName '%s' is too long (max 128 characters)", name))
	case !cdbListNameRegex.MatchString(name):
		result.addError(fmt.Sprintf("listName '%s' is invalid: use safe path segments (alphanumeric, '_', '-') optionally separated by single '/', with no leading/trailing/double slash or '..'", name))
	}
	if _, reserved := imageManagedCDBLists[name]; reserved {
		result.addError(fmt.Sprintf("listName '%s' is reserved: the Wazuh manager image restores its stock "+
			"etc/lists/%s on every start, overwriting the list; choose another name (e.g. '%s-custom') "+
			"and reference it from your rules", name, name, name))
	}
}

// validateCDBListSources checks exactly one content source is set.
func validateCDBListSources(result *ValidationResult, list *wazuhv1.WazuhCDBList) {
	sources := 0
	if len(list.Spec.Entries) > 0 {
		sources++
	}
	if strings.TrimSpace(list.Spec.Content) != "" {
		sources++
	}
	if list.Spec.Source != nil {
		sources++
	}
	switch sources {
	case 0:
		result.addError("exactly one content source is required: set entries, content, or source")
	case 1:
		// ok
	default:
		result.addError("entries, content, and source are mutually exclusive: set exactly one")
	}
}

// validateCDBListEntries checks the static entries, and that format and skipLines, which
// apply only to raw content or a source, are not set with them.
func validateCDBListEntries(result *ValidationResult, list *wazuhv1.WazuhCDBList) {
	for i, e := range list.Spec.Entries {
		if strings.TrimSpace(e.Key) == "" {
			result.addError(fmt.Sprintf("entries[%d].key cannot be empty", i))
			continue
		}
		if strings.ContainsAny(e.Key, ":\n\r") {
			result.addError(fmt.Sprintf("entries[%d].key '%s' must not contain ':' or newlines", i, e.Key))
		}
		if strings.ContainsAny(e.Value, "\n\r") {
			result.addError(fmt.Sprintf("entries[%d].value must not contain newlines", i))
		}
	}
	if len(list.Spec.Entries) > 0 {
		if list.Spec.Format != "" && list.Spec.Format != wazuhv1.CDBListFormatCDB {
			result.addError(fmt.Sprintf("format '%s' cannot be used with entries; use content or source", list.Spec.Format))
		}
		if list.Spec.SkipLines > 0 {
			result.addError("skipLines cannot be used with entries; use content or source")
		}
	}
}

// addError records a validation error and marks the result invalid.
func (r *ValidationResult) addError(msg string) {
	r.Valid = false
	r.Errors = append(r.Errors, msg)
}
