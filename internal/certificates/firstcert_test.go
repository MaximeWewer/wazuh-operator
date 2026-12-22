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

package certificates

import "testing"

func TestFirstCertPEM(t *testing.T) {
	data := map[string][]byte{"tls.crt": []byte("leaf"), "admin.crt": []byte("legacy"), "empty": {}}
	if got := FirstCertPEM(data, "tls.crt", "admin.crt"); string(got) != "leaf" {
		t.Fatalf("tls.crt first: got %q", got)
	}
	if got := FirstCertPEM(data, "node.crt", "admin.crt"); string(got) != "legacy" {
		t.Fatalf("legacy fallback: got %q", got)
	}
	if got := FirstCertPEM(data, "empty", "node.crt"); got != nil {
		t.Fatalf("no value: got %q", got)
	}
}
