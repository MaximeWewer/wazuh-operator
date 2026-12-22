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

package reconciler

import "testing"

func TestCustomCertChanges(t *testing.T) {
	live := map[string][]byte{"root-ca.pem": []byte("ca"), "tls.crt": []byte("leaf"), "tls.key": []byte("key")}
	for name, tc := range map[string]struct {
		desired      map[string][]byte
		wantCA, want bool
	}{
		"unchanged":    {map[string][]byte{"root-ca.pem": []byte("ca"), "tls.crt": []byte("leaf"), "tls.key": []byte("key")}, false, false},
		"leaf rotated": {map[string][]byte{"root-ca.pem": []byte("ca"), "tls.crt": []byte("new"), "tls.key": []byte("new")}, false, true},
		"CA rotated":   {map[string][]byte{"root-ca.pem": []byte("ca2"), "tls.crt": []byte("leaf"), "tls.key": []byte("key")}, true, false},
		"key removed":  {map[string][]byte{"root-ca.pem": []byte("ca"), "tls.crt": []byte("leaf")}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			ca, certs := customCertChanges(live, tc.desired)
			if ca != tc.wantCA || certs != tc.want {
				t.Fatalf("customCertChanges() = (%v, %v), want (%v, %v)", ca, certs, tc.wantCA, tc.want)
			}
		})
	}
}
