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

package configmaps

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/MaximeWewer/wazuh-operator/internal/utils"
)

func TestYAMLScalar(t *testing.T) {
	for in, want := range map[string]string{
		"aB3.def$x":            "aB3.def$x", // unchanged: a new rendering restarts the dashboard
		"-aB3":                 "-aB3",
		"%CcsggxpPs$1EoOPYZC9": `"%CcsggxpPs$1EoOPYZC9"`,
		"@aB3":                 `"@aB3"`,
		"*aB3":                 `"*aB3"`,
		"#aB3":                 `"#aB3"`,
		"12345":                `"12345"`,
		"":                     "",
	} {
		if got := yamlScalar(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	quoted := 0
	for range 2000 {
		p, err := utils.GenerateWazuhAPIPassword(20)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			V any `json:"v"`
		}
		if err := yaml.Unmarshal([]byte("v: "+yamlScalar(p)), &out); err != nil || out.V != p {
			t.Fatalf("%q reads back as %v (%v)", p, out.V, err)
		}
		if yamlScalar(p) != p {
			quoted++
		}
	}
	t.Logf("%d of 2000 generated passwords needed quotes", quoted)
}

// TestWazuhAppConfigScriptQuotesPassword runs the script the pod runs: it
// appends the hosts to the wazuh.yml of the image.
func TestWazuhAppConfigScriptQuotesPassword(t *testing.T) {
	script := func(password string) string {
		return NewDashboardConfigMapBuilder("c", "ns").WithAPIPassword(password).buildWazuhAppConfigScript()
	}
	if script("aB3.def$x") != script("") {
		t.Error("the script changes for a password that needs no quotes: running dashboards restart")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	for _, p := range []string{"aB3.def$x", "%CcsggxpPs$1EoOPYZC9", "@aB3", "*aB3", "#aB3", `%it's"a\b&c`} {
		file := filepath.Join(t.TempDir(), "wazuh.yml")
		body := strings.ReplaceAll(script(p), "/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml", file)
		cmd := exec.CommandContext(t.Context(), bash, "-c", body)
		cmd.Env = append(os.Environ(), "API_PASSWORD="+p)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var conf struct {
			Hosts []map[string]struct {
				Password any `json:"password"`
			} `json:"hosts"`
		}
		if err := yaml.Unmarshal(raw, &conf); err != nil || conf.Hosts[0]["default"].Password != p {
			t.Errorf("%q is not read back (%v):\n%s", p, err, raw)
		}
	}
}
