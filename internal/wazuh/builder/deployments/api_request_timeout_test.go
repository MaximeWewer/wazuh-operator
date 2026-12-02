package deployments

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// TestSeedAPIConfigWithoutRequestTimeoutIsUnchanged guards the clusters that do not set
// spec.manager.api.requestTimeoutSeconds: their seed script, hence their pod template,
// must not change, or upgrading the operator would roll every manager.
func TestSeedAPIConfigWithoutRequestTimeoutIsUnchanged(t *testing.T) {
	c := buildSeedAPIConfigInitContainer("img", 0)
	if got := c.Command[2]; got != seedAPIConfigScript {
		t.Fatalf("seed script changed without a request timeout:\n%s", got)
	}
	c = buildSeedAPIConfigInitContainer("img", 25)
	if got := c.Command[2]; !strings.HasPrefix(got, seedAPIConfigScript) || !strings.Contains(got, "request_timeout: 25") {
		t.Fatalf("seed script with a request timeout lacks the api.yaml block:\n%s", got)
	}
}

// TestAPIRequestTimeoutScript runs the api.yaml edit with bash on the Wazuh default
// api.yaml (every setting commented out), then again with another value, then on a file
// whose intervals: section was written by hand.
func TestAPIRequestTimeoutScript(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "api.yaml")
	run := func(seconds int) string {
		t.Helper()
		script := fmt.Sprintf(apiRequestTimeoutScript, seconds, seconds)
		script = strings.ReplaceAll(script, `chown 999:999 "$CONF"`, ":") // tests do not run as root
		cmd := exec.CommandContext(t.Context(), bash, "-c", "DEST="+dir+"\n"+script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("script failed: %v\n%s", err, out)
		}
		return string(out)
	}
	timeout := func() any {
		t.Helper()
		raw, err := os.ReadFile(conf)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("api.yaml is not valid YAML: %v\n%s", err, raw)
		}
		intervals, _ := doc["intervals"].(map[string]any)
		return intervals["request_timeout"]
	}

	defaults := "# host: ['0.0.0.0', '::']\n# port: 55000\n\n# intervals:\n#   request_timeout: 10\n"
	if err := os.WriteFile(conf, []byte(defaults), 0o600); err != nil {
		t.Fatal(err)
	}
	run(20)
	if got := timeout(); got != float64(20) {
		t.Fatalf("request_timeout = %v, want 20", got)
	}
	run(25)
	raw, _ := os.ReadFile(conf)
	if got := timeout(); got != float64(25) {
		t.Fatalf("request_timeout after a change = %v, want 25", got)
	}
	if n := strings.Count(string(raw), "# BEGIN wazuh-operator intervals"); n != 1 {
		t.Fatalf("operator block written %d times, want once:\n%s", n, raw)
	}
	if !strings.HasPrefix(string(raw), defaults) {
		t.Fatalf("the rest of api.yaml was altered:\n%s", raw)
	}

	manual := "intervals:\n  request_timeout: 40\n"
	if err := os.WriteFile(conf, []byte(manual), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := run(25); !strings.Contains(out, "left unmanaged") {
		t.Fatalf("no warning for a hand-written intervals: section: %q", out)
	}
	if raw, _ := os.ReadFile(conf); string(raw) != manual {
		t.Fatalf("hand-written api.yaml was modified:\n%s", raw)
	}
}
