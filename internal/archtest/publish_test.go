package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

func TestMainPublication(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/publish.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			If      string `yaml:"if"`
			Outputs map[string]string
			Steps   []struct{ ID, If, Run string }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	meta := workflow.Jobs["metadata"]
	var gate string
	for _, step := range meta.Steps {
		if step.ID == "baseline" {
			if step.If != "github.event_name == 'push' && github.ref == 'refs/heads/main'" {
				t.Fatal("manual dispatch must bypass the baseline check")
			}
			gate = step.Run
		}
	}
	if gate == "" || meta.Outputs["skip"] != "${{ steps.baseline.outputs.skip }}" ||
		!strings.Contains(workflow.Jobs["image"].If, "needs.metadata.outputs.skip != 'true'") {
		t.Fatal("documentation-only pushes cannot skip the image job")
	}

	// Keep the published revision fixed while pushes accumulate behind the concurrency lock.
	dir := t.TempDir()
	run := func(name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", name, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	push := func(file string) {
		t.Helper()
		path := filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("change"), 0600); err != nil {
			t.Fatal(err)
		}
		run("git", "add", file)
		run("git", "-c", "user.name=fixture", "-c", "user.email=fixture", "commit", "-qm", "push")
	}
	run("git", "init", "-q")
	push("Dockerfile")
	published := run("git", "rev-parse", "HEAD")
	push("docs/guide.md")
	const fixture = `
export GITHUB_SERVER_URL=synthetic GITHUB_REPOSITORY=example/project GITHUB_ACTOR=fixture
export GITHUB_OUTPUT=$PWD/output RUNNER_TEMP=$PWD GH_TOKEN=''
: > "$GITHUB_OUTPUT"
timeout() { shift; "$@"; }
docker() { [[ $1 == login ]]; }
gh() {
  case "$1 $2" in
    'attestation verify')
      [[ $3 == oci://*/example/project:main && $state != missing ]] || return 1
      jq -n --arg sha "$published" --arg state "$state" '
        [{verificationResult:{signature:{certificate:{sourceRepositoryDigest:$sha,
          runInvocationURI:"synthetic/example/project/actions/runs/12/attempts/1"}}}}]
        | if $state == "ambiguous" then . + . else . end' ;;
    'api repos/example/project/actions/runs/12/attempts/1')
      printf '{"path":".github/workflows/publish.yml","head_branch":"main","head_sha":"%s","status":"completed","conclusion":"%s","event":"push"}' "$published" "$state" ;;
    *) return 1 ;;
  esac
}
published=$1 state=$2
`
	check := func(state string, skip bool) {
		t.Helper()
		run("bash", "-eo", "pipefail", "-c", fixture+gate, "bash", published, state)
		output, err := os.ReadFile(filepath.Join(dir, "output"))
		if err != nil || (strings.TrimSpace(string(output)) == "skip=true") != skip {
			t.Fatalf("%s: output %q, %v; want skip=%t", state, output, err, skip)
		}
	}
	check("success", true)
	push(".release-please-manifest.json")
	check("success", true)
	check("missing", false)
	check("ambiguous", false)
	check("failure", false) // The tag moved, but publication did not finish.
	push("internal/source.go")
	push("README.md") // A pending code push was replaced or failed before moving the tag.
	check("success", false)
}
