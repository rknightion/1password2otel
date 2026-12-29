package archtest

import (
	"os"
	"slices"
	"testing"

	"go.yaml.in/yaml/v4"
)

func TestArmAutomergeWorkflowRunReleaseBranches(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/arm-automerge.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		On struct {
			WorkflowRun struct {
				Branches []string `yaml:"branches"`
			} `yaml:"workflow_run"`
		} `yaml:"on"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	want := []string{"release-please--**"}
	if got := workflow.On.WorkflowRun.Branches; !slices.Equal(got, want) {
		t.Errorf("arm-automerge workflow_run.branches = %q; want %q", got, want)
	}
}
