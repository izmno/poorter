package repocheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func root(t *testing.T) string {
	t.Helper()
	dir, err := RepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestModulePathAndSupportedGoVersion(t *testing.T) {
	dir := root(t)
	cmd := exec.Command("go", "list", "-m")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -m: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "github.com/izmno/poorter" {
		t.Fatalf("go list -m = %q, want github.com/izmno/poorter", got)
	}
	path, err := ModulePath(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if path != "github.com/izmno/poorter" {
		t.Fatalf("module path = %q", path)
	}
	version, err := GoVersion(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !SupportedGoVersion(version) {
		t.Fatalf("go.mod names Go %s, which is not a supported version", version)
	}
}

func TestPlaceholderPackageHasAPassingTest(t *testing.T) {
	dir := root(t)
	list := exec.Command("go", "test", "./...", "-list", ".")
	list.Dir = dir
	listed, err := list.CombinedOutput()
	if err != nil {
		t.Fatalf("go test ./... -list: %v\n%s", err, listed)
	}
	found := false
	for _, line := range strings.Split(string(listed), "\n") {
		if strings.HasPrefix(line, "Test") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no tests found:\n%s", listed)
	}

	self := exec.Command("go", "list", "-f", "{{.ImportPath}}")
	self.Dir = "."
	selfOut, err := self.Output()
	if err != nil {
		t.Fatalf("go list current package: %v", err)
	}
	current := strings.TrimSpace(string(selfOut))

	pkgs := exec.Command("go", "list", "-f", "{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}", "./...")
	pkgs.Dir = dir
	pkgOut, err := pkgs.Output()
	if err != nil {
		t.Fatalf("go list packages: %v", err)
	}
	ran := 0
	for _, pkg := range strings.Split(string(pkgOut), "\n") {
		pkg = strings.TrimSpace(pkg)
		if pkg == "" || pkg == current {
			continue
		}
		cmd := exec.Command("go", "test", pkg, "-count=1", "-v")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go test %s: %v\n%s", pkg, err, out)
		}
		if !strings.Contains(string(out), "=== RUN") {
			t.Fatalf("no test ran in %s:\n%s", pkg, out)
		}
		ran++
	}
	if ran == 0 && current == "" {
		t.Fatal("no test packages found")
	}
}

func TestTaskfileDefinesRequiredTasks(t *testing.T) {
	dir := root(t)
	names, err := TaskNames(filepath.Join(dir, "Taskfile.yml"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"test": false, "lint": false, "vuln": false, "check": false}
	for _, name := range names {
		if _, ok := want[name]; ok {
			want[name] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("Taskfile.yml is missing task %s", name)
		}
	}
	if err := CheckRuns(filepath.Join(dir, "Taskfile.yml")); err != nil {
		t.Fatal(err)
	}
}

func TestTaskListIncludesRequiredTasks(t *testing.T) {
	if _, err := exec.LookPath("task"); err != nil {
		t.Skip("task is not installed")
	}
	dir := root(t)
	cmd := exec.Command("task", "--list")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("task --list: %v\n%s", err, out)
	}
	text := string(out)
	for _, name := range []string{"test", "lint", "vuln", "check"} {
		if !strings.Contains(text, name) {
			t.Errorf("task --list output does not list %s:\n%s", name, text)
		}
	}
}

func TestLintConfigEnablesErrcheck(t *testing.T) {
	dir := root(t)
	names, err := EnabledLinters(filepath.Join(dir, ".golangci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, name := range names {
		if name == "errcheck" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("enabled linters %v do not include errcheck", names)
	}
}

func TestLintFlagsDiscardedError(t *testing.T) {
	if _, err := exec.LookPath("task"); err != nil {
		t.Skip("task is not installed")
	}
	if _, err := exec.LookPath("golangci-lint"); err != nil {
		t.Skip("golangci-lint is not installed")
	}
	dir := root(t)
	fixtureDir := filepath.Join(dir, "internal", "errcheckfixture")
	if err := os.MkdirAll(fixtureDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fixtureDir) })
	src := "package errcheckfixture\n\nimport \"os\"\n\nfunc DiscardError() {\n\tos.Remove(\"x\")\n}\n"
	if err := os.WriteFile(filepath.Join(fixtureDir, "unchecked.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("task", "lint")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("task lint succeeded on a discarded error:\n%s", out)
	}
	if !strings.Contains(string(out), "errcheck") {
		t.Fatalf("lint report does not name errcheck:\n%s", out)
	}
}

func TestCIWorkflowRunsOnPushAndPullRequest(t *testing.T) {
	dir := root(t)
	data, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := CIRunsRequiredChecks(string(data)); err != nil {
		t.Fatal(err)
	}
}

func TestWorkflowActionsArePinnedToCommitSHAs(t *testing.T) {
	dir := root(t)
	files, err := WorkflowFiles(filepath.Join(dir, ".github", "workflows"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no workflow files found")
	}
	foundUses := false
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "uses:") {
			foundUses = true
		}
		bad, err := UnpinnedUses(file)
		if err != nil {
			t.Fatal(err)
		}
		if len(bad) > 0 {
			t.Errorf("%s has unpinned uses: %v", file, bad)
		}
	}
	if !foundUses {
		t.Fatal("no uses: entries found in workflow files")
	}
}

func TestTagPinIsRejected(t *testing.T) {
	bad := UnpinnedUsesText("      - uses: actions/checkout@v4\n")
	if len(bad) != 1 || bad[0] != "actions/checkout@v4" {
		t.Fatalf("tag pin was not rejected: %v", bad)
	}
}

func TestWorkflowTokenIsReadOnly(t *testing.T) {
	dir := root(t)
	data, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !HasContentsRead(text) {
		t.Fatal("ci.yml does not set contents: read")
	}
	if HasWritePermission(text) {
		t.Fatal("ci.yml grants a write permission")
	}
}

func TestWritePermissionIsRejected(t *testing.T) {
	sample := "permissions:\n  contents: write\n"
	if !HasWritePermission(sample) {
		t.Fatal("write permission was not detected")
	}
}

func TestDependabotUpdatesGoModulesAndActions(t *testing.T) {
	dir := root(t)
	ecos, err := DependabotEcosystems(filepath.Join(dir, ".github", "dependabot.yml"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"gomod": false, "github-actions": false}
	for _, eco := range ecos {
		if _, ok := want[eco]; ok {
			want[eco] = true
		}
	}
	for eco, found := range want {
		if !found {
			t.Errorf("dependabot.yml is missing package-ecosystem %s", eco)
		}
	}
}
