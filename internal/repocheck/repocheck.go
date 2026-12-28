// Package repocheck holds helpers that inspect repository tooling files.
package repocheck

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	usesLine    = regexp.MustCompile(`^\s*-?\s*uses:\s*([^\s#]+)`)
	fullSHA     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	writePerm   = regexp.MustCompile(`(?m):\s*write\s*$`)
	goDirective = regexp.MustCompile(`(?m)^go\s+(\d+\.\d+)`)
)

// RepoRoot walks up from start until it finds go.mod.
func RepoRoot(start string) (string, error) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found from %s", start)
		}
		dir = parent
	}
}

// ModulePath returns the module path declared in go.mod.
func ModulePath(goMod string) (string, error) {
	data, err := os.ReadFile(goMod)
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "module ") {
			path := strings.TrimSpace(strings.TrimPrefix(line, "module "))
			if i := strings.Index(path, "//"); i >= 0 {
				path = strings.TrimSpace(path[:i])
			}
			return path, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("module path not found in %s", goMod)
}

// GoVersion returns the language version from the go directive in go.mod.
func GoVersion(goMod string) (string, error) {
	data, err := os.ReadFile(goMod)
	if err != nil {
		return "", err
	}
	m := goDirective.FindSubmatch(data)
	if m == nil {
		return "", fmt.Errorf("go version not found in %s", goMod)
	}
	return string(m[1]), nil
}

// SupportedGoVersion reports whether the running Go toolchain can build a
// module that declares version. It does not freeze a minor-version allowlist,
// so a later upgrade to a newer toolchain-supported Go version still passes.
func SupportedGoVersion(version string) bool {
	wantMajor, wantMinor, ok := parseGoMinor(version)
	if !ok {
		return false
	}
	out, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		return false
	}
	have := strings.TrimPrefix(strings.TrimSpace(string(out)), "go")
	haveMajor, haveMinor, ok := parseGoMinor(have)
	if !ok {
		return false
	}
	if wantMajor != haveMajor {
		return wantMajor < haveMajor
	}
	return wantMinor <= haveMinor
}

func parseGoMinor(version string) (int, int, bool) {
	version = strings.TrimSpace(version)
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, 0, false
	}
	return major, minor, true
}

// TaskNames returns task keys declared under tasks: in a Taskfile.
func TaskNames(taskfile string) ([]string, error) {
	data, err := os.ReadFile(taskfile)
	if err != nil {
		return nil, err
	}
	var names []string
	inTasks := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "tasks:") {
			inTasks = true
			continue
		}
		if !inTasks {
			continue
		}
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			break
		}
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") {
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), ":"))
			if name != "" && !strings.HasPrefix(name, "#") {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

// CheckRuns reports whether the check task invokes test, lint and vuln.
func CheckRuns(taskfile string) error {
	data, err := os.ReadFile(taskfile)
	if err != nil {
		return err
	}
	text := string(data)
	idx := strings.Index(text, "\n  check:")
	if idx < 0 {
		return fmt.Errorf("check task not found")
	}
	block := text[idx:]
	for _, name := range []string{"test", "lint", "vuln"} {
		if !strings.Contains(block, "task: "+name) {
			return fmt.Errorf("check task does not run %s", name)
		}
	}
	return nil
}

// EnabledLinters returns linters listed under linters.enable.
func EnabledLinters(config string) ([]string, error) {
	data, err := os.ReadFile(config)
	if err != nil {
		return nil, err
	}
	var names []string
	inEnable := false
	for _, line := range strings.Split(string(data), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "enable:" {
			inEnable = true
			continue
		}
		if !inEnable {
			continue
		}
		if strings.HasPrefix(trim, "- ") {
			names = append(names, strings.TrimSpace(strings.TrimPrefix(trim, "- ")))
			continue
		}
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		break
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no enabled linters in %s", config)
	}
	return names, nil
}

// UnpinnedUses returns uses: values that are not pinned to a full commit SHA.
func UnpinnedUses(workflow string) ([]string, error) {
	data, err := os.ReadFile(workflow)
	if err != nil {
		return nil, err
	}
	return UnpinnedUsesText(string(data)), nil
}

// UnpinnedUsesText returns uses: values in workflow text that are not SHA-pinned.
func UnpinnedUsesText(text string) []string {
	var bad []string
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") {
			continue
		}
		m := usesLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		value := m[1]
		at := strings.LastIndex(value, "@")
		if at < 0 || !fullSHA.MatchString(value[at+1:]) {
			bad = append(bad, value)
		}
	}
	return bad
}

// WorkflowFiles lists YAML files under dir.
func WorkflowFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yml" || ext == ".yaml" {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}

// HasWritePermission reports whether workflow text grants a write permission.
func HasWritePermission(text string) bool {
	return writePerm.MatchString(text)
}

// HasContentsRead reports whether workflow text sets contents: read.
func HasContentsRead(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "contents: read" {
			return true
		}
	}
	return false
}

// DependabotEcosystems returns package-ecosystem values from dependabot.yml.
func DependabotEcosystems(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ecos []string
	for _, line := range strings.Split(string(data), "\n") {
		trim := strings.TrimSpace(line)
		trim = strings.TrimPrefix(trim, "- ")
		if strings.HasPrefix(trim, "package-ecosystem:") {
			ecos = append(ecos, strings.TrimSpace(strings.TrimPrefix(trim, "package-ecosystem:")))
		}
	}
	return ecos, nil
}

// CIRunsRequiredChecks reports whether ci.yml triggers on push and pull_request
// and names the test, lint and govulncheck checks.
func CIRunsRequiredChecks(text string) error {
	if !strings.Contains(text, "\n  push:") && !strings.Contains(text, "\npush:") {
		return fmt.Errorf("workflow does not run on push")
	}
	if !strings.Contains(text, "pull_request:") {
		return fmt.Errorf("workflow does not run on pull_request")
	}
	if !strings.Contains(text, "go test") {
		return fmt.Errorf("workflow does not run tests")
	}
	if !strings.Contains(text, "task lint") && !strings.Contains(text, "golangci-lint") {
		return fmt.Errorf("workflow does not run lint")
	}
	if !strings.Contains(text, "govulncheck") {
		return fmt.Errorf("workflow does not run govulncheck")
	}
	return nil
}
