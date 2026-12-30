package docscheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func TestREADMEDescribesTheProject(t *testing.T) {
	text, err := ReadFile(repoRoot(t), "README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "MCP servers and small apps") {
		t.Fatal(`README.md is missing the audience phrase "MCP servers and small apps"`)
	}
	if !HasHeading(text, "Goals") {
		t.Fatal("README.md is missing a Goals section")
	}
	if !HasHeading(text, "v1 non-goals") {
		t.Fatal("README.md is missing a v1 non-goals section")
	}
	if !HasHeading(text, "Status") {
		t.Fatal("README.md is missing a Status section")
	}
	for _, cmd := range []string{"serve", "migrate", "keys", "check-config", "user"} {
		if !strings.Contains(text, cmd) {
			t.Errorf("README.md does not name planned command %s", cmd)
		}
	}
}

func TestREADMELinksTheOtherDocuments(t *testing.T) {
	text, err := ReadFile(repoRoot(t), "README.md")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"SECURITY.md", "CONTRIBUTING.md", "LICENSE", "docs/adr/README.md"}
	links := RelativeLinks(text)
	for _, target := range want {
		found := false
		for _, link := range links {
			if link == target {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("README.md does not link to %s", target)
		}
	}
}

func TestRelativeDocumentationLinksResolve(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range ChangeDocs() {
		text, err := ReadFile(root, rel)
		if err != nil {
			t.Fatal(err)
		}
		missing, err := MissingRelativeLinks(root, rel, text)
		if err != nil {
			t.Fatal(err)
		}
		if len(missing) > 0 {
			t.Errorf("%s has relative links to missing files: %v", rel, missing)
		}
	}
}

func TestMissingRelativeLinkIsReported(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("[gone](missing.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing, err := MissingRelativeLinks(root, "README.md", "[gone](missing.md)\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 1 || missing[0] != "missing.md" {
		t.Fatalf("missing relative link was not reported: %v", missing)
	}
}

func TestSecurityPolicy(t *testing.T) {
	text, err := ReadFile(repoRoot(t), "SECURITY.md")
	if err != nil {
		t.Fatal(err)
	}
	if problems := SecurityPolicyProblems(text); len(problems) > 0 {
		t.Fatalf("SECURITY.md problems: %v", problems)
	}
}

func TestSecurityPolicyRejectsMissingRequiredContent(t *testing.T) {
	cases := []string{
		"Report issues on the advisory page. A response arrives within 7 days. https://github.com/izmno/poorter/security/advisories/new", // pragma: allowlist secret
		"Use GitHub private vulnerability reporting. A response arrives within 7 days.",
		"Use GitHub private vulnerability reporting. [Report](https://github.com/izmno/poorter/security/advisories/new)", // pragma: allowlist secret
	}
	for _, text := range cases {
		if problems := SecurityPolicyProblems(text); len(problems) == 0 {
			t.Errorf("incomplete security policy was accepted:\n%s", text)
		}
	}
}

func TestSecurityPolicyRejectsEmailAndMailto(t *testing.T) {
	base := "Use GitHub private vulnerability reporting. [Report](https://github.com/izmno/poorter/security/advisories/new) within 7 days.\n" // pragma: allowlist secret
	withEmail := base + "Write to security@example.com.\n"
	if problems := SecurityPolicyProblems(withEmail); len(problems) == 0 {
		t.Fatal("security policy with an email address was accepted")
	}
	withMailto := base + "[mail](mailto:security@example.com)\n"
	if problems := SecurityPolicyProblems(withMailto); len(problems) == 0 {
		t.Fatal("security policy with a mailto link was accepted")
	}
}

func TestContributingGuide(t *testing.T) {
	text, err := ReadFile(repoRoot(t), "CONTRIBUTING.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "task check") {
		t.Fatal("CONTRIBUTING.md does not name task check")
	}
	if !ContainsFold(text, "MIT") {
		t.Fatal("CONTRIBUTING.md does not say contributions are under MIT")
	}
	if !ContainsFold(text, "no CLA") {
		t.Fatal("CONTRIBUTING.md does not say there is no CLA")
	}
}

func TestADRIndexListsADRFiles(t *testing.T) {
	root := repoRoot(t)
	text, err := ReadFile(root, filepath.Join("docs", "adr", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	unlisted, err := UnlistedADRs(root, text)
	if err != nil {
		t.Fatal(err)
	}
	if len(unlisted) > 0 {
		t.Fatalf("ADR index does not list: %v", unlisted)
	}
}

func TestADRTemplateSections(t *testing.T) {
	text, err := ReadFile(repoRoot(t), filepath.Join("docs", "adr", "template.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Status", "Context", "Decision", "Consequences"} {
		if !HasHeading(text, name) {
			t.Errorf("template.md is missing heading %s", name)
		}
	}
}

func TestDocumentationHostsArePlaceholders(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range ChangeDocs() {
		text, err := ReadFile(root, rel)
		if err != nil {
			t.Fatal(err)
		}
		if bad := DisallowedHosts(text); len(bad) > 0 {
			t.Errorf("%s has hosts outside the placeholder policy: %v", rel, bad)
		}
	}
}

func TestHostOutsideExampleIsRejected(t *testing.T) {
	if HostAllowed("https://docs.example.net/guide") {
		t.Fatal("host outside example.com was allowed")
	}
	if bad := DisallowedHosts("See https://docs.example.net/guide"); len(bad) != 1 {
		t.Fatalf("disallowed host was not reported: %v", bad)
	}
	if !HostAllowed("https://auth.example.com") {
		t.Fatal("placeholder host was rejected")
	}
	if !HostAllowed("https://github.com/izmno/poorter/security/advisories/new") { // pragma: allowlist secret
		t.Fatal("project repository URL was rejected")
	}
}

func TestDocumentationHasNoPrivateReferences(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range ChangeDocs() {
		text, err := ReadFile(root, rel)
		if err != nil {
			t.Fatal(err)
		}
		if found := PrivateReferences(text); len(found) > 0 {
			t.Errorf("%s contains private references: %v", rel, found)
		}
	}
}

func TestPrivateReferenceIsRejected(t *testing.T) {
	sample := "See the notion workspace for the plan."
	if found := PrivateReferences(sample); len(found) == 0 {
		t.Fatal("private wiki reference was not reported")
	}
	if HostAllowed("https://wiki.example.net/plan") {
		t.Fatal("host outside the placeholder policy was allowed")
	}
}

func TestLicenceFileIsMIT(t *testing.T) {
	text, err := ReadFile(repoRoot(t), "LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, "MIT License\n") {
		t.Fatal("LICENSE is not the MIT licence text")
	}
}
