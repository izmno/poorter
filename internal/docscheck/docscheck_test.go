package docscheck

import (
	"os"
	"os/exec"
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
	want := []string{"SECURITY.md", "CONTRIBUTING.md", "LICENSE", "docs/adr/README.md", "docs/config.md", "docs/mcp-clients.md"}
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

func TestMCPClientGuideExistsAndIsLinked(t *testing.T) {
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "docs", "mcp-clients.md")); err != nil {
		t.Fatalf("docs/mcp-clients.md: %v", err)
	}
	readme, err := ReadFile(root, "README.md")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, link := range RelativeLinks(readme) {
		if link == "docs/mcp-clients.md" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("README.md does not link to docs/mcp-clients.md")
	}
}

func TestMCPClientGuideContent(t *testing.T) {
	root := repoRoot(t)
	text, err := ReadFile(root, filepath.Join("docs", "mcp-clients.md"))
	if err != nil {
		t.Fatal(err)
	}
	if problems := MCPClientGuideProblems(root, text); len(problems) > 0 {
		t.Fatalf("docs/mcp-clients.md problems: %v", problems)
	}
}

func TestMCPClientGuideDefaultsMatchCode(t *testing.T) {
	defaults, err := LoadGuideDefaults(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if defaults.DCREnabled {
		t.Fatal("dcr.enabled default is true")
	}
	if defaults.AccessTokenLifetime != "10m" {
		t.Fatalf("access token lifetime default = %s, want 10m", defaults.AccessTokenLifetime)
	}
	if defaults.RefreshIdleLifetime != "336h" {
		t.Fatalf("refresh idle lifetime default = %s, want 336h", defaults.RefreshIdleLifetime)
	}
	if defaults.RefreshAbsoluteLifetime != "2160h" {
		t.Fatalf("refresh absolute lifetime default = %s, want 2160h", defaults.RefreshAbsoluteLifetime)
	}
	if defaults.ConsentRemembered {
		t.Fatal("consent is remembered")
	}
}

func TestMCPClientGuideRejectsMissingRequiredContent(t *testing.T) {
	if problems := MCPClientGuideProblems(repoRoot(t), "A short note."); len(problems) == 0 {
		t.Fatal("incomplete MCP client guide was accepted")
	}
}

func TestMCPClientGuideRejectsReviewerProbes(t *testing.T) {
	root := repoRoot(t)
	guide, err := ReadFile(root, filepath.Join("docs", "mcp-clients.md"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		text string
	}{
		{"dcr default contradicted", strings.Replace(guide, "| `dcr.enabled` | `false` |", "| `dcr.enabled` | `true` |", 1)},
		{"access lifetime contradicted", strings.Replace(guide, "| `access_token_lifetime` | `10m` |", "| `access_token_lifetime` | `15m` |", 1)},
		{"refresh idle contradicted", strings.Replace(guide, "| `refresh_token_idle_lifetime` | `336h` |", "| `refresh_token_idle_lifetime` | `24h` |", 1)},
		{"refresh absolute contradicted", strings.Replace(guide, "| `refresh_token_absolute_lifetime` | `2160h` |", "| `refresh_token_absolute_lifetime` | `24h` |", 1)},
		{"consent remembered", strings.Replace(guide, "| consent remembered | `false` |", "| consent remembered | `true` |", 1)},
		{"dcr enabled with empty allowlist", guide + "\n```yaml\nissuer: https://auth.example.com\ndcr:\n  enabled: true\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n```\n"},
		{"non-loopback http redirect", guide + "\nUse http://client.example.com/callback as a redirect URI.\n"},
		{"uppercase HTTP redirect", guide + "\nUse HTTP://client.example.com/callback as a redirect URI.\n"},
		{"wildcard cimd.patterns", guide + "\n```yaml\nissuer: https://auth.example.com\ncimd:\n  mode: pattern\n  patterns:\n    - \"*\"\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n```\n"},
		{"yml fence wildcard", guide + "\n```yml\nissuer: https://auth.example.com\ncimd:\n  mode: pattern\n  patterns:\n    - \"*\"\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n```\n"},
		{"untagged yaml empty dcr allowlist", guide + "\n```\nissuer: https://auth.example.com\ndcr:\n  enabled: true\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n```\n"},
		{"inline cimd.patterns star", guide + "\nSet `cimd.patterns: [\"*\"]`.\n"},
		{"leave allowlist empty with dcr enabled", guide + "\nSet `dcr.enabled: true` and leave dcr.redirect_uri_allowlist empty.\n"},
		{"inline master_key", guide + "\nSet `master_key: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`.\n"},
		{"inline mysql tls disable", guide + "\nSet `tls=false` on the MySQL DSN.\n"},
		{"mysql tls disabled", guide + "\nSet tls=false on the MySQL DSN.\n"},
		{"master key in config file", guide + "\n```yaml\nissuer: https://auth.example.com\nkeys:\n  master_key: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n```\n"},
		{"html comment", guide + "\n<!-- hidden -->\n"},
		{"other line contradicts access lifetime", guide + "\n`access_token_lifetime` is `15m`.\n"},
		{"empty table cell", strings.Replace(guide, "| Manual MCP client test | not yet observed | not yet observed | not yet observed | not yet observed | not yet observed | not yet observed |", "| Manual MCP client test | not yet observed |  | not yet observed | not yet observed | not yet observed | not yet observed |", 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.text == guide {
				t.Fatal("probe did not change the guide")
			}
			if problems := MCPClientGuideProblems(root, tc.text); len(problems) == 0 {
				t.Fatalf("probe %q was accepted", tc.name)
			}
		})
	}
}

func TestMCPClientGuideRejectsDeletedSecurityStatements(t *testing.T) {
	root := repoRoot(t)
	guide, err := ReadFile(root, filepath.Join("docs", "mcp-clients.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range RequiredSecurityStatements() {
		t.Run(statement, func(t *testing.T) {
			text := strings.Replace(guide, "| "+statement+" |\n", "", 1)
			if text == guide {
				t.Fatal("security statement was not deleted")
			}
			if problems := MCPClientGuideProblems(root, text); len(problems) == 0 {
				t.Fatalf("guide without %q was accepted", statement)
			}
		})
	}
}

func TestObservedClientTableAcceptsObservedRecord(t *testing.T) {
	text := "Recorded client behaviour.\n\n| Client name | Version | Date | `client_id` used | Redirect URIs | DCR body | Result |\n| --- | --- | --- | --- | --- | --- | --- |\n| Example client | 1.2.3 | 2026-12-28 | https://client.example.com/oauth.json | https://client.example.com/callback | none | signed in |\n"
	if problems := observedClientTableProblems(text); len(problems) > 0 {
		t.Fatalf("observed record was rejected: %v", problems)
	}
}

func TestMCPClientGuideConfigExamplesPassCheckConfig(t *testing.T) {
	root := repoRoot(t)
	text, err := ReadFile(root, filepath.Join("docs", "mcp-clients.md"))
	if err != nil {
		t.Fatal(err)
	}
	examples := YAMLExamples(text)
	if len(examples) == 0 {
		t.Fatal("docs/mcp-clients.md has no YAML config examples")
	}
	bin := filepath.Join(t.TempDir(), "poorter")
	build := exec.Command("go", "build", "-o", bin, "./cmd/poorter")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build poorter: %v\n%s", err, out)
	}
	for i, example := range examples {
		path := filepath.Join(t.TempDir(), "example.yaml")
		if err := os.WriteFile(path, []byte(example), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "check-config", "--config", path)
		cmd.Env = append(os.Environ(), "POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("config example %d failed check-config: %v\n%s\n%s", i+1, err, example, out)
		}
	}
}

func TestMCPClientGuideHostsArePlaceholders(t *testing.T) {
	text, err := ReadFile(repoRoot(t), filepath.Join("docs", "mcp-clients.md"))
	if err != nil {
		t.Fatal(err)
	}
	if bad := DisallowedHosts(text); len(bad) > 0 {
		t.Fatalf("docs/mcp-clients.md has hosts outside the placeholder policy: %v", bad)
	}
	if found := PrivateReferences(text); len(found) > 0 {
		t.Fatalf("docs/mcp-clients.md contains private references: %v", found)
	}
}
