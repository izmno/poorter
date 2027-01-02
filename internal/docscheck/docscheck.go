// Package docscheck inspects repository documentation.
package docscheck

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	mdLink     = regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)
	httpURL    = regexp.MustCompile(`https?://[^\s)>\]]+`)
	emailAddr  = regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`)
	mailtoLink = regexp.MustCompile(`(?i)mailto:`)
	heading    = regexp.MustCompile(`(?m)^#{1,6}\s+(.+?)\s*$`)
	adrFile    = regexp.MustCompile(`^[0-9]{4}-.+\.md$`)
	yamlFence  = regexp.MustCompile("(?s)```yaml\\n(.*?)```")
	mdTableRow = regexp.MustCompile(`(?m)^\|(.+)\|$`)
)

// ChangeDocs returns the documentation files maintained with the project docs.
func ChangeDocs() []string {
	return []string{
		"README.md",
		"SECURITY.md",
		"CONTRIBUTING.md",
		filepath.Join("docs", "adr", "README.md"),
		filepath.Join("docs", "adr", "template.md"),
		filepath.Join("docs", "mcp-clients.md"),
	}
}

// ReadFile reads a repository file relative to root.
func ReadFile(root, rel string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// MarkdownLinks returns link targets from Markdown text.
func MarkdownLinks(text string) []string {
	matches := mdLink.FindAllStringSubmatch(text, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, strings.TrimSpace(m[1]))
	}
	return out
}

// RelativeLinks returns Markdown targets that point at repository files.
func RelativeLinks(text string) []string {
	var out []string
	for _, target := range MarkdownLinks(text) {
		if isRelativeTarget(target) {
			out = append(out, target)
		}
	}
	return out
}

func isRelativeTarget(target string) bool {
	if target == "" || strings.HasPrefix(target, "#") {
		return false
	}
	lower := strings.ToLower(target)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "mailto:") {
		return false
	}
	return true
}

// MissingRelativeLinks resolves relative Markdown links from relFile and
// returns those whose target file does not exist.
func MissingRelativeLinks(root, relFile, text string) ([]string, error) {
	base := filepath.Dir(filepath.Join(root, relFile))
	var missing []string
	for _, target := range RelativeLinks(text) {
		path := target
		if i := strings.Index(path, "#"); i >= 0 {
			path = path[:i]
		}
		if path == "" {
			continue
		}
		resolved := filepath.Clean(filepath.Join(base, path))
		if _, err := os.Stat(resolved); err != nil {
			if os.IsNotExist(err) {
				missing = append(missing, target)
				continue
			}
			return nil, err
		}
	}
	return missing, nil
}

// HTTPURLs returns http and https URLs found in text.
func HTTPURLs(text string) []string {
	raw := httpURL.FindAllString(text, -1)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		out = append(out, strings.TrimRight(item, ".,;:!?`'\"”’"))
	}
	return out
}

// HostAllowed reports whether rawURL uses a placeholder host or the public
// project repository URL.
func HostAllowed(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "example.com" || strings.HasSuffix(host, ".example.com") {
		return true
	}
	if host != "github.com" {
		return false
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	return path == "/izmno/poorter" || strings.HasPrefix(path, "/izmno/poorter/") // pragma: allowlist secret
}

// DisallowedHosts returns URLs in text whose hosts are not allowed.
func DisallowedHosts(text string) []string {
	var bad []string
	for _, raw := range HTTPURLs(text) {
		if !HostAllowed(raw) {
			bad = append(bad, raw)
		}
	}
	return bad
}

// EmailAddresses returns email addresses found in text.
func EmailAddresses(text string) []string {
	return emailAddr.FindAllString(text, -1)
}

// HasMailto reports whether text contains a mailto: link.
func HasMailto(text string) bool {
	return mailtoLink.MatchString(text)
}

// Headings returns Markdown heading texts.
func Headings(text string) []string {
	matches := heading.FindAllStringSubmatch(text, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, strings.TrimSpace(m[1]))
	}
	return out
}

// HasHeading reports whether text contains a heading equal to name, ignoring case.
func HasHeading(text, name string) bool {
	want := strings.ToLower(strings.TrimSpace(name))
	for _, h := range Headings(text) {
		if strings.ToLower(h) == want {
			return true
		}
	}
	return false
}

// ContainsFold reports whether text contains substr, ignoring case.
func ContainsFold(text, substr string) bool {
	return strings.Contains(strings.ToLower(text), strings.ToLower(substr))
}

// ADRFiles lists numbered ADR Markdown files in docs/adr.
func ADRFiles(root string) ([]string, error) {
	dir := filepath.Join(root, "docs", "adr")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if adrFile.MatchString(name) {
			files = append(files, name)
		}
	}
	return files, nil
}

// UnlistedADRs returns ADR files that are not linked from the index.
func UnlistedADRs(root, indexText string) ([]string, error) {
	files, err := ADRFiles(root)
	if err != nil {
		return nil, err
	}
	linked := map[string]bool{}
	for _, target := range RelativeLinks(indexText) {
		path := target
		if i := strings.Index(path, "#"); i >= 0 {
			path = path[:i]
		}
		linked[filepath.Base(path)] = true
	}
	var missing []string
	for _, name := range files {
		if !linked[name] {
			missing = append(missing, name)
		}
	}
	return missing, nil
}

// PrivateReferenceNeedles are public-repo hygiene strings that must not appear
// in documentation.
func PrivateReferenceNeedles() []string {
	return []string{"notion.so", "notion.site", "app.notion.com"}
}

// PrivateReferences returns hygiene needles found in text.
func PrivateReferences(text string) []string {
	lower := strings.ToLower(text)
	var found []string
	if strings.Contains(lower, "notion") {
		found = append(found, "notion")
	}
	for _, needle := range PrivateReferenceNeedles() {
		if strings.Contains(lower, needle) && needle != "notion" {
			found = append(found, needle)
		}
	}
	return found
}

// SecurityPolicyProblems reports missing required security-policy content and
// forbidden contact details.
func SecurityPolicyProblems(text string) []string {
	var problems []string
	if !strings.Contains(text, "GitHub private vulnerability reporting") {
		problems = append(problems, `missing phrase "GitHub private vulnerability reporting"`)
	}
	want := "https://github.com/izmno/poorter/security/advisories/new" // pragma: allowlist secret
	found := false
	for _, target := range MarkdownLinks(text) {
		if target == want {
			found = true
			break
		}
	}
	if !found {
		problems = append(problems, "missing advisory link")
	}
	if !strings.Contains(text, "within 7 days") {
		problems = append(problems, `missing phrase "within 7 days"`)
	}
	if emails := EmailAddresses(text); len(emails) > 0 {
		problems = append(problems, fmt.Sprintf("email addresses: %v", emails))
	}
	if HasMailto(text) {
		problems = append(problems, "mailto link")
	}
	return problems
}

// YAMLExamples returns fenced YAML blocks from Markdown text.
func YAMLExamples(text string) []string {
	matches := yamlFence.FindAllStringSubmatch(text, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, strings.TrimSpace(m[1])+"\n")
	}
	return out
}

// MarkdownTables returns Markdown tables as rows of cells.
func MarkdownTables(text string) [][][]string {
	lines := strings.Split(text, "\n")
	var tables [][][]string
	var current [][]string
	flush := func() {
		if len(current) > 0 {
			tables = append(tables, current)
			current = nil
		}
	}
	for _, line := range lines {
		m := mdTableRow.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			flush()
			continue
		}
		cells := splitTableCells(m[1])
		if isTableSeparator(cells) {
			continue
		}
		current = append(current, cells)
	}
	flush()
	return tables
}

func splitTableCells(row string) []string {
	parts := strings.Split(row, "|")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		out = append(out, strings.TrimSpace(part))
	}
	return out
}

func isTableSeparator(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, cell := range cells {
		trim := strings.Trim(cell, ":- ")
		if trim != "" {
			return false
		}
		if !strings.Contains(cell, "-") {
			return false
		}
	}
	return true
}

// MCPClientGuideProblems reports missing required MCP client guide content.
func MCPClientGuideProblems(text string) []string {
	var problems []string
	if !ContainsFold(text, "static, then CIMD, then DCR") {
		problems = append(problems, "missing resolution order static, then CIMD, then DCR")
	}
	if !strings.Contains(text, "cimd:") || !strings.Contains(text, "allowlist:") || !strings.Contains(text, "url:") || !strings.Contains(text, "redirect_uris:") {
		problems = append(problems, "missing CIMD allowlist example with a URL and redirect URIs")
	}
	if !strings.Contains(text, "dcr:") || !strings.Contains(text, "redirect_uri_allowlist:") {
		problems = append(problems, "missing DCR redirect allowlist example")
	}
	if !ContainsFold(text, "dcr.enabled") || !strings.Contains(text, "false") {
		problems = append(problems, "missing statement that DCR is off by default")
	}
	for _, needle := range []string{"client name", "host", "self-asserted"} {
		if !ContainsFold(text, needle) {
			problems = append(problems, "consent page description missing "+needle)
		}
	}
	if !ContainsFold(text, "Consent is not remembered") {
		problems = append(problems, "missing statement that consent is not remembered")
	}
	if !strings.Contains(text, "10m") || !strings.Contains(text, "336h") || !strings.Contains(text, "2160h") {
		problems = append(problems, "missing token lifetimes")
	}
	if !ContainsFold(text, "resource") || !strings.Contains(text, "invalid_target") {
		problems = append(problems, "missing resource indicator behaviour")
	}
	if !strings.Contains(text, "/revoke") {
		problems = append(problems, "missing revocation behaviour")
	}
	if tableProblems := observedClientTableProblems(text); len(tableProblems) > 0 {
		problems = append(problems, tableProblems...)
	}
	return problems
}

func observedClientTableProblems(text string) []string {
	var problems []string
	var table [][]string
	for _, candidate := range MarkdownTables(text) {
		if len(candidate) == 0 {
			continue
		}
		header := strings.ToLower(strings.Join(candidate[0], " "))
		if strings.Contains(header, "client_id") && strings.Contains(header, "redirect") && strings.Contains(header, "dcr") {
			table = candidate
			break
		}
	}
	if table == nil {
		return []string{"missing observed client behaviour table with client_id, redirect URIs and DCR body columns"}
	}
	if len(table) < 2 {
		problems = append(problems, "observed client behaviour table has no rows")
	}
	for i, row := range table[1:] {
		joined := strings.ToLower(strings.Join(row, " "))
		if !strings.Contains(joined, "not yet observed") {
			problems = append(problems, fmt.Sprintf("table row %d is not marked not yet observed", i+1))
		}
	}
	if !ContainsFold(text, "unverified") {
		problems = append(problems, "recorded client behaviour is not marked unverified")
	}
	return problems
}
