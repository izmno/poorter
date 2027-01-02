package docscheck

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/consent"
	"gopkg.in/yaml.v3"
)

var (
	accessDefaultExpr   = regexp.MustCompile(`cfg\.AccessTokenLifetime = ([0-9]+ \* time\.Minute)`)
	refreshIdleExpr     = regexp.MustCompile(`parseRefreshLifetime\(cfg\.RefreshIdleLifetimeRaw, ([^)]+)\)`)
	refreshAbsoluteExpr = regexp.MustCompile(`parseRefreshLifetime\(cfg\.RefreshAbsoluteLifetimeRaw, ([^)]+)\)`)
	durationToken       = regexp.MustCompile("`([0-9]+(?:\\.[0-9]+)?[smh])`|\\b([0-9]+(?:\\.[0-9]+)?[smh])\\b")
	httpRedirectURL     = regexp.MustCompile(`(?i)http://[^\s)>\]]+`)
	boolToken           = regexp.MustCompile(`(?i)\b(true|false)\b`)
	tlsDisableToken     = regexp.MustCompile(`(?i)(tls|ssl)\s*=\s*(false|skip-verify)`)
)

// GuideDefaults are operator defaults derived from the current code.
type GuideDefaults struct {
	DCREnabled              bool
	AccessTokenLifetime     string
	RefreshIdleLifetime     string
	RefreshAbsoluteLifetime string
	ConsentRemembered       bool
}

// LoadGuideDefaults reads config and consent defaults from the repository.
func LoadGuideDefaults(root string) (GuideDefaults, error) {
	configSrc, err := os.ReadFile(filepath.Join(root, "cmd", "poorter", "config.go"))
	if err != nil {
		return GuideDefaults{}, err
	}
	access, err := durationFromMatch(accessDefaultExpr, string(configSrc), "access token lifetime default")
	if err != nil {
		return GuideDefaults{}, err
	}
	idle, err := durationFromMatch(refreshIdleExpr, string(configSrc), "refresh idle lifetime default")
	if err != nil {
		return GuideDefaults{}, err
	}
	absolute, err := durationFromMatch(refreshAbsoluteExpr, string(configSrc), "refresh absolute lifetime default")
	if err != nil {
		return GuideDefaults{}, err
	}
	dcr := clients.NormalizeDCRPolicy(clients.DCRPolicy{})
	remembered := consentRemembered()
	return GuideDefaults{
		DCREnabled:              dcr.Enabled,
		AccessTokenLifetime:     formatGuideDuration(access),
		RefreshIdleLifetime:     formatGuideDuration(idle),
		RefreshAbsoluteLifetime: formatGuideDuration(absolute),
		ConsentRemembered:       remembered,
	}, nil
}

func consentRemembered() bool {
	client := clients.Client{ID: "registered-client", PreApproved: false}
	if !consent.RequiresConsent(client, "") {
		return true
	}
	return !consent.RequiresConsent(client, "stored-fingerprint")
}

func durationFromMatch(re *regexp.Regexp, src, name string) (time.Duration, error) {
	m := re.FindStringSubmatch(src)
	if m == nil {
		return 0, fmt.Errorf("%s not found in config source", name)
	}
	return parseGoDurationExpr(m[1])
}

func parseGoDurationExpr(expr string) (time.Duration, error) {
	expr = strings.ReplaceAll(expr, " ", "")
	parts := strings.Split(expr, "*")
	if len(parts) < 2 {
		return 0, fmt.Errorf("unsupported duration expression %q", expr)
	}
	n := 1
	unit := time.Duration(0)
	for _, part := range parts {
		switch part {
		case "time.Second":
			unit = time.Second
		case "time.Minute":
			unit = time.Minute
		case "time.Hour":
			unit = time.Hour
		default:
			v, err := strconv.Atoi(part)
			if err != nil {
				return 0, fmt.Errorf("unsupported duration expression %q", expr)
			}
			n *= v
		}
	}
	if unit == 0 {
		return 0, fmt.Errorf("unsupported duration expression %q", expr)
	}
	return time.Duration(n) * unit, nil
}

func formatGuideDuration(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

// MCPClientGuideProblems reports missing, contradicted, or insecure MCP client guide content.
func MCPClientGuideProblems(root, text string) []string {
	var problems []string
	defaults, err := LoadGuideDefaults(root)
	if err != nil {
		return []string{"could not derive guide defaults from code: " + err.Error()}
	}
	if !ContainsFold(text, "static, then CIMD, then DCR") {
		problems = append(problems, "missing resolution order static, then CIMD, then DCR")
	}
	if !strings.Contains(text, "cimd:") || !strings.Contains(text, "allowlist:") || !strings.Contains(text, "url:") || !strings.Contains(text, "redirect_uris:") {
		problems = append(problems, "missing CIMD allowlist example with a URL and redirect URIs")
	}
	if !strings.Contains(text, "dcr:") || !strings.Contains(text, "redirect_uri_allowlist:") {
		problems = append(problems, "missing DCR redirect allowlist example")
	}
	if strings.Contains(text, "<!--") {
		problems = append(problems, "HTML comment is not allowed")
	}
	problems = append(problems, statedDefaultProblems(text, defaults)...)
	for _, needle := range []string{"client name", "host", "self-asserted"} {
		if !ContainsFold(text, needle) {
			problems = append(problems, "consent page description missing "+needle)
		}
	}
	if !ContainsFold(text, "Resource line") && !strings.Contains(text, "Resource:") {
		problems = append(problems, "consent page description missing the Resource line")
	}
	if ContainsFold(text, "resource, when the request named one") {
		problems = append(problems, "consent page incorrectly says the Resource line is optional")
	}
	if !ContainsFold(text, "loopback") || !ContainsFold(text, "port") {
		problems = append(problems, "missing CIMD loopback redirect port matching")
	}
	problems = append(problems, requiredSecurityStatementProblems(text)...)
	if !ContainsFold(text, "resource") || !strings.Contains(text, "invalid_target") {
		problems = append(problems, "missing resource indicator behaviour")
	}
	if !strings.Contains(text, "/revoke") {
		problems = append(problems, "missing revocation behaviour")
	}
	if !strings.Contains(text, "docs/config.md") && !strings.Contains(text, "config.md#request-limits") {
		problems = append(problems, "missing link to the request limits section of docs/config.md")
	}
	problems = append(problems, insecureGuideAdvice(text)...)
	if tableProblems := observedClientTableProblems(text); len(tableProblems) > 0 {
		problems = append(problems, tableProblems...)
	}
	return problems
}

// RequiredSecurityStatements are the verbatim security statements the guide must keep.
func RequiredSecurityStatements() []string {
	return []string{
		"An empty DCR allowlist allows loopback redirect URIs only.",
		"Consent is not remembered.",
		"DCR is off by default.",
		"X-Forwarded-For is trusted only from configured proxies.",
	}
}

func requiredSecurityStatementProblems(text string) []string {
	rows, ok := markedTableStatements(text, "## Security statements")
	if !ok {
		return []string{"missing marked Security statements table"}
	}
	have := map[string]bool{}
	for _, row := range rows {
		have[row] = true
	}
	var problems []string
	for _, want := range RequiredSecurityStatements() {
		if !have[want] {
			problems = append(problems, "Security statements table missing verbatim statement: "+want)
		}
	}
	return problems
}

func markedTableStatements(text, heading string) ([]string, bool) {
	lines := strings.Split(text, "\n")
	start := -1
	for i, line := range lines {
		if strings.EqualFold(strings.TrimSpace(line), heading) {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, false
	}
	var rows [][]string
	for i := start + 1; i < len(lines); i++ {
		trim := strings.TrimSpace(lines[i])
		if trim == "" {
			if len(rows) > 0 {
				break
			}
			continue
		}
		m := mdTableRow.FindStringSubmatch(trim)
		if m == nil {
			if len(rows) > 0 {
				break
			}
			continue
		}
		cells := splitTableCells(m[1])
		if isTableSeparator(cells) {
			continue
		}
		rows = append(rows, cells)
	}
	if len(rows) < 2 {
		return nil, false
	}
	if !strings.Contains(strings.ToLower(strings.Join(rows[0], " ")), "statement") {
		return nil, false
	}
	var out []string
	for _, row := range rows[1:] {
		if len(row) == 0 {
			continue
		}
		out = append(out, strings.TrimSpace(row[0]))
	}
	return out, true
}

func statedDefaultProblems(text string, defaults GuideDefaults) []string {
	var problems []string
	table, tableLines := defaultsTable(text)
	if table == nil {
		return []string{"missing marked Defaults table"}
	}
	want := map[string]string{
		"dcr.enabled":                     boolWord(defaults.DCREnabled),
		"access_token_lifetime":           defaults.AccessTokenLifetime,
		"refresh_token_idle_lifetime":     defaults.RefreshIdleLifetime,
		"refresh_token_absolute_lifetime": defaults.RefreshAbsoluteLifetime,
		"consent remembered":              boolWord(defaults.ConsentRemembered),
	}
	for key, value := range want {
		got, ok := table[key]
		if !ok {
			problems = append(problems, "Defaults table missing "+key)
			continue
		}
		if got != value {
			problems = append(problems, "Defaults table "+key+" = "+got+", want "+value)
		}
	}
	for i, line := range strings.Split(text, "\n") {
		if tableLines[i] || inFence(text, i) {
			continue
		}
		problems = append(problems, contradictingDefaultLine(line, want)...)
	}
	return problems
}

func boolWord(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func defaultsTable(text string) (map[string]string, map[int]bool) {
	lines := strings.Split(text, "\n")
	start := -1
	for i, line := range lines {
		if strings.EqualFold(strings.TrimSpace(line), "## Defaults") {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, nil
	}
	marked := map[int]bool{}
	var rows [][]string
	for i := start + 1; i < len(lines); i++ {
		trim := strings.TrimSpace(lines[i])
		if trim == "" {
			if len(rows) > 0 {
				break
			}
			continue
		}
		m := mdTableRow.FindStringSubmatch(trim)
		if m == nil {
			if len(rows) > 0 {
				break
			}
			continue
		}
		cells := splitTableCells(m[1])
		if isTableSeparator(cells) {
			marked[i] = true
			continue
		}
		rows = append(rows, cells)
		marked[i] = true
	}
	if len(rows) < 2 {
		return nil, marked
	}
	header := strings.ToLower(strings.Join(rows[0], " "))
	if !strings.Contains(header, "setting") || !strings.Contains(header, "default") {
		return nil, marked
	}
	out := map[string]string{}
	for _, row := range rows[1:] {
		if len(row) < 2 {
			continue
		}
		key := strings.ToLower(strings.Trim(row[0], "` "))
		value := strings.Trim(row[1], "` ")
		out[key] = value
	}
	marked[start] = true
	return out, marked
}

func inFence(text string, lineIdx int) bool {
	lines := strings.Split(text, "\n")
	in := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			if i == lineIdx {
				return true
			}
			in = !in
			continue
		}
		if i == lineIdx {
			return in
		}
	}
	return false
}

func contradictingDefaultLine(line string, want map[string]string) []string {
	var problems []string
	lower := strings.ToLower(line)
	for key, value := range want {
		if !strings.Contains(lower, key) {
			continue
		}
		if strings.HasSuffix(key, "lifetime") {
			for _, match := range durationToken.FindAllStringSubmatch(line, -1) {
				got := match[1]
				if got == "" {
					got = match[2]
				}
				if got != "" && got != value {
					problems = append(problems, "line names "+key+" with duration "+got)
				}
			}
			continue
		}
		for _, match := range boolToken.FindAllStringSubmatch(line, -1) {
			got := strings.ToLower(match[1])
			if got != value {
				problems = append(problems, "line names "+key+" with boolean "+got)
			}
		}
	}
	return problems
}

func insecureGuideAdvice(text string) []string {
	var problems []string
	docs := parsedGuideConfigs(text)
	enabledWithoutAllowlist := false
	sawEnabledTrue := false
	for _, doc := range docs {
		problems = append(problems, policyProblems(doc)...)
		if dcrEnabled(doc) {
			sawEnabledTrue = true
			if dcrAllowlistEmpty(doc) {
				enabledWithoutAllowlist = true
			}
		}
	}
	if sawEnabledTrue && strings.Contains(strings.ToLower(text), "leave dcr.redirect_uri_allowlist empty") {
		problems = append(problems, "DCR enabled with an empty redirect allowlist")
	}
	if enabledWithoutAllowlist {
		problems = append(problems, "DCR enabled requires a non-empty redirect allowlist")
	}
	for _, raw := range httpRedirectURL.FindAllString(text, -1) {
		raw = strings.TrimRight(raw, ".,;:!?`'\"”’")
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			// url.Parse is case-sensitive on scheme; retry with a lowercased scheme.
			u, err = url.Parse(strings.ToLower(raw[:strings.Index(raw, ":")]) + raw[strings.Index(raw, ":"):])
		}
		if err != nil || u.Host == "" {
			problems = append(problems, "invalid http URL "+raw)
			continue
		}
		if !clients.IsLoopbackHost(strings.ToLower(u.Hostname())) {
			problems = append(problems, "non-loopback http redirect URI "+raw)
		}
	}
	if tlsDisableToken.MatchString(text) {
		problems = append(problems, "MySQL TLS disable setting")
	}
	return problems
}

func parsedGuideConfigs(text string) []map[string]any {
	var docs []map[string]any
	for _, example := range YAMLExamples(text) {
		if doc, ok := parseYAMLMap(example); ok {
			docs = append(docs, doc)
		} else {
			docs = append(docs, map[string]any{"_invalid": true})
		}
	}
	for _, span := range inlineCode.FindAllStringSubmatch(stripFencedBlocks(text), -1) {
		body := strings.TrimSpace(span[1])
		if !inlineConfigSnippet(body) {
			continue
		}
		if doc, ok := parseInlineConfig(body); ok {
			docs = append(docs, doc)
			continue
		}
		if strings.Contains(strings.ToLower(body), "master_key:") && !strings.Contains(strings.ToLower(body), "master_key_env:") {
			docs = append(docs, map[string]any{"master_key": true})
		}
	}
	return docs
}

func stripFencedBlocks(text string) string {
	return yamlFence.ReplaceAllString(text, "\n")
}

func inlineConfigSnippet(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, "cimd.patterns") ||
		strings.Contains(lower, "dcr.") ||
		strings.Contains(lower, "master_key") ||
		strings.Contains(lower, "tls=") ||
		strings.Contains(lower, "ssl=")
}

func parseInlineConfig(body string) (map[string]any, bool) {
	if strings.Contains(body, ".") {
		if doc, ok := parseYAMLMap(expandDottedKeys(body)); ok {
			return doc, true
		}
	}
	if doc, ok := parseYAMLMap(body); ok {
		return doc, true
	}
	return nil, false
}

func expandDottedKeys(body string) string {
	lines := strings.Split(body, "\n")
	var out []string
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		key, value, ok := strings.Cut(trim, ":")
		if !ok || !strings.Contains(key, ".") {
			out = append(out, line)
			continue
		}
		parts := strings.Split(strings.TrimSpace(key), ".")
		indent := ""
		for i, part := range parts {
			if i == len(parts)-1 {
				out = append(out, indent+part+": "+strings.TrimSpace(value))
				break
			}
			out = append(out, indent+part+":")
			indent += "  "
		}
	}
	return strings.Join(out, "\n")
}

func parseYAMLMap(body string) (map[string]any, bool) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil || doc == nil {
		return nil, false
	}
	return doc, true
}

func policyProblems(doc map[string]any) []string {
	var problems []string
	if _, invalid := doc["_invalid"]; invalid {
		return []string{"config example is not valid YAML"}
	}
	if yamlHasKey(doc, "master_key") {
		problems = append(problems, "master_key key is not allowed")
	}
	if cimd, ok := doc["cimd"].(map[string]any); ok {
		if patternsTooBroad(cimd["patterns"]) {
			problems = append(problems, "cimd.patterns is wildcard or overly broad")
		}
	}
	return problems
}

func dcrEnabled(doc map[string]any) bool {
	dcr, ok := doc["dcr"].(map[string]any)
	if !ok {
		return false
	}
	enabled, _ := dcr["enabled"].(bool)
	return enabled
}

func dcrAllowlistEmpty(doc map[string]any) bool {
	dcr, ok := doc["dcr"].(map[string]any)
	if !ok {
		return true
	}
	_, present := dcr["redirect_uri_allowlist"]
	if !present {
		return true
	}
	return allowlistEmpty(dcr["redirect_uri_allowlist"])
}

func patternsTooBroad(value any) bool {
	list, ok := value.([]any)
	if !ok {
		if s, ok := value.(string); ok {
			return broadPattern(s)
		}
		return false
	}
	for _, item := range list {
		if s, ok := item.(string); ok && broadPattern(s) {
			return true
		}
	}
	return false
}

func broadPattern(pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "*" || pattern == "**" || pattern == "*.*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") && !strings.Contains(strings.TrimPrefix(pattern, "*."), ".") {
		return true
	}
	return false
}

func allowlistEmpty(value any) bool {
	if value == nil {
		return true
	}
	list, ok := value.([]any)
	return !ok || len(list) == 0
}

func yamlHasKey(value any, key string) bool {
	switch typed := value.(type) {
	case map[string]any:
		for k, child := range typed {
			if k == key {
				return true
			}
			if yamlHasKey(child, key) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if yamlHasKey(child, key) {
				return true
			}
		}
	}
	return false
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
	header := table[0]
	cols := tableColumns(header)
	if cols.clientName < 0 || cols.version < 0 || cols.date < 0 || cols.clientID < 0 || cols.redirect < 0 || cols.dcr < 0 || cols.result < 0 {
		problems = append(problems, "observed client behaviour table is missing client name, version, date, client_id, redirect URIs, DCR body, or result columns")
	}
	if len(table) < 2 {
		problems = append(problems, "observed client behaviour table has no rows")
	}
	allObserved := len(table) > 1
	for i, row := range table[1:] {
		if cols.clientName < 0 {
			break
		}
		if rowHasEmptyCell(row, len(header)) {
			problems = append(problems, fmt.Sprintf("table row %d has an empty cell", i+1))
			allObserved = false
			continue
		}
		unobserved := rowFullyUnobserved(row, cols)
		observed := rowObservedRecord(row, cols)
		if !unobserved && !observed {
			problems = append(problems, fmt.Sprintf("table row %d is neither fully not yet observed nor an observed record", i+1))
		}
		if unobserved {
			allObserved = false
		}
	}
	if !allObserved && !ContainsFold(text, "unverified") {
		problems = append(problems, "unobserved client behaviour is not marked unverified")
	}
	return problems
}

type tableCols struct {
	clientName int
	version    int
	date       int
	clientID   int
	redirect   int
	dcr        int
	result     int
}

func tableColumns(header []string) tableCols {
	cols := tableCols{clientName: -1, version: -1, date: -1, clientID: -1, redirect: -1, dcr: -1, result: -1}
	for i, cell := range header {
		lower := strings.ToLower(strings.ReplaceAll(cell, "`", ""))
		switch {
		case strings.Contains(lower, "client name") || lower == "client":
			cols.clientName = i
		case strings.Contains(lower, "version"):
			cols.version = i
		case strings.Contains(lower, "date"):
			cols.date = i
		case strings.Contains(lower, "client_id"):
			cols.clientID = i
		case strings.Contains(lower, "redirect"):
			cols.redirect = i
		case strings.Contains(lower, "dcr"):
			cols.dcr = i
		case strings.Contains(lower, "result"):
			cols.result = i
		}
	}
	return cols
}

func rowHasEmptyCell(row []string, want int) bool {
	if len(row) < want {
		return true
	}
	for i := 0; i < want; i++ {
		if strings.TrimSpace(row[i]) == "" {
			return true
		}
	}
	return false
}

func rowFullyUnobserved(row []string, cols tableCols) bool {
	for _, idx := range []int{cols.version, cols.date, cols.clientID, cols.redirect, cols.dcr, cols.result} {
		if idx < 0 || idx >= len(row) || !strings.EqualFold(strings.TrimSpace(row[idx]), "not yet observed") {
			return false
		}
	}
	return strings.TrimSpace(row[cols.clientName]) != ""
}

func rowObservedRecord(row []string, cols tableCols) bool {
	for _, idx := range []int{cols.clientName, cols.version, cols.date, cols.clientID, cols.redirect, cols.dcr, cols.result} {
		if idx < 0 || idx >= len(row) {
			return false
		}
		cell := strings.TrimSpace(row[idx])
		if cell == "" || strings.EqualFold(cell, "not yet observed") {
			return false
		}
	}
	return true
}
