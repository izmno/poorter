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
	durationToken       = regexp.MustCompile("`([0-9]+(?:\\.[0-9]+)?[smh])`")
	httpRedirectURL     = regexp.MustCompile(`http://[^\s)>\]]+`)
	masterKeyField      = regexp.MustCompile(`(?m)^\s*master_key\s*:`)
	disableTLS          = regexp.MustCompile(`(?i)(tls\s*=\s*false|tls\s*=\s*skip-verify|ssl\s*=\s*false|ssl\s*=\s*skip-verify|disable(?:d)?\s+(?:mysql\s+)?tls|tls\s+disabled)`)
	wildcardPattern     = regexp.MustCompile(`(?m)(?:cimd\.patterns|patterns:)\s*(?:\n\s*-\s*)?["']?\*["']?`)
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
	if !ContainsFold(text, "empty allowlist") || !ContainsFold(text, "loopback") {
		problems = append(problems, "missing statement that an empty DCR allowlist allows loopback redirect URIs only")
	}
	if !ContainsFold(text, "resource") || !strings.Contains(text, "invalid_target") {
		problems = append(problems, "missing resource indicator behaviour")
	}
	if !strings.Contains(text, "/revoke") {
		problems = append(problems, "missing revocation behaviour")
	}
	if !strings.Contains(text, "docs/config.md") && !strings.Contains(text, "config.md#request-limits") {
		problems = append(problems, "missing link to the request limits section of docs/config.md")
	}
	if !ContainsFold(text, "forwarded-for") && !ContainsFold(text, "X-Forwarded-For") {
		problems = append(problems, "missing forwarded-for trust statement")
	}
	if !ContainsFold(text, "trusted prox") {
		problems = append(problems, "missing statement that forwarded-for is trusted only from configured proxies")
	}
	problems = append(problems, insecureGuideAdvice(text)...)
	if tableProblems := observedClientTableProblems(text); len(tableProblems) > 0 {
		problems = append(problems, tableProblems...)
	}
	return problems
}

func statedDefaultProblems(text string, defaults GuideDefaults) []string {
	var problems []string
	wantDCR := "false"
	if defaults.DCREnabled {
		wantDCR = "true"
	}
	if !dcrDefaultStated(text, wantDCR) {
		problems = append(problems, "guide does not state that dcr.enabled defaults to "+wantDCR)
	}
	if dcrDefaultStated(text, invertBoolWord(wantDCR)) {
		problems = append(problems, "guide contradicts the dcr.enabled default")
	}
	problems = append(problems, lifetimeDefaultProblems(text, "access_token_lifetime", defaults.AccessTokenLifetime)...)
	problems = append(problems, lifetimeDefaultProblems(text, "refresh_token_idle_lifetime", defaults.RefreshIdleLifetime)...)
	problems = append(problems, lifetimeDefaultProblems(text, "refresh_token_absolute_lifetime", defaults.RefreshAbsoluteLifetime)...)
	if defaults.ConsentRemembered {
		if !ContainsFold(text, "consent is remembered") || ContainsFold(text, "consent is not remembered") {
			problems = append(problems, "guide does not state that consent is remembered")
		}
	} else {
		if !ContainsFold(text, "Consent is not remembered") {
			problems = append(problems, "guide does not state that consent is not remembered")
		}
		if consentRememberedClaim(text) {
			problems = append(problems, "guide contradicts that consent is not remembered")
		}
	}
	return problems
}

func dcrDefaultStated(text, value string) bool {
	lower := strings.ToLower(text)
	needle := "dcr.enabled"
	for {
		i := strings.Index(lower, needle)
		if i < 0 {
			return false
		}
		window := lower[i:]
		if len(window) > 80 {
			window = window[:80]
		}
		if strings.Contains(window, "default") && strings.Contains(window, value) {
			return true
		}
		lower = lower[i+len(needle):]
	}
}

func invertBoolWord(value string) string {
	if value == "true" {
		return "false"
	}
	return "true"
}

func lifetimeDefaultProblems(text, key, want string) []string {
	var problems []string
	lower := strings.ToLower(text)
	idx := strings.Index(lower, strings.ToLower(key))
	if idx < 0 {
		return []string{"guide does not name " + key}
	}
	window := text[idx:]
	if end := strings.Index(window, "\n"); end >= 0 {
		window = window[:end]
	}
	if next := nextLifetimeKey(window, key); next >= 0 {
		window = window[:next]
	}
	if !strings.Contains(strings.ToLower(window), "default") || !strings.Contains(window, "`"+want+"`") {
		problems = append(problems, key+" default is not stated as "+want)
	}
	for _, match := range durationToken.FindAllStringSubmatch(window, -1) {
		got := match[1]
		if got == want {
			continue
		}
		if key == "access_token_lifetime" && got == "1m" {
			continue
		}
		problems = append(problems, key+" states a contradicting duration "+got)
	}
	return problems
}

func nextLifetimeKey(window, key string) int {
	lower := strings.ToLower(window)
	best := -1
	for _, other := range []string{"access_token_lifetime", "refresh_token_idle_lifetime", "refresh_token_absolute_lifetime"} {
		if other == key {
			continue
		}
		if i := strings.Index(lower, other); i > 0 && (best < 0 || i < best) {
			best = i
		}
	}
	return best
}

func consentRememberedClaim(text string) bool {
	lower := strings.ToLower(text)
	for {
		i := strings.Index(lower, "consent is remembered")
		if i < 0 {
			return false
		}
		if i >= 4 && lower[i-4:i] == "not " {
			lower = lower[i+len("consent is remembered"):]
			continue
		}
		return true
	}
}

func insecureGuideAdvice(text string) []string {
	var problems []string
	for _, example := range YAMLExamples(text) {
		problems = append(problems, insecureYAMLExample(example)...)
	}
	for _, raw := range httpRedirectURL.FindAllString(text, -1) {
		raw = strings.TrimRight(raw, ".,;:!?`'\"”’")
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			problems = append(problems, "invalid http URL "+raw)
			continue
		}
		if !clients.IsLoopbackHost(u.Hostname()) {
			problems = append(problems, "non-loopback http redirect URI "+raw)
		}
	}
	if wildcardPattern.MatchString(text) {
		problems = append(problems, "wildcard cimd.patterns advice")
	}
	if disableTLS.MatchString(text) {
		problems = append(problems, "advice that disables MySQL TLS")
	}
	if masterKeyField.MatchString(text) {
		problems = append(problems, "master key written in a config file")
	}
	if recommendsEmptyDCRAllowlist(text) {
		problems = append(problems, "advice to enable DCR with an empty allowlist")
	}
	return problems
}

func insecureYAMLExample(example string) []string {
	var problems []string
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(example), &doc); err != nil {
		return []string{"config example is not valid YAML"}
	}
	if dcr, ok := doc["dcr"].(map[string]any); ok {
		enabled, _ := dcr["enabled"].(bool)
		if enabled && allowlistEmpty(dcr["redirect_uri_allowlist"]) {
			problems = append(problems, "config example enables DCR with an empty allowlist")
		}
	}
	if cimd, ok := doc["cimd"].(map[string]any); ok {
		if patternsContainBareStar(cimd["patterns"]) {
			problems = append(problems, "config example uses a wildcard cimd.patterns entry")
		}
	}
	if yamlHasKey(doc, "master_key") {
		problems = append(problems, "config example writes the master key in the file")
	}
	return problems
}

func allowlistEmpty(value any) bool {
	if value == nil {
		return true
	}
	list, ok := value.([]any)
	return !ok || len(list) == 0
}

func patternsContainBareStar(value any) bool {
	list, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		if s, ok := item.(string); ok && strings.TrimSpace(s) == "*" {
			return true
		}
	}
	return false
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

func recommendsEmptyDCRAllowlist(text string) bool {
	lower := strings.ToLower(text)
	if strings.Contains(lower, "enable dcr with an empty allowlist") {
		return true
	}
	if strings.Contains(lower, "dcr.enabled: true") && strings.Contains(lower, "empty allowlist is enough") {
		return true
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
