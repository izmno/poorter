package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/limit"
	"github.com/izmno/poorter/internal/oauth"
	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/policy"
	"gopkg.in/yaml.v3"
)

const maxConfigBytes = 1 << 20 // 1 MiB

const maxEnvNameBytes = 64

var envNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)

type fieldKind int

const (
	kindString fieldKind = iota
	kindStringList
	kindMap
	kindMapList
	kindSecret
	kindEnum
	kindHTTPSURL
	kindBool
	kindInt
)

type fieldSpec struct {
	kind     fieldKind
	required bool
	enum     []string
	fields   map[string]fieldSpec
}

// Client is a static client from the config file.
type Client = clients.Client

type Connector struct {
	Name            string
	Type            string
	Issuer          string
	ClientID        string
	ClientSecretEnv string
	ClientSecret    string
	Scopes          []string
	SubjectClaim    string
	EmailClaim      string
	NameClaim       string
	TrustEmail      bool
}

// Signup is the configured sign-up policy.
type Signup struct {
	Policy         string
	AllowedEmails  []string
	AllowedDomains []string
}

type Store struct {
	Driver string
	DSNEnv string
	DSN    string
}

type Keys struct {
	MasterKeyEnv string
	MasterKey    string
	Algorithm    string
}

// CORS holds browser origins allowed to read metadata and JWKS.
type CORS struct {
	AllowedOrigins []string
}

// EndpointLimits holds per-endpoint numeric limits.
type EndpointLimits struct {
	Authorize    int
	AuthorizeSet bool
	Token        int
	TokenSet     bool
	Revoke       int
	RevokeSet    bool
	Callback     int
	CallbackSet  bool
	Consent      int
	ConsentSet   bool
}

// Limits holds configurable rate and body limits.
type Limits struct {
	Rate EndpointLimits
	Body EndpointLimits
}

// Config is the loaded and validated configuration. Secret values are held
// only in memory and must never be written to logs or error messages.
type Config struct {
	Issuer                     string
	Listen                     string
	Audience                   string
	AllowedResources           []string
	AccessTokenLifetime        time.Duration
	AccessTokenLifetimeRaw     string
	RefreshIdleLifetime        time.Duration
	RefreshIdleLifetimeRaw     string
	RefreshAbsoluteLifetime    time.Duration
	RefreshAbsoluteLifetimeRaw string
	SessionIdleLifetime        time.Duration
	SessionIdleLifetimeRaw     string
	SessionAbsoluteLifetime    time.Duration
	SessionAbsoluteLifetimeRaw string
	TokenRateLimit             int
	TokenRateLimitSet          bool
	Limits                     Limits
	TrustedProxies             []string
	Clients                    []Client
	Registry                   *clients.Registry
	CIMD                       clients.Policy
	DCR                        clients.DCRPolicy
	DCRUnusedExpiryRaw         string
	Resolver                   *clients.Resolver
	Connectors                 []Connector
	Signup                     Signup
	Store                      Store
	Keys                       Keys
	CORS                       CORS
}

type configError struct {
	file string
	msg  string
}

func (e *configError) Error() string {
	if e.file == "" {
		return e.msg
	}
	return e.file + ": " + e.msg
}

func configErrorf(file, format string, args ...any) *configError {
	return &configError{file: file, msg: fmt.Sprintf(format, args...)}
}

var clientFields = map[string]fieldSpec{
	"client_id":                 {kind: kindString, required: true},
	"redirect_uris":             {kind: kindStringList},
	"post_logout_redirect_uris": {kind: kindStringList},
	"confidential":              {kind: kindBool},
	"client_secret_env":         {kind: kindSecret},
}

var connectorFields = map[string]fieldSpec{
	"name":              {kind: kindString},
	"type":              {kind: kindString},
	"issuer":            {kind: kindHTTPSURL},
	"client_id":         {kind: kindString},
	"client_secret_env": {kind: kindSecret},
	"scopes":            {kind: kindStringList},
	"subject_claim":     {kind: kindString},
	"email_claim":       {kind: kindString},
	"name_claim":        {kind: kindString},
	"trust_email":       {kind: kindBool},
}

var signupFields = map[string]fieldSpec{
	"policy":          {kind: kindEnum, enum: []string{"invite", "allowed_emails", "allowed_domains", "open"}},
	"allowed_emails":  {kind: kindStringList},
	"allowed_domains": {kind: kindStringList},
}

var storeFields = map[string]fieldSpec{
	"driver":  {kind: kindEnum, enum: []string{"sqlite", "mysql"}},
	"dsn_env": {kind: kindSecret},
}

var keysFields = map[string]fieldSpec{
	"master_key_env": {kind: kindSecret, required: true},
	"algorithm":      {kind: kindEnum, enum: []string{"rs256", "es256", "eddsa"}},
}

var cimdAllowlistFields = map[string]fieldSpec{
	"url":           {kind: kindString, required: true},
	"redirect_uris": {kind: kindStringList},
}

var cimdFields = map[string]fieldSpec{
	"mode":      {kind: kindString},
	"allowlist": {kind: kindMapList, fields: cimdAllowlistFields},
	"patterns":  {kind: kindStringList},
}

var corsFields = map[string]fieldSpec{
	"allowed_origins": {kind: kindStringList},
}

var dcrFields = map[string]fieldSpec{
	"enabled":                {kind: kindBool},
	"redirect_uri_allowlist": {kind: kindStringList},
	"unused_expiry":          {kind: kindString},
	"rate_limit":             {kind: kindInt},
}

var limitEndpointFields = map[string]fieldSpec{
	"authorize": {kind: kindInt},
	"token":     {kind: kindInt},
	"revoke":    {kind: kindInt},
	"callback":  {kind: kindInt},
	"consent":   {kind: kindInt},
}

var limitsFields = map[string]fieldSpec{
	"rate": {kind: kindMap, fields: limitEndpointFields},
	"body": {kind: kindMap, fields: limitEndpointFields},
}

var rootFields = map[string]fieldSpec{
	"issuer":                          {kind: kindHTTPSURL, required: true},
	"listen":                          {kind: kindString},
	"audience":                        {kind: kindHTTPSURL},
	"allowed_resources":               {kind: kindStringList},
	"access_token_lifetime":           {kind: kindString},
	"refresh_token_idle_lifetime":     {kind: kindString},
	"refresh_token_absolute_lifetime": {kind: kindString},
	"session_idle_lifetime":           {kind: kindString},
	"session_absolute_lifetime":       {kind: kindString},
	"token_rate_limit":                {kind: kindInt},
	"limits":                          {kind: kindMap, fields: limitsFields},
	"trusted_proxies":                 {kind: kindStringList},
	"clients":                         {kind: kindMapList, fields: clientFields},
	"connectors":                      {kind: kindMapList, fields: connectorFields},
	"signup":                          {kind: kindMap, fields: signupFields},
	"store":                           {kind: kindMap, fields: storeFields},
	"keys":                            {kind: kindMap, required: true, fields: keysFields},
	"cimd":                            {kind: kindMap, fields: cimdFields},
	"dcr":                             {kind: kindMap, fields: dcrFields},
	"cors":                            {kind: kindMap, fields: corsFields},
}

type envLookup func(string) (string, bool)

// LoadConfig reads path, validates it against the config schema, and resolves
// every secret reference from the environment.
func LoadConfig(path string, lookup envLookup) (*Config, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	data, err := readConfigFile(path)
	if err != nil {
		return nil, err
	}
	return parseConfig(path, data, lookup)
}

func readConfigFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, configErrorf(path, "no such file")
		}
		return nil, configErrorf(path, "cannot read file")
	}
	if !info.Mode().IsRegular() {
		return nil, configErrorf(path, "not a regular file")
	}
	if info.Size() > maxConfigBytes {
		return nil, configErrorf(path, "file exceeds size limit")
	}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, configErrorf(path, "no such file")
		}
		return nil, configErrorf(path, "cannot read file")
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, configErrorf(path, "cannot read file")
	}
	if len(data) > maxConfigBytes {
		return nil, configErrorf(path, "file exceeds size limit")
	}
	return data, nil
}

func parseConfig(path string, data []byte, lookup envLookup) (*Config, error) {
	root, err := decodeRoot(path, data)
	if err != nil {
		return nil, err
	}
	values := map[string]any{}
	if err := validateMapping(path, "", root, rootFields, values); err != nil {
		return nil, err
	}
	cfg := buildConfig(values)
	if err := validateClients(path, cfg); err != nil {
		return nil, err
	}
	if err := validateConnectors(path, cfg); err != nil {
		return nil, err
	}
	if err := validateSignup(path, cfg); err != nil {
		return nil, err
	}
	if err := validateCORS(path, cfg); err != nil {
		return nil, err
	}
	if err := validateTokenSettings(path, cfg); err != nil {
		return nil, err
	}
	if err := validateLimits(path, cfg); err != nil {
		return nil, err
	}
	if err := validateAllowedResources(path, cfg); err != nil {
		return nil, err
	}
	if err := validateDCR(path, cfg); err != nil {
		return nil, err
	}
	if err := resolveSecrets(path, cfg, lookup); err != nil {
		return nil, err
	}
	if err := clients.CheckConfidentialSecrets(cfg.Clients); err != nil {
		return nil, configErrorf(path, "%s", err.Error())
	}
	reg, err := clients.NewRegistry(cfg.Clients)
	if err != nil {
		return nil, configErrorf(path, "%s", err.Error())
	}
	cfg.Registry = reg
	cfg.Clients = registryClients(reg, cfg.Clients)
	resolver, err := clients.NewResolver(clients.ResolverOptions{
		Static: reg,
		Policy: cfg.CIMD,
		DCR:    cfg.DCR,
	})
	if err != nil {
		return nil, configErrorf(path, "%s", err.Error())
	}
	cfg.Resolver = resolver
	cfg.CIMD = clients.NormalizePolicy(cfg.CIMD)
	cfg.DCR = clients.NormalizeDCRPolicy(cfg.DCR)
	return cfg, nil
}

func registryClients(reg *clients.Registry, list []Client) []Client {
	out := make([]Client, 0, len(list))
	for _, c := range list {
		got, ok := reg.Lookup(c.ID)
		if !ok {
			continue
		}
		out = append(out, got)
	}
	return out
}

func validateConnectors(file string, cfg *Config) error {
	seen := map[string]struct{}{}
	for i, c := range cfg.Connectors {
		prefix := fmt.Sprintf("connectors[%d]", i)
		if strings.TrimSpace(c.Name) == "" {
			return configErrorf(file, "missing required key %q", prefix+".name")
		}
		if _, dup := seen[c.Name]; dup {
			return configErrorf(file, "duplicate connector name %q", c.Name)
		}
		seen[c.Name] = struct{}{}
		if strings.TrimSpace(c.Type) == "" {
			return configErrorf(file, "missing required key %q", prefix+".type")
		}
		if c.Type != "oidc" {
			return configErrorf(file, "unknown connector type for key %q", prefix+".type")
		}
		if strings.TrimSpace(c.Issuer) == "" {
			return configErrorf(file, "missing required key %q", prefix+".issuer")
		}
		if strings.TrimSpace(c.ClientID) == "" {
			return configErrorf(file, "missing required key %q", prefix+".client_id")
		}
		if strings.TrimSpace(c.ClientSecretEnv) == "" {
			return configErrorf(file, "missing required key %q", prefix+".client_secret_env")
		}
		if len(c.Scopes) == 0 {
			return configErrorf(file, "missing required key %q", prefix+".scopes")
		}
	}
	return nil
}

func validateClients(file string, cfg *Config) error {
	if err := clients.ValidateStatic(cfg.Clients); err != nil {
		return configErrorf(file, "%s", err.Error())
	}
	if err := clients.ValidatePolicy(cfg.CIMD); err != nil {
		return configErrorf(file, "%s", err.Error())
	}
	return nil
}

func decodeRoot(path string, data []byte) (*yaml.Node, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return emptyMapping(), nil
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if err == io.EOF {
			return emptyMapping(), nil
		}
		return nil, configErrorf(path, "invalid YAML")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, configErrorf(path, "invalid YAML")
		}
		return nil, configErrorf(path, "invalid YAML")
	}
	node := unwrapDocument(&doc)
	if node == nil || node.Kind == 0 || (node.Kind == yaml.ScalarNode && (node.Tag == "!!null" || node.Value == "")) {
		return emptyMapping(), nil
	}
	if node.Kind != yaml.MappingNode {
		return nil, configErrorf(path, "invalid YAML")
	}
	return node, nil
}

func unwrapDocument(node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.DocumentNode {
		if len(node.Content) == 0 {
			return nil
		}
		return node.Content[0]
	}
	return node
}

func emptyMapping() *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
}

func validateMapping(file, prefix string, node *yaml.Node, schema map[string]fieldSpec, out map[string]any) error {
	if node.Kind != yaml.MappingNode {
		name := prefix
		if name == "" {
			return configErrorf(file, "invalid YAML")
		}
		return configErrorf(file, "invalid type for key %q: expected mapping", name)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode := node.Content[i]
		valNode := node.Content[i+1]
		if keyNode.Kind != yaml.ScalarNode {
			return configErrorf(file, "invalid YAML")
		}
		key := keyNode.Value
		path := joinPath(prefix, key)
		if seen[key] {
			return configErrorf(file, "duplicate key %q", path)
		}
		seen[key] = true
		spec, ok := schema[key]
		if !ok {
			return configErrorf(file, "unknown key %q", path)
		}
		value, err := validateValue(file, path, valNode, spec)
		if err != nil {
			return err
		}
		out[key] = value
	}
	names := make([]string, 0, len(schema))
	for name := range schema {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		spec := schema[name]
		if !spec.required {
			continue
		}
		path := joinPath(prefix, name)
		if !seen[name] {
			return configErrorf(file, "missing required key %q", path)
		}
		if s, ok := out[name].(string); ok && strings.TrimSpace(s) == "" {
			return configErrorf(file, "missing required key %q", path)
		}
	}
	return nil
}

func validateValue(file, path string, node *yaml.Node, spec fieldSpec) (any, error) {
	node = derefAlias(node)
	if node == nil {
		return nil, configErrorf(file, "invalid YAML")
	}
	switch spec.kind {
	case kindString:
		s, err := scalarString(file, path, node)
		if err != nil {
			return nil, err
		}
		return s, nil
	case kindHTTPSURL:
		s, err := scalarString(file, path, node)
		if err != nil {
			return nil, err
		}
		if err := validateHTTPSURL(file, path, s); err != nil {
			return nil, err
		}
		return s, nil
	case kindBool:
		b, err := scalarBool(file, path, node)
		if err != nil {
			return nil, err
		}
		return b, nil
	case kindInt:
		n, err := scalarInt(file, path, node)
		if err != nil {
			return nil, err
		}
		return n, nil
	case kindSecret:
		s, err := scalarString(file, path, node)
		if err != nil {
			return nil, err
		}
		if !validEnvName(s) {
			return nil, configErrorf(file, "key %q must reference an environment variable name", path)
		}
		return s, nil
	case kindEnum:
		s, err := scalarString(file, path, node)
		if err != nil {
			return nil, err
		}
		for _, allowed := range spec.enum {
			if s == allowed {
				return s, nil
			}
		}
		return nil, configErrorf(file, "invalid value for key %q", path)
	case kindStringList:
		if node.Kind != yaml.SequenceNode {
			return nil, configErrorf(file, "invalid type for key %q: expected list", path)
		}
		items := make([]string, 0, len(node.Content))
		for i, item := range node.Content {
			s, err := scalarString(file, fmt.Sprintf("%s[%d]", path, i), item)
			if err != nil {
				return nil, err
			}
			items = append(items, s)
		}
		return items, nil
	case kindMap:
		child := map[string]any{}
		if err := validateMapping(file, path, node, spec.fields, child); err != nil {
			return nil, err
		}
		return child, nil
	case kindMapList:
		if node.Kind != yaml.SequenceNode {
			return nil, configErrorf(file, "invalid type for key %q: expected list", path)
		}
		items := make([]map[string]any, 0, len(node.Content))
		for i, item := range node.Content {
			item = derefAlias(item)
			child := map[string]any{}
			itemPath := fmt.Sprintf("%s[%d]", path, i)
			if err := validateMapping(file, itemPath, item, spec.fields, child); err != nil {
				return nil, err
			}
			items = append(items, child)
		}
		return items, nil
	default:
		return nil, configErrorf(file, "invalid YAML")
	}
}

func scalarInt(file, path string, node *yaml.Node) (int, error) {
	node = derefAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag != "!!int" {
		return 0, configErrorf(file, "invalid type for key %q: expected int", path)
	}
	n, err := strconv.Atoi(node.Value)
	if err != nil {
		return 0, configErrorf(file, "invalid value for key %q", path)
	}
	return n, nil
}

func scalarBool(file, path string, node *yaml.Node) (bool, error) {
	node = derefAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag != "!!bool" {
		return false, configErrorf(file, "invalid type for key %q: expected bool", path)
	}
	switch node.Value {
	case "true", "True", "TRUE":
		return true, nil
	case "false", "False", "FALSE":
		return false, nil
	default:
		return false, configErrorf(file, "invalid type for key %q: expected bool", path)
	}
}

func scalarString(file, path string, node *yaml.Node) (string, error) {
	node = derefAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", configErrorf(file, "invalid type for key %q: expected string", path)
	}
	switch node.Tag {
	case "!!str", "":
		return node.Value, nil
	case "!!null":
		return "", configErrorf(file, "invalid type for key %q: expected string", path)
	default:
		// Quoted values stay strings. Unquoted numbers, bools and timestamps
		// are the wrong type for a string key.
		if node.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			return node.Value, nil
		}
		return "", configErrorf(file, "invalid type for key %q: expected string", path)
	}
}

func derefAlias(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func buildConfig(values map[string]any) *Config {
	cfg := &Config{}
	if v, ok := values["issuer"].(string); ok {
		cfg.Issuer = v
	}
	if v, ok := values["listen"].(string); ok {
		cfg.Listen = v
	}
	if v, ok := values["audience"].(string); ok {
		cfg.Audience = v
	}
	if v, ok := values["allowed_resources"].([]string); ok {
		cfg.AllowedResources = v
	}
	if v, ok := values["access_token_lifetime"].(string); ok {
		cfg.AccessTokenLifetimeRaw = v
	}
	if v, ok := values["refresh_token_idle_lifetime"].(string); ok {
		cfg.RefreshIdleLifetimeRaw = v
	}
	if v, ok := values["refresh_token_absolute_lifetime"].(string); ok {
		cfg.RefreshAbsoluteLifetimeRaw = v
	}
	if v, ok := values["session_idle_lifetime"].(string); ok {
		cfg.SessionIdleLifetimeRaw = v
	}
	if v, ok := values["session_absolute_lifetime"].(string); ok {
		cfg.SessionAbsoluteLifetimeRaw = v
	}
	if v, ok := values["token_rate_limit"].(int); ok {
		cfg.TokenRateLimit = v
		cfg.TokenRateLimitSet = true
	}
	if m, ok := values["limits"].(map[string]any); ok {
		if rate, ok := m["rate"].(map[string]any); ok {
			readEndpointLimits(rate, &cfg.Limits.Rate)
		}
		if body, ok := m["body"].(map[string]any); ok {
			readEndpointLimits(body, &cfg.Limits.Body)
		}
	}
	if v, ok := values["trusted_proxies"].([]string); ok {
		cfg.TrustedProxies = v
	}
	if items, ok := values["clients"].([]map[string]any); ok {
		for _, item := range items {
			c := Client{}
			if v, ok := item["client_id"].(string); ok {
				c.ID = v
			}
			if v, ok := item["redirect_uris"].([]string); ok {
				c.RedirectURIs = v
			}
			if v, ok := item["post_logout_redirect_uris"].([]string); ok {
				c.PostLogoutRedirectURIs = v
			}
			if v, ok := item["confidential"].(bool); ok {
				c.Confidential = v
			}
			if v, ok := item["client_secret_env"].(string); ok {
				c.SecretEnv = v
			}
			cfg.Clients = append(cfg.Clients, c)
		}
	}
	if items, ok := values["connectors"].([]map[string]any); ok {
		for _, item := range items {
			c := Connector{}
			if v, ok := item["name"].(string); ok {
				c.Name = v
			}
			if v, ok := item["type"].(string); ok {
				c.Type = v
			}
			if v, ok := item["issuer"].(string); ok {
				c.Issuer = v
			}
			if v, ok := item["client_id"].(string); ok {
				c.ClientID = v
			}
			if v, ok := item["client_secret_env"].(string); ok {
				c.ClientSecretEnv = v
			}
			if v, ok := item["scopes"].([]string); ok {
				c.Scopes = v
			}
			if v, ok := item["subject_claim"].(string); ok {
				c.SubjectClaim = v
			}
			if v, ok := item["email_claim"].(string); ok {
				c.EmailClaim = v
			}
			if v, ok := item["name_claim"].(string); ok {
				c.NameClaim = v
			}
			if v, ok := item["trust_email"].(bool); ok {
				c.TrustEmail = v
			}
			cfg.Connectors = append(cfg.Connectors, c)
		}
	}
	if m, ok := values["store"].(map[string]any); ok {
		if v, ok := m["driver"].(string); ok {
			cfg.Store.Driver = v
		}
		if v, ok := m["dsn_env"].(string); ok {
			cfg.Store.DSNEnv = v
		}
	}
	if m, ok := values["keys"].(map[string]any); ok {
		if v, ok := m["master_key_env"].(string); ok {
			cfg.Keys.MasterKeyEnv = v
		}
		if v, ok := m["algorithm"].(string); ok {
			cfg.Keys.Algorithm = v
		}
	}
	if cfg.Keys.Algorithm == "" {
		cfg.Keys.Algorithm = "rs256"
	}
	if m, ok := values["cimd"].(map[string]any); ok {
		if v, ok := m["mode"].(string); ok {
			cfg.CIMD.Mode = v
			cfg.CIMD.ModeSet = true
		}
		if items, ok := m["allowlist"].([]map[string]any); ok {
			for _, item := range items {
				entry := clients.AllowlistEntry{}
				if v, ok := item["url"].(string); ok {
					entry.URL = v
				}
				if v, ok := item["redirect_uris"].([]string); ok {
					entry.RedirectURIs = v
				}
				cfg.CIMD.Allowlist = append(cfg.CIMD.Allowlist, entry)
			}
		}
		if v, ok := m["patterns"].([]string); ok {
			cfg.CIMD.Patterns = v
		}
	}
	if m, ok := values["dcr"].(map[string]any); ok {
		if v, ok := m["enabled"].(bool); ok {
			cfg.DCR.Enabled = v
			cfg.DCR.EnabledSet = true
		}
		if v, ok := m["redirect_uri_allowlist"].([]string); ok {
			cfg.DCR.RedirectURIAllowlist = v
		}
		if v, ok := m["unused_expiry"].(string); ok {
			cfg.DCRUnusedExpiryRaw = v
			cfg.DCR.UnusedExpirySet = true
		}
		if v, ok := m["rate_limit"].(int); ok {
			cfg.DCR.RateLimit = v
			cfg.DCR.RateLimitSet = true
		}
	}
	if m, ok := values["cors"].(map[string]any); ok {
		if v, ok := m["allowed_origins"].([]string); ok {
			cfg.CORS.AllowedOrigins = v
		}
	}
	if m, ok := values["signup"].(map[string]any); ok {
		if v, ok := m["policy"].(string); ok {
			cfg.Signup.Policy = v
		}
		if v, ok := m["allowed_emails"].([]string); ok {
			cfg.Signup.AllowedEmails = v
		}
		if v, ok := m["allowed_domains"].([]string); ok {
			cfg.Signup.AllowedDomains = v
		}
	}
	return cfg
}

func validateSignup(file string, cfg *Config) error {
	normalized, err := policy.NormalizeSignup(policy.Signup{
		Policy:         cfg.Signup.Policy,
		AllowedEmails:  cfg.Signup.AllowedEmails,
		AllowedDomains: cfg.Signup.AllowedDomains,
	})
	if err != nil {
		return configErrorf(file, "%s", err.Error())
	}
	cfg.Signup.Policy = normalized.Policy
	return nil
}

func validateCORS(file string, cfg *Config) error {
	normalized := make([]string, 0, len(cfg.CORS.AllowedOrigins))
	seen := map[string]struct{}{}
	for i, origin := range cfg.CORS.AllowedOrigins {
		got, ok := oidc.NormalizeCORSOrigin(origin)
		if !ok {
			return configErrorf(file, "invalid value for key %q", fmt.Sprintf("cors.allowed_origins[%d]", i))
		}
		if _, dup := seen[got]; dup {
			return configErrorf(file, "duplicate value for key %q", "cors.allowed_origins")
		}
		seen[got] = struct{}{}
		normalized = append(normalized, got)
	}
	cfg.CORS.AllowedOrigins = normalized
	return nil
}

func validateAllowedResources(file string, cfg *Config) error {
	seen := map[string]struct{}{}
	normalized := make([]string, 0, len(cfg.AllowedResources))
	for i, resource := range cfg.AllowedResources {
		path := fmt.Sprintf("allowed_resources[%d]", i)
		if !oauth.ValidResource(resource) {
			return configErrorf(file, "invalid value for key %q", path)
		}
		if _, dup := seen[resource]; dup {
			return configErrorf(file, "duplicate value for key %q", "allowed_resources")
		}
		seen[resource] = struct{}{}
		normalized = append(normalized, resource)
	}
	cfg.AllowedResources = normalized
	return nil
}

func validateTokenSettings(file string, cfg *Config) error {
	if strings.TrimSpace(cfg.Audience) == "" {
		cfg.Audience = cfg.Issuer
	}
	raw := strings.TrimSpace(cfg.AccessTokenLifetimeRaw)
	if raw == "" {
		cfg.AccessTokenLifetime = 10 * time.Minute
	} else {
		lifetime, err := time.ParseDuration(raw)
		if err != nil || lifetime < time.Minute || lifetime > 10*time.Minute || lifetime%time.Second != 0 {
			return configErrorf(file, "invalid value for key %q", "access_token_lifetime")
		}
		cfg.AccessTokenLifetime = lifetime
	}
	if cfg.TokenRateLimitSet && (cfg.TokenRateLimit < 1 || cfg.TokenRateLimit > 10000) {
		return configErrorf(file, "invalid value for key %q", "token_rate_limit")
	}
	idle, err := parseRefreshLifetime(cfg.RefreshIdleLifetimeRaw, 14*24*time.Hour)
	if err != nil {
		return configErrorf(file, "invalid value for key %q", "refresh_token_idle_lifetime")
	}
	absolute, err := parseRefreshLifetime(cfg.RefreshAbsoluteLifetimeRaw, 90*24*time.Hour)
	if err != nil {
		return configErrorf(file, "invalid value for key %q", "refresh_token_absolute_lifetime")
	}
	if idle > absolute {
		return configErrorf(file, "invalid value for key %q", "refresh_token_idle_lifetime")
	}
	cfg.RefreshIdleLifetime = idle
	cfg.RefreshAbsoluteLifetime = absolute
	sessionIdle, err := parseRefreshLifetime(cfg.SessionIdleLifetimeRaw, 12*time.Hour)
	if err != nil {
		return configErrorf(file, "invalid value for key %q", "session_idle_lifetime")
	}
	sessionAbsolute, err := parseRefreshLifetime(cfg.SessionAbsoluteLifetimeRaw, 7*24*time.Hour)
	if err != nil {
		return configErrorf(file, "invalid value for key %q", "session_absolute_lifetime")
	}
	if sessionIdle > sessionAbsolute {
		return configErrorf(file, "invalid value for key %q", "session_idle_lifetime")
	}
	cfg.SessionIdleLifetime = sessionIdle
	cfg.SessionAbsoluteLifetime = sessionAbsolute
	return nil
}

func validateDCR(file string, cfg *Config) error {
	if cfg.DCR.UnusedExpirySet {
		lifetime, err := parseRefreshLifetime(cfg.DCRUnusedExpiryRaw, 0)
		if err != nil {
			return configErrorf(file, "invalid value for key %q", "dcr.unused_expiry")
		}
		cfg.DCR.UnusedExpiry = lifetime
	}
	if err := clients.ValidateDCRPolicy(cfg.DCR); err != nil {
		return configErrorf(file, "%s", err.Error())
	}
	cfg.DCR = clients.NormalizeDCRPolicy(cfg.DCR)
	return nil
}

func readEndpointLimits(values map[string]any, dest *EndpointLimits) {
	if v, ok := values["authorize"].(int); ok {
		dest.Authorize = v
		dest.AuthorizeSet = true
	}
	if v, ok := values["token"].(int); ok {
		dest.Token = v
		dest.TokenSet = true
	}
	if v, ok := values["revoke"].(int); ok {
		dest.Revoke = v
		dest.RevokeSet = true
	}
	if v, ok := values["callback"].(int); ok {
		dest.Callback = v
		dest.CallbackSet = true
	}
	if v, ok := values["consent"].(int); ok {
		dest.Consent = v
		dest.ConsentSet = true
	}
}

func validateLimits(file string, cfg *Config) error {
	if cfg.TokenRateLimitSet && cfg.Limits.Rate.TokenSet {
		return configErrorf(file, "invalid value for key %q", "limits.rate.token")
	}
	if cfg.TokenRateLimitSet && !cfg.Limits.Rate.TokenSet {
		cfg.Limits.Rate.Token = cfg.TokenRateLimit
		cfg.Limits.Rate.TokenSet = true
	}
	if cfg.TokenRateLimitSet && !cfg.Limits.Rate.RevokeSet {
		cfg.Limits.Rate.Revoke = cfg.TokenRateLimit
		cfg.Limits.Rate.RevokeSet = true
	}
	if err := applyRateLimit(file, "limits.rate.authorize", &cfg.Limits.Rate.Authorize, cfg.Limits.Rate.AuthorizeSet, limit.DefaultAuthorizeRate); err != nil {
		return err
	}
	if err := applyRateLimit(file, "limits.rate.token", &cfg.Limits.Rate.Token, cfg.Limits.Rate.TokenSet, limit.DefaultTokenRate); err != nil {
		return err
	}
	if err := applyRateLimit(file, "limits.rate.revoke", &cfg.Limits.Rate.Revoke, cfg.Limits.Rate.RevokeSet, limit.DefaultRevokeRate); err != nil {
		return err
	}
	if err := applyRateLimit(file, "limits.rate.callback", &cfg.Limits.Rate.Callback, cfg.Limits.Rate.CallbackSet, limit.DefaultCallbackRate); err != nil {
		return err
	}
	if err := applyRateLimit(file, "limits.rate.consent", &cfg.Limits.Rate.Consent, cfg.Limits.Rate.ConsentSet, limit.DefaultConsentRate); err != nil {
		return err
	}
	if err := applyPositiveLimit(file, "limits.body.authorize", &cfg.Limits.Body.Authorize, cfg.Limits.Body.AuthorizeSet, limit.DefaultBody); err != nil {
		return err
	}
	if err := applyPositiveLimit(file, "limits.body.token", &cfg.Limits.Body.Token, cfg.Limits.Body.TokenSet, limit.DefaultBody); err != nil {
		return err
	}
	if err := applyPositiveLimit(file, "limits.body.revoke", &cfg.Limits.Body.Revoke, cfg.Limits.Body.RevokeSet, limit.DefaultBody); err != nil {
		return err
	}
	if err := applyPositiveLimit(file, "limits.body.callback", &cfg.Limits.Body.Callback, cfg.Limits.Body.CallbackSet, limit.DefaultBody); err != nil {
		return err
	}
	if err := applyPositiveLimit(file, "limits.body.consent", &cfg.Limits.Body.Consent, cfg.Limits.Body.ConsentSet, limit.DefaultBody); err != nil {
		return err
	}
	cfg.TokenRateLimit = cfg.Limits.Rate.Token
	if _, err := limit.ParseProxies(cfg.TrustedProxies); err != nil {
		return configErrorf(file, "invalid value for key %q", "trusted_proxies")
	}
	return nil
}

func applyRateLimit(file, key string, dest *int, set bool, fallback int) error {
	if err := applyPositiveLimit(file, key, dest, set, fallback); err != nil {
		return err
	}
	if *dest > limit.MaxRate {
		return configErrorf(file, "invalid value for key %q", key)
	}
	return nil
}

func applyPositiveLimit(file, key string, dest *int, set bool, fallback int) error {
	if !set {
		*dest = fallback
		return nil
	}
	if *dest < 1 {
		return configErrorf(file, "invalid value for key %q", key)
	}
	return nil
}

func parseRefreshLifetime(raw string, fallback time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	lifetime, err := time.ParseDuration(raw)
	if err != nil || lifetime < time.Second || lifetime%time.Second != 0 {
		return 0, fmt.Errorf("invalid refresh token lifetime")
	}
	return lifetime, nil
}

func resolveSecrets(file string, cfg *Config, lookup envLookup) error {
	for i := range cfg.Clients {
		if cfg.Clients[i].SecretEnv == "" {
			continue
		}
		key := fmt.Sprintf("clients[%d].client_secret_env", i)
		secret, err := readSecret(file, key, cfg.Clients[i].SecretEnv, lookup)
		if err != nil {
			if cfg.Clients[i].Confidential {
				return configErrorf(file, "confidential client %q: key %q names unset or empty environment variable %q", cfg.Clients[i].ID, key, cfg.Clients[i].SecretEnv)
			}
			return err
		}
		cfg.Clients[i].Secret = secret
	}
	for i := range cfg.Connectors {
		if cfg.Connectors[i].ClientSecretEnv == "" {
			continue
		}
		secret, err := readSecret(file, fmt.Sprintf("connectors[%d].client_secret_env", i), cfg.Connectors[i].ClientSecretEnv, lookup)
		if err != nil {
			return err
		}
		cfg.Connectors[i].ClientSecret = secret
	}
	if cfg.Store.DSNEnv != "" {
		secret, err := readSecret(file, "store.dsn_env", cfg.Store.DSNEnv, lookup)
		if err != nil {
			return err
		}
		cfg.Store.DSN = secret
	}
	if cfg.Keys.MasterKeyEnv == "" {
		return configErrorf(file, "missing required key %q", "keys.master_key_env")
	}
	secret, err := readSecret(file, "keys.master_key_env", cfg.Keys.MasterKeyEnv, lookup)
	if err != nil {
		return err
	}
	parsed, err := keys.ParseMasterKey(secret)
	if err != nil {
		return configErrorf(file, "environment variable %q is not a valid master key", cfg.Keys.MasterKeyEnv)
	}
	keys.Zero(parsed)
	cfg.Keys.MasterKey = secret
	return nil
}

func readSecret(file, key, envName string, lookup envLookup) (string, error) {
	value, ok := lookup(envName)
	if !ok || value == "" {
		return "", configErrorf(file, "key %q names unset or empty environment variable %q", key, envName)
	}
	return value, nil
}

func validEnvName(name string) bool {
	return len(name) <= maxEnvNameBytes && envNamePattern.MatchString(name)
}

func validateHTTPSURL(file, path, value string) error {
	u, ok := clients.ParseAbsoluteURL(value)
	if !ok || u.Scheme != "https" {
		return configErrorf(file, "invalid value for key %q", path)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return configErrorf(file, "invalid value for key %q", path)
	}
	return nil
}
