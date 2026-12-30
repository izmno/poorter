package store

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"

	mysqlclient "github.com/go-mysql-org/go-mysql/client"
	mysqldriver "github.com/go-mysql-org/go-mysql/driver"
)

const mysqlVerifyTLSOption = "poorter_tls"

func init() {
	mysqldriver.SetDSNOptions(map[string]mysqldriver.DriverOption{
		mysqlVerifyTLSOption: func(c *mysqlclient.Conn, value string) error {
			serverName := strings.TrimSpace(value)
			if serverName == "" {
				return fmt.Errorf("MySQL TLS server name is empty")
			}
			c.SetTLSConfig(&tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: serverName,
			})
			return nil
		},
	})
}

type mysqlTarget struct {
	network    string
	host       string
	serverName string
	dbName     string
	local      bool
	tlsMode    string
}

func prepareMySQLDSN(dsn string) (string, error) {
	target, err := parseMySQLTarget(dsn)
	if err != nil {
		return "", err
	}
	switch target.tlsMode {
	case "skip-verify", "true":
		return "", fmt.Errorf("MySQL TLS certificate verification cannot be skipped")
	case "custom":
		return "", fmt.Errorf("MySQL TLS must use certificate verification")
	case "false":
		if !target.local {
			return "", fmt.Errorf("MySQL TLS is required except on a loopback host or unix socket")
		}
		return dsn, nil
	}
	if target.local {
		return dsn, nil
	}
	prepared := appendDSNParam(dsn, mysqlVerifyTLSOption, target.serverName)
	parsed, err := mysqldriver.ParseDSN(prepared)
	if err != nil || parsed.DB != target.dbName || parsed.Params.Get(mysqlVerifyTLSOption) != target.serverName {
		return "", fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}
	return prepared, nil
}

// parseMySQLTarget accepts only user[:pass]@proto(addr)/dbname[?params].
// The address is parsed before the database name so unix(/path) is not split
// on the slash inside the socket path. Legacy forms without proto() or
// without /dbname are refused.
func parseMySQLTarget(dsn string) (mysqlTarget, error) {
	raw := strings.TrimSpace(dsn)
	if raw == "" {
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}
	at := strings.LastIndex(raw, "@")
	if at <= 0 || at+1 >= len(raw) {
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}
	userinfo := raw[:at]
	if userinfo == "" || strings.ContainsAny(userinfo, "/@") {
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}

	rest := raw[at+1:]
	network, addr, after, err := splitMySQLAddr(rest)
	if err != nil {
		return mysqlTarget{}, err
	}
	if !strings.HasPrefix(after, "/") {
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}
	dbAndQuery := after[1:]
	dbName := dbAndQuery
	query := ""
	if q := strings.Index(dbAndQuery, "?"); q >= 0 {
		dbName = dbAndQuery[:q]
		query = dbAndQuery[q+1:]
	}
	if dbName == "" || strings.Contains(dbName, "/") {
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}
	values, err := url.ParseQuery(query)
	if err != nil {
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}

	target := mysqlTarget{
		network: network,
		dbName:  dbName,
		tlsMode: tlsModeFromQuery(values),
	}
	switch network {
	case "unix":
		if addr == "" {
			return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
		}
		target.host = addr
		target.local = true
	case "tcp":
		target.host = hostFromAddr(addr)
		if target.host == "" {
			return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
		}
		target.local = isLoopbackHost(target.host)
	default:
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}
	target.serverName = target.host
	return target, nil
}

func splitMySQLAddr(rest string) (network, addr, after string, err error) {
	lower := strings.ToLower(rest)
	switch {
	case strings.HasPrefix(lower, "tcp("):
		network = "tcp"
	case strings.HasPrefix(lower, "unix("):
		network = "unix"
	default:
		return "", "", "", fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}
	end := strings.Index(rest, ")")
	if end < 0 {
		return "", "", "", fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}
	addr = rest[len(network)+1 : end]
	after = rest[end+1:]
	return network, addr, after, nil
}

func tlsModeFromQuery(values url.Values) string {
	for _, key := range []string{"tls", "ssl"} {
		if value := strings.ToLower(strings.TrimSpace(values.Get(key))); value != "" {
			return value
		}
	}
	return ""
}

func hostFromAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if strings.HasPrefix(addr, "[") {
		if end := strings.Index(addr, "]"); end > 0 {
			return addr[1:end]
		}
	}
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return host
	}
	return addr
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func appendDSNParam(dsn, key, value string) string {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + key + "=" + url.QueryEscape(value)
}
