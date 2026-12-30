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
	return appendDSNParam(dsn, mysqlVerifyTLSOption, target.serverName), nil
}

func parseMySQLTarget(dsn string) (mysqlTarget, error) {
	raw := strings.TrimSpace(dsn)
	raw = strings.TrimPrefix(raw, "mysql://")
	if raw == "" {
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}

	rest := raw
	if at := strings.LastIndex(raw, "@"); at >= 0 {
		rest = raw[at+1:]
	}
	if rest == "" {
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}

	target := mysqlTarget{network: "tcp"}
	addr := rest
	if slash := strings.Index(rest, "/"); slash >= 0 {
		addr = rest[:slash]
		query := ""
		if q := strings.Index(rest[slash:], "?"); q >= 0 {
			query = rest[slash+q+1:]
		}
		values, err := url.ParseQuery(query)
		if err != nil {
			return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
		}
		target.tlsMode = tlsModeFromQuery(values)
	} else if q := strings.Index(rest, "?"); q >= 0 {
		addr = rest[:q]
		values, err := url.ParseQuery(rest[q+1:])
		if err != nil {
			return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
		}
		target.tlsMode = tlsModeFromQuery(values)
	}

	switch {
	case strings.HasPrefix(strings.ToLower(addr), "unix(") && strings.HasSuffix(addr, ")"):
		target.network = "unix"
		target.host = addr[len("unix(") : len(addr)-1]
		target.local = true
	case strings.HasPrefix(strings.ToLower(addr), "tcp(") && strings.HasSuffix(addr, ")"):
		target.network = "tcp"
		target.host = hostFromAddr(addr[len("tcp(") : len(addr)-1])
	default:
		target.host = hostFromAddr(addr)
	}
	if target.host == "" {
		return mysqlTarget{}, fmt.Errorf("invalid MySQL DSN for setting store.dsn_env")
	}
	target.serverName = target.host
	if target.network != "unix" && isLoopbackHost(target.host) {
		target.local = true
	}
	return target, nil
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
