package store

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	userinfoPattern = regexp.MustCompile(`(?i)([^:\s/@]+):([^@\s]+)@`)
	passwordQuery   = regexp.MustCompile(`(?i)(password|passwd|pwd)=([^&\s]+)`)
)

func sanitizeError(err error, dsn string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	msg = redactSecrets(msg, dsn)
	return fmt.Errorf("%s", msg)
}

func redactSecrets(msg, dsn string) string {
	if dsn != "" {
		msg = strings.ReplaceAll(msg, dsn, "[redacted]")
		if decoded, err := url.QueryUnescape(dsn); err == nil && decoded != dsn {
			msg = strings.ReplaceAll(msg, decoded, "[redacted]")
		}
		for _, secret := range secretsFromDSN(dsn) {
			if secret != "" {
				msg = strings.ReplaceAll(msg, secret, "[redacted]")
			}
		}
	}
	msg = userinfoPattern.ReplaceAllString(msg, "[redacted]@")
	msg = passwordQuery.ReplaceAllString(msg, "${1}=[redacted]")
	return msg
}

func secretsFromDSN(dsn string) []string {
	var secrets []string
	if dsn == "" {
		return secrets
	}
	secrets = append(secrets, dsn)

	trimmed := strings.TrimPrefix(dsn, "mysql://")
	if at := strings.LastIndex(trimmed, "@"); at > 0 {
		userinfo := trimmed[:at]
		if colon := strings.Index(userinfo, ":"); colon >= 0 && colon+1 < len(userinfo) {
			secrets = append(secrets, userinfo[colon+1:])
			if decoded, err := url.QueryUnescape(userinfo[colon+1:]); err == nil {
				secrets = append(secrets, decoded)
			}
		}
	}
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			secrets = append(secrets, pw)
		}
	}
	return secrets
}
