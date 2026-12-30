package store

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	userinfoPattern = regexp.MustCompile(`(?i)([^:\s/@]+):([^@\s]+)@`)
	passwordQuery   = regexp.MustCompile(`(?i)\b(password|passwd|pwd)=([^&\s]+)`)
)

func sanitizeError(err error, dsn string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s", redactSecrets(err.Error(), dsn))
}

func redactSecrets(msg, dsn string) string {
	if dsn != "" {
		msg = replaceExact(msg, dsn, "[redacted]")
		if decoded, err := url.QueryUnescape(dsn); err == nil && decoded != dsn {
			msg = replaceExact(msg, decoded, "[redacted]")
		}
		if userinfo := dsnUserinfo(dsn); userinfo != "" {
			msg = replaceExact(msg, userinfo+"@", "[redacted]@")
		}
	}
	msg = userinfoPattern.ReplaceAllString(msg, "[redacted]@")
	msg = passwordQuery.ReplaceAllString(msg, "${1}=[redacted]")
	return msg
}

func replaceExact(msg, target, replacement string) string {
	if target == "" {
		return msg
	}
	return strings.ReplaceAll(msg, target, replacement)
}

func dsnUserinfo(dsn string) string {
	trimmed := strings.TrimPrefix(strings.TrimPrefix(dsn, "mysql://"), "sqlite://")
	at := strings.LastIndex(trimmed, "@")
	if at <= 0 {
		return ""
	}
	return trimmed[:at]
}
