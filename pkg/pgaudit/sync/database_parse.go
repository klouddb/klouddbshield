package sync

import (
	"regexp"
	"strings"
)

var logPrefixDBPattern = regexp.MustCompile(`(?i)\bdb=([^,\s]+)`)

// ParseDatabaseFromMessage extracts db= from log_line_prefix style messages.
func ParseDatabaseFromMessage(message string) string {
	message = strings.TrimSpace(message)
	if message == "" {
		return ""
	}
	if m := logPrefixDBPattern.FindStringSubmatch(message); len(m) >= 2 {
		db := strings.TrimSpace(m[1])
		if db != "" && !strings.EqualFold(db, "none") {
			return db
		}
	}
	return ""
}
