package sync

import (
	"fmt"
	"strings"
)

// GenerateEventID builds a stable idempotency key for a normalized audit event.
func GenerateEventID(targetID, sessionID string, sessionLineNum, statementID, substatementID int64) string {
	return fmt.Sprintf("%s:%s:%d:%d:%d",
		strings.TrimSpace(targetID),
		strings.TrimSpace(sessionID),
		sessionLineNum,
		statementID,
		substatementID,
	)
}
