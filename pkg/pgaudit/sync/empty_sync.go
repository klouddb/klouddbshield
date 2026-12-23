package sync

// EmptyFetchIsCaughtUp reports whether a 0-row fetch may be treated as a
// successful caught-up sync. An empty fetch must not report success when the
// analyzer still has joined rows after the cursor.
//
// The "rows remain" signal must come from HasJoinedRowsAfterCursor, which uses
// the same joins as the fetch. MAX(log_event.log_time) is not usable here:
// log_event holds rows that never survive the join, so it would report a
// backlog that the fetch can never consume.
func EmptyFetchIsCaughtUp(fetched int, moreAfterCursor bool) bool {
	if fetched > 0 {
		return true
	}
	return !moreAfterCursor
}
