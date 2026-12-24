package sync_test

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestEmptyFetchIsCaughtUp(t *testing.T) {
	cases := []struct {
		name            string
		fetched         int
		moreAfterCursor bool
		wantCaughtUp    bool
	}{
		{name: "batch fetched", fetched: 500, moreAfterCursor: true, wantCaughtUp: true},
		{name: "partial batch", fetched: 1, moreAfterCursor: false, wantCaughtUp: true},
		{name: "caught up empty", fetched: 0, moreAfterCursor: false, wantCaughtUp: true},
		{name: "empty but rows remain", fetched: 0, moreAfterCursor: true, wantCaughtUp: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sync.EmptyFetchIsCaughtUp(tc.fetched, tc.moreAfterCursor)
			if got != tc.wantCaughtUp {
				t.Fatalf("caught_up=%t want=%t", got, tc.wantCaughtUp)
			}
		})
	}
}
