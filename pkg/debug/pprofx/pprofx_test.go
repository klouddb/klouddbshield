package pprofx

import "testing"

func TestStartEmpty(t *testing.T) {
	if err := Start(""); err != nil {
		t.Fatal(err)
	}
}
