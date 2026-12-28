package placeholder

import "testing"

func TestReady(t *testing.T) {
	if !Ready() {
		t.Fatal("placeholder is not ready")
	}
}
