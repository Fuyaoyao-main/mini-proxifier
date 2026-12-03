package sysproxy

import "testing"

func TestQueryDoesNotFail(t *testing.T) {
	st, err := Query()
	if err != nil {
		t.Fatalf("Query() failed: %v", err)
	}
	t.Logf("Current Windows system proxy: enabled=%v server=%q pac=%q", st.Enabled, st.Server, st.AutoConfigURL)
}
