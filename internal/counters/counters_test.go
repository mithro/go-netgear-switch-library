package counters

import "testing"

func TestSum(t *testing.T) {
	two, three := uint64(2), uint64(3)
	if got := Sum(&two, &three); got == nil || *got != 5 {
		t.Errorf("2 + 3 = %v", got)
	}
	if got := Sum(&two, nil); got != nil {
		t.Errorf("2 and an unknown number = %d, want nil", *got)
	}
	most := ^uint64(0)
	if got := Sum(&two, &most); got != nil {
		t.Errorf("more than 64 bits = %d, want nil", *got)
	}
}
