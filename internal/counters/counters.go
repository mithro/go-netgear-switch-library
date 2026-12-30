// Package counters adds up port counters.
package counters

// Sum is the sum of parts, or nil if one of them is not known or the sum does not
// fit.
func Sum(parts ...*uint64) *uint64 {
	var sum uint64
	for _, part := range parts {
		if part == nil {
			return nil
		}
		if sum += *part; sum < *part {
			return nil
		}
	}
	return &sum
}
