//go:build darwin || freebsd || openbsd

package fastpath

// isExclusive cannot be asked here, so root is not kept from a port in use.
var isExclusive = func(int) bool { return false }
