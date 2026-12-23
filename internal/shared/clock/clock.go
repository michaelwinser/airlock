// Package clock is the only source of the current time outside cmd/
// (ARCH-TIME-1). Code takes a Clock so tests control time with
// clocktest.Fake.
package clock

import "time"

// Clock tells the time.
type Clock interface {
	Now() time.Time
}

// Real is the system clock.
type Real struct{}

// Now returns the current time.
func (Real) Now() time.Time { return time.Now() }
