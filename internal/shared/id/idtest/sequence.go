// Package idtest provides a predictable id.Generator for tests.
package idtest

import (
	"fmt"
	"sync/atomic"
)

// Sequence returns "<prefix>-1", "<prefix>-2", ... It is safe for concurrent
// use.
type Sequence struct {
	Prefix string
	n      atomic.Int64
}

// New returns the next ID.
func (s *Sequence) New() string {
	return fmt.Sprintf("%s-%d", s.Prefix, s.n.Add(1))
}
