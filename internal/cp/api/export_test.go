package api

// LenientBody reports whether an operation's body may carry unknown
// fields, for TestStrictBodies.
func LenientBody(pattern string) bool { return lenientBodies[pattern] }
