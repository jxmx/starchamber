//go:build !windows

package main

import "io"

// enableVT reports whether the terminal understands ANSI color sequences.
// Terminals on Unix-like systems do.
func enableVT(io.Writer) bool { return true }
