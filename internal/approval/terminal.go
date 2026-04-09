package approval

import (
	"os"

	"golang.org/x/term"
)

var osStdin = os.Stdin

func isTerminal() bool {
	if os.Getenv("GO_TEST") == "true" {
		return false
	}
	// Check if stdin is a terminal first
	if term.IsTerminal(int(osStdin.Fd())) {
		return true
	}

	// Check if /dev/tty is available (fallback for cases like Claude Desktop where stdin is a pipe)
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	f.Close()
	return true
}
