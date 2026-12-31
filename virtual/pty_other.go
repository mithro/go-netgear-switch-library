//go:build !linux

package virtual

import (
	"errors"
	"os"
)

var errNoPTY = errors.New("the fake has pseudo-terminals on Linux only")

func openPTY() (master, held *os.File, path string, err error) { return nil, nil, "", errNoPTY }
