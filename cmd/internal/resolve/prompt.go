package resolve

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// NewStdinPrompt returns a [PromptFunc] that writes the label to out and reads
// a line from in. Input that ends before anything was typed is an error. What
// is typed is shown on the terminal.
func NewStdinPrompt(out io.Writer, in *bufio.Reader) PromptFunc {
	return func(label string) (string, error) {
		if _, err := fmt.Fprint(out, label); err != nil {
			return "", err
		}
		line, err := in.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) && line != "" {
				return strings.TrimRight(line, "\n"), nil
			}
			return "", err
		}
		return strings.TrimRight(line, "\n"), nil
	}
}
