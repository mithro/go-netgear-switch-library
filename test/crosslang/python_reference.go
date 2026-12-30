//go:build crosslang

package crosslang

import (
	"os"
	"path/filepath"
)

// pythonBinEnvVar names the directory holding the Python library's installed
// ngsw and python3, to test against a checkout other than the pinned one.
const pythonBinEnvVar = "NGSW_PYTHON_BIN"

// pythonBin returns the path of an executable of the reference Python library:
// from $NGSW_PYTHON_BIN, or the environment scripts/python-reference.sh builds
// at the commit named in PYTHON_COMMIT.
func pythonBin(name string) string {
	if dir := os.Getenv(pythonBinEnvVar); dir != "" {
		return filepath.Join(dir, name)
	}
	path, err := filepath.Abs(filepath.Join("..", "..", "tmp", "python-reference", ".venv", "bin", name))
	if err != nil {
		panic(err) // only if the working directory has gone
	}
	return path
}
