//go:build crosslang

package crosslang

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"unsafe"
)

// The two CLIs and MCP servers dial SSH, telnet, NSDP and one model's HTTPS at
// their fixed ports, with no option to change them, so the fakes must listen on
// 22, 23 and the rest. TestMain therefore runs the tests in a network namespace
// of their own, where that needs no privilege. The namespace has a loopback
// interface and nothing else, so no test here can reach a real switch.

const (
	insideEnvVar = "NGSW_CROSSLANG_INSIDE"
	binDirEnvVar = "NGSW_CROSSLANG_BIN"

	// Ubuntu lets anyone make the namespace but gives no rights in it.
	namespaceHint = "Ubuntu needs `sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`"
)

func TestMain(m *testing.M) {
	if os.Getenv(insideEnvVar) == "" {
		os.Exit(runInNamespace())
	}
	if err := loopbackUp(); err != nil {
		fmt.Fprintf(os.Stderr, "crosslang: no use of the network namespace (%s): bringing up its loopback interface: %v\n", namespaceHint, err)
		os.Exit(1)
	}
	flag.Parse()
	workers = &workerPool{slots: make(chan struct{}, maxWorkers())}
	code := m.Run()
	workers.close()
	os.Exit(code)
}

// runInNamespace builds the two Go programs, which may download modules and so
// needs the network, then runs this test binary again in the new namespace.
func runInNamespace() int {
	fail := func(what string, err error) int {
		fmt.Fprintf(os.Stderr, "crosslang: %s: %v\n", what, err)
		return 1
	}
	dir, err := os.MkdirTemp("", "crosslang-")
	if err != nil {
		return fail("temporary directory", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	build := exec.Command("go", "build", "-o", dir, "../../cmd/gngsw", "../../cmd/gngsw-mcp")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		return fail("building gngsw and gngsw-mcp", err)
	}
	self, err := os.Executable()
	if err != nil {
		return fail("own path", err)
	}
	cmd := exec.Command(self, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), insideEnvVar+"=1", binDirEnvVar+"="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		Pdeathsig:   syscall.SIGKILL,
	}
	runtime.LockOSThread() // Pdeathsig follows the thread that starts the child
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return max(exit.ExitCode(), 1)
	}
	return fail("cannot start in a network namespace ("+namespaceHint+")", err)
}

func loopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	req := struct { // struct ifreq
		name  [syscall.IFNAMSIZ]byte
		flags uint16
		_     [22]byte
	}{flags: syscall.IFF_UP | syscall.IFF_RUNNING}
	copy(req.name[:], "lo")
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&req))); errno != 0 { //nolint:gosec // the ioctl takes a pointer
		return errno
	}
	return nil
}

// goProgram is the path of gngsw or gngsw-mcp, as built by runInNamespace.
func goProgram(name string) string {
	return filepath.Join(os.Getenv(binDirEnvVar), name)
}

// TestNoOutsideNetwork is what the claim above rests on.
func TestNoOutsideNetwork(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(ifaces) != 1 || ifaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatalf("interfaces = %v, want loopback only", ifaces)
	}
}
