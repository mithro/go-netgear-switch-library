//go:build crosslang

package crosslang

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"
)

// maxWorkers is how many cases may run at once, each with a Python worker of its
// own: go test's -parallel, by default the number of processors.
func maxWorkers() int {
	n, err := strconv.Atoi(flag.Lookup("test.parallel").Value.String())
	if err != nil {
		panic(err)
	}
	return n
}

const workerScript = "../../crosstest/python/worker.py"

// worker is one long-lived crosstest/python/worker.py process.
type worker struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	// idle are the fakes of one model and backend, idleFor, that are as good as
	// new, by language.
	idle    map[string][]*fake
	idleFor string
	dead    bool // it hung, and was killed, or crashed
}

// workerPool hands out workers, starting them as they are first needed.
type workerPool struct {
	mu    sync.Mutex
	slots chan struct{}
	idle  []*worker
}

var workers *workerPool // set by TestMain, once the flags are parsed

func startWorker() (*worker, error) {
	python, err := pythonBin("python3")
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(python, workerScript)
	// Hash order would otherwise decide the order of a set in a message.
	cmd.Env = append(os.Environ(), "PYTHONHASHSEED=0")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &worker{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout)}, nil
}

// borrow takes a worker for the rest of t.
func (p *workerPool) borrow(t *testing.T) *worker {
	t.Helper()
	p.slots <- struct{}{}
	p.mu.Lock()
	defer p.mu.Unlock()
	var w *worker
	if n := len(p.idle); n > 0 {
		w, p.idle = p.idle[n-1], p.idle[:n-1]
	} else {
		var err error
		if w, err = startWorker(); err != nil {
			<-p.slots
			t.Fatalf("starting the Python worker: %v", err)
		}
	}
	t.Cleanup(func() {
		p.mu.Lock()
		if !w.dead {
			p.idle = append(p.idle, w)
		}
		p.mu.Unlock()
		<-p.slots
	})
	return w
}

func (p *workerPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, w := range p.idle {
		w.closeIdle()
		_ = w.stdin.Close()
		_ = w.cmd.Wait()
	}
	p.idle = nil
}

// request sends one command and decodes the reply into out, which may be nil.
func (w *worker) request(cmd string, fields map[string]any, out any) error {
	msg := map[string]any{"cmd": cmd}
	for k, v := range fields {
		msg[k] = v
	}
	line, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if _, err := w.stdin.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("worker %s: %w", cmd, err)
	}
	// A worker that hangs would otherwise hold the run up until go test's own
	// timeout.
	hung := time.AfterFunc(4*suiteTimeout, func() { _ = w.cmd.Process.Kill() })
	defer hung.Stop()
	reply, err := w.stdout.ReadBytes('\n')
	if err != nil {
		w.dead = true
		return fmt.Errorf("the Python worker died, or was killed for taking over %s, in %s: %w", 4*suiteTimeout, cmd, err)
	}
	var env struct {
		OK    json.RawMessage `json:"ok"`
		Crash string          `json:"crash"`
	}
	if err := json.Unmarshal(reply, &env); err != nil {
		return fmt.Errorf("worker %s: %w", cmd, err)
	}
	if env.Crash != "" {
		return fmt.Errorf("worker %s: %s", cmd, env.Crash)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.OK, out)
}

// must is request for calls that only fail when the harness is broken.
func (w *worker) must(t *testing.T, cmd string, fields map[string]any, out any) {
	t.Helper()
	if err := w.request(cmd, fields, out); err != nil {
		t.Fatal(err)
	}
}
