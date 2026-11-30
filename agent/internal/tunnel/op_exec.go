// Exec primitive (PRA-152 task #5a). Runs one non-PTY command,
// streams stdin/stdout/stderr over the per-op WSS, and reports the
// exit code in op_complete. No shell, no user switching, no env
// merge — see op_exec.go's runExec doc for the full contract.

//go:build linux

package tunnel

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
)

// safeDefaultPath is what we hand the child when caller didn't pin
// a PATH. Matches Debian /etc/login.defs minimum so common admin
// commands resolve without leaking the agent's full env.
const safeDefaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// stdoutChunk caps how much pipe data we put in one frame. Small
// enough to keep latency low for interactive output; well under the
// 1 MiB frame cap so backpressure shows up as Write blocking on the
// socket rather than as a pipe-stall.
const stdoutChunk = 32 * 1024

// drainAfterKill bounds how long we wait for the child's stdout/
// stderr pipes to flush after we kill it. Without this, a wedged
// pipe could keep the op goroutine alive indefinitely after cancel.
const drainAfterKill = 250 * time.Millisecond

type execParams struct {
	cmd      string
	args     []string
	cwd      string
	env      []string
	timeout  time.Duration
	rejected string // non-empty when params failed validation
}

// runExec validates params, spawns the process, runs the bridge,
// and returns an opOutcome the caller posts as op_complete. The
// connection's deferred CloseNow at the runOp layer handles WSS
// teardown.
func (p *opPump) runExec(ctx context.Context, opID int, conn *websocket.Conn, raw map[string]any) opOutcome {
	ep := parseExecParams(raw)
	if ep.rejected != "" {
		return opOutcomeError(ep.rejected)
	}

	execCtx, cancelExec := context.WithCancel(ctx)
	defer cancelExec()
	if ep.timeout > 0 {
		var cancelTimeout context.CancelFunc
		execCtx, cancelTimeout = context.WithTimeout(execCtx, ep.timeout)
		defer cancelTimeout()
	}

	// Cancelled before anything was started: there is no process to stop.
	if ctx.Err() != nil {
		return opOutcomeCancelledWith(terminationNotStarted)
	}

	cmd, stdin, stdout, stderr, err := newExecCmd(execCtx, ep)
	if err != nil {
		return opOutcomeError("spawn_failed")
	}
	// Backstop closers: we may need to forcibly close the pipe read
	// ends after the drain timeout to unblock pumpPipe goroutines
	// stuck in a blocking syscall on the underlying fd. Context
	// cancellation does NOT unblock kernel pipe reads, only closing
	// the fd does. Wait() closes the WRITE end internally, but if a
	// grandchild was reparented (e.g. setsid) and still holds its own
	// write fd, our read end stays open until we close it ourselves.
	stdoutCloser := stdout
	stderrCloser := stderr

	if err := cmd.Start(); err != nil {
		p.log.Printf("op=%d exec start failed: %v", opID, err)
		return opOutcomeError("spawn_failed")
	}
	pgid := cmd.Process.Pid // setpgid makes pgid == pid

	// Per-op WSS writer mutex (websockets is single-writer; stdout
	// + stderr pumps both produce frames concurrently).
	w := &opConnWriter{conn: conn}

	bridgeCtx, cancelBridge := context.WithCancel(execCtx)
	defer cancelBridge()

	var (
		inboundErr  error
		stdinClosed bool
		mu          sync.Mutex
	)
	closeStdinOnce := func() {
		mu.Lock()
		defer mu.Unlock()
		if stdinClosed {
			return
		}
		stdinClosed = true
		_ = stdin.Close()
	}
	defer closeStdinOnce()

	// Inbound runs in a goroutine because it reads from conn (WSS),
	// independent of the child's pipes.
	inboundDone := make(chan struct{})
	go func() {
		defer close(inboundDone)
		err := p.execInbound(bridgeCtx, conn, stdin, closeStdinOnce)
		if err != nil {
			mu.Lock()
			if inboundErr == nil {
				inboundErr = err
			}
			mu.Unlock()
			cancelExec()
		}
	}()

	// Outbound pumps: stdout + stderr. We MUST drain these before
	// cmd.Wait — Wait closes the parent's pipe read ends, which can
	// make pump.Read return EOF before the goroutine has read any
	// data the child wrote (especially under low GOMAXPROCS where
	// the pump goroutine may not run until after the child has
	// exited and Wait is racing to close the pipes). Run pumps in
	// goroutines, but hold cmd.Wait until both pumps return.
	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})
	go func() {
		defer close(stdoutDone)
		_ = pumpPipe(bridgeCtx, w, stdout, ChannelStdout, p.maxFrame)
	}()
	go func() {
		defer close(stderrDone)
		_ = pumpPipe(bridgeCtx, w, stderr, ChannelStderr, p.maxFrame)
	}()

	// Wait for both pumps to return (pipe EOF after child closes its
	// write ends), then call cmd.Wait to reap. If the bridge context
	// is cancelled (op_cancel, timeout, inbound protocol error), the
	// process is killed via execCtx -> exec.CommandContext, slave
	// pipes close, pumps exit naturally.
	pumpsDone := make(chan struct{})
	go func() {
		<-stdoutDone
		<-stderrDone
		close(pumpsDone)
	}()
	awaitPumps(bridgeCtx, pumpsDone, stdoutCloser, stderrCloser)

	waitErr := cmd.Wait()
	// Kill stragglers (grandchildren in the process group).
	_ = syscall.Kill(-pgid, syscall.SIGKILL)

	// Tear down inbound: cancelBridge wakes ptyInbound's conn.Read
	// (returns ctx-cancelled, returns nil). Bounded wait so a wedged
	// inbound can't stall completion.
	cancelBridge()
	closeStdinOnce()
	select {
	case <-inboundDone:
	case <-time.After(drainAfterKill):
	}

	// Send CLOSE on stdout + stderr so broker sees clean EOF.
	_ = w.writeFrame(context.Background(), Frame{Op: FrameOpClose, Channel: ChannelStdout})
	_ = w.writeFrame(context.Background(), Frame{Op: FrameOpClose, Channel: ChannelStderr})

	// Graceful WSS close so the broker drains buffered frames before
	// runOp's deferred CloseNow rips the underlying TCP. Bounded so a
	// non-responsive broker can't stall us.
	closeCtx, cancelClose := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelClose()
	_ = closeWSSGracefully(closeCtx, conn)

	mu.Lock()
	protoErr := inboundErr
	mu.Unlock()
	return execOutcome(ctx, execCtx, ep.timeout, protoErr, waitErr, pgid)
}

// newExecCmd builds the command in its own process group (so cancel can kill
// the whole tree) with its three pipes. On error nothing is left open.
func newExecCmd(
	execCtx context.Context, ep execParams,
) (cmd *exec.Cmd, stdin io.WriteCloser, stdout, stderr io.ReadCloser, err error) {
	cmd = exec.CommandContext(execCtx, ep.cmd, ep.args...)
	cmd.Env = ep.env
	if ep.cwd != "" {
		cmd.Dir = ep.cwd
	}
	// New process group so we can SIGKILL the whole tree on cancel.
	// Without this, the child's children outlive the op.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if stdin, err = cmd.StdinPipe(); err != nil {
		return nil, nil, nil, nil, err
	}
	if stdout, err = cmd.StdoutPipe(); err != nil {
		_ = stdin.Close()
		return nil, nil, nil, nil, err
	}
	if stderr, err = cmd.StderrPipe(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, nil, nil, nil, err
	}
	return cmd, stdin, stdout, stderr, nil
}

// awaitPumps blocks until the output pumps finish. On the normal path that is
// natural pipe EOF after the child exits. Once bridgeCtx fires (cancel,
// timeout, inbound error) the pumps get a short window to drain, after which
// the pipe read ends are closed so a grandchild holding a write fd cannot
// stall completion.
func awaitPumps(bridgeCtx context.Context, pumpsDone <-chan struct{}, closers ...io.Closer) {
	select {
	case <-pumpsDone:
	case <-bridgeCtx.Done():
		select {
		case <-pumpsDone:
		case <-time.After(drainAfterKill):
			for _, c := range closers {
				_ = c.Close()
			}
			<-pumpsDone
		}
	}
}

// execOutcome resolves what op_complete reports once the process is reaped:
//   - parent ctx cancelled (user op_cancel) -> cancelled, with the process
//     group's verified termination state; exit_code stays nil.
//   - timeout fired -> error/timeout.
//   - inbound protocol error -> error/<reason>.
//   - normal exit (zero or not) -> success/<exit_code>.
func execOutcome(
	ctx, execCtx context.Context, timeout time.Duration, inboundErr, waitErr error, pgid int,
) opOutcome {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		// The broker cancelled this op. Report whether the process group is
		// verifiably gone rather than assuming the kill worked.
		return opOutcomeCancelledWith(verifyGroupStopped(pgid))
	case timeout > 0 && errors.Is(execCtx.Err(), context.DeadlineExceeded):
		return opOutcomeError("timeout")
	case inboundErr != nil:
		return opOutcomeError(inboundErr.Error())
	}
	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if !errors.As(waitErr, &ee) {
			// Wait failed for a non-exit reason (e.g. broken pipe to
			// child setup). Treat as runtime error.
			return opOutcomeError("spawn_failed")
		}
		exitCode = ee.ExitCode()
	}
	return opOutcomeSuccessExit(exitCode)
}

// groupVerifyTimeout bounds how long we poll for the killed process group to
// disappear before reporting the termination as unconfirmed.
const groupVerifyTimeout = time.Second

// groupState is what an inspection of a process group could establish.
type groupState int

const (
	// groupGone: the group has no live member, with evidence.
	groupGone groupState = iota
	// groupLive: at least one live member was seen.
	groupLive
	// groupUnknown: the inspection could not account for every possible
	// member (unreadable or unparseable entries, hidden processes, no
	// process table), so absence cannot be claimed.
	groupUnknown
)

// procInspector reads the process table. The fields are replaceable so the
// conservative paths can be exercised without privileged setups.
type procInspector struct {
	proc fs.FS
	// probe is kill(-pgid, 0).
	probe func(pgid int) error
	// kill is kill(-pgid, SIGKILL).
	kill func(pgid int) error
	// hidden reports that this process cannot see every other process.
	hidden func() bool
}

func defaultInspector() procInspector {
	return procInspector{
		proc:   os.DirFS("/proc"),
		probe:  func(pgid int) error { return syscall.Kill(-pgid, 0) },
		kill:   func(pgid int) error { return syscall.Kill(-pgid, syscall.SIGKILL) },
		hidden: procHidesOtherProcesses,
	}
}

// procHidesOtherProcesses is true when /proc is mounted with hidepid and the
// caller is not root: a scan then silently omits other users' processes.
func procHidesOtherProcesses() bool {
	return procHidesFor(os.Geteuid(), func() ([]byte, error) {
		return os.ReadFile("/proc/self/mounts")
	})
}

// procHidesFor decides visibility from the effective uid and the mount table.
// An unreadable table is treated as hidden: absence of evidence is not safety.
func procHidesFor(euid int, readMounts func() ([]byte, error)) bool {
	if euid == 0 {
		return false
	}
	raw, err := readMounts()
	if err != nil {
		return true // cannot tell, so assume the worst
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != "/proc" {
			continue
		}
		for _, opt := range strings.Split(f[3], ",") {
			switch opt {
			case "hidepid=1", "hidepid=2", "hidepid=invisible", "hidepid=noaccess":
				return true
			}
		}
	}
	return false
}

// verifyGroupStopped sends SIGKILL to the process group and polls until the
// group is verifiably gone, returning terminationConfirmed, or
// terminationUnconfirmed when members persist past the bound, the group
// cannot be fully inspected, or the signal could not be delivered and the
// group was not shown to be gone. Scope: members still in the group. A
// descendant that moved itself to another session or group is outside both the
// kill and this check.
func verifyGroupStopped(pgid int) string {
	return verifyGroupStoppedWith(pgid, defaultInspector(), groupVerifyTimeout)
}

func verifyGroupStoppedWith(pgid int, in procInspector, bound time.Duration) string {
	deadline := time.Now().Add(bound)
	for {
		// A failed signal (e.g. EPERM) is not evidence of anything: whether
		// the group is gone is decided only by the inspection below.
		_ = in.kill(pgid)
		if inspectGroup(pgid, in) == groupGone {
			return terminationConfirmed
		}
		if time.Now().After(deadline) {
			return terminationUnconfirmed
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// inspectGroup reports whether process group pgid still has a live member.
// Gone is reported only when it is established: kill(-pgid, 0) says no such
// process, or a complete scan accounts for every entry (live members absent,
// zombies ignored). Anything unreadable, unparseable, hidden or inconsistent
// is unknown.
func inspectGroup(pgid int, in procInspector) groupState {
	probeErr := in.probe(pgid)
	if errors.Is(probeErr, syscall.ESRCH) {
		return groupGone
	}
	if errors.Is(probeErr, syscall.EPERM) {
		return groupLive // members exist that this process may not signal
	}
	if in.hidden != nil && in.hidden() {
		return groupUnknown
	}
	entries, err := fs.ReadDir(in.proc, ".")
	if err != nil {
		return groupUnknown
	}
	want := strconv.Itoa(pgid)
	unknown := false
	zombies := 0
	for _, e := range entries {
		switch classifyProcEntry(in.proc, e.Name(), want) {
		case entryLive:
			return groupLive
		case entryZombie:
			zombies++
		case entryUnknown:
			unknown = true
		}
	}
	if unknown {
		return groupUnknown
	}
	if probeErr == nil && zombies == 0 {
		// The kernel says the group still has members but the scan found
		// none, live or dead: some are not visible to us.
		return groupUnknown
	}
	return groupGone
}

// procEntryClass is what one /proc entry says about a process group.
type procEntryClass int

const (
	// entryOther: not a member of the group (or not a process entry, or it
	// exited while being read).
	entryOther procEntryClass = iota
	entryLive
	entryZombie
	// entryUnknown: the entry could not be read or parsed.
	entryUnknown
)

// classifyProcEntry classifies /proc/<name>/stat against process group want.
func classifyProcEntry(proc fs.FS, name, want string) procEntryClass {
	if name == "" || name[0] < '0' || name[0] > '9' {
		return entryOther
	}
	raw, err := fs.ReadFile(proc, name+"/stat")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return entryOther // exited while scanning
		}
		return entryUnknown
	}
	state, pg, ok := parseProcStat(raw)
	if !ok {
		return entryUnknown
	}
	if pg != want {
		return entryOther
	}
	if state == "Z" || state == "X" {
		return entryZombie
	}
	return entryLive
}

// parseProcStat extracts the state and process group fields from a
// /proc/<pid>/stat record: "pid (comm) state ppid pgrp ...", where comm may
// contain spaces and parentheses, so the split is after the LAST ')'.
func parseProcStat(raw []byte) (state, pgrp string, ok bool) {
	i := strings.LastIndexByte(string(raw), ')')
	if i < 0 || i+2 >= len(raw) {
		return "", "", false
	}
	fields := strings.Fields(string(raw[i+2:]))
	if len(fields) < 3 {
		return "", "", false
	}
	return fields[0], fields[2], true
}

// groupHasLiveMembers reports whether any non-zombie process still belongs to
// process group pgid. ok is false when that cannot be established.
func groupHasLiveMembers(pgid int) (alive bool, ok bool) {
	return liveMembersOf(inspectGroup(pgid, defaultInspector()))
}

// liveMembersOf maps an inspection result to (alive, ok). An unknown group is
// reported as alive with ok false: it is never presented as gone.
func liveMembersOf(state groupState) (alive bool, ok bool) {
	switch state {
	case groupLive:
		return true, true
	case groupGone:
		return false, true
	default:
		return true, false
	}
}

// parseExecParams pulls validated values out of the JSON params map.
// On failure, sets rejected to the op_complete reason and returns.
func parseExecParams(raw map[string]any) execParams {
	reject := execParams{rejected: "invalid_params"}
	cmd, _ := raw["cmd"].(string)
	if cmd == "" {
		return reject
	}
	args, ok := parseExecArgs(raw["args"])
	if !ok {
		return reject
	}
	cwd, ok := parseExecCwd(raw["cwd"])
	if !ok {
		return reject
	}
	env, ok := parseExecEnv(raw["env"])
	if !ok {
		return reject
	}
	return execParams{
		// cmd is taken verbatim: exec.Command treats names without "/"
		// as PATH-resolvable and absolute/relative paths as literal.
		cmd:     cmd,
		args:    args,
		cwd:     cwd,
		env:     env,
		timeout: parseExecTimeout(raw["timeout_s"]),
	}
}

// parseExecArgs accepts a JSON array of strings. A missing or non-array
// value means no arguments; any non-string element is refused.
func parseExecArgs(v any) (args []string, ok bool) {
	list, _ := v.([]any)
	for _, item := range list {
		s, isString := item.(string)
		if !isString {
			return nil, false
		}
		args = append(args, s)
	}
	return args, true
}

// parseExecCwd accepts an absolute path. A missing, empty or non-string
// value means the agent's working directory; a relative path is refused.
func parseExecCwd(v any) (cwd string, ok bool) {
	cwd, _ = v.(string)
	if cwd != "" && !strings.HasPrefix(cwd, "/") {
		return "", false
	}
	return cwd, true
}

// parseExecEnv accepts a JSON object of string values and always leaves the
// child a PATH. Without an object, it falls back to the agent's default env.
func parseExecEnv(v any) (env []string, ok bool) {
	envM, isMap := v.(map[string]any)
	if !isMap {
		return defaultExecEnv(), true
	}
	havePATH := false
	for k, val := range envM {
		s, isString := val.(string)
		if !isString {
			return nil, false
		}
		if k == "PATH" {
			havePATH = true
		}
		env = append(env, k+"="+s)
	}
	if !havePATH {
		env = append(env, "PATH="+safeDefaultPath)
	}
	return env, true
}

// defaultExecEnv is the minimal safe environment used when the caller
// supplied none: PATH (from the agent if set, else the /etc/login.defs
// minimum) and LANG=C.UTF-8.
func defaultExecEnv() []string {
	path := os.Getenv("PATH")
	if path == "" {
		path = safeDefaultPath
	}
	return []string{"PATH=" + path, "LANG=C.UTF-8"}
}

// parseExecTimeout converts a positive JSON number of seconds to a
// duration. Anything else means no timeout.
func parseExecTimeout(v any) time.Duration {
	if t, ok := v.(float64); ok && t > 0 {
		return time.Duration(t * float64(time.Second))
	}
	return 0
}

// pumpPipe reads from a child pipe and writes Data frames on the
// given channel. Returns nil on EOF (normal); cancellation and
// pipe-broken errors are also normal here. Real WSS write failures
// are returned but the caller currently only logs them — outcome
// resolution lives in runExec.
func pumpPipe(ctx context.Context, w *opConnWriter, r io.ReadCloser, ch Channel, maxFrame int) error {
	defer r.Close() //nolint:errcheck
	if maxFrame <= 0 {
		maxFrame = DefaultMaxFramePayload
	}
	chunk := stdoutChunk
	if chunk > maxFrame {
		chunk = maxFrame
	}
	buf := make([]byte, chunk)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if writeErr := w.writeFrame(ctx, Frame{
				Op: FrameOpData, Channel: ch, Payload: append([]byte(nil), buf[:n]...),
			}); writeErr != nil {
				return writeErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || isPipeClosed(err) || errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		}
	}
}

func isPipeClosed(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "file already closed") ||
		strings.Contains(err.Error(), "broken pipe"))
}

// execInbound reads frames from the per-op WSS and routes them.
// Stdin Data → write to child stdin. Stdin Close → EOF on stdin.
// Bad frames or frames on unsupported channels for exec produce a
// bridgeErr-equivalent (error string returned), which causes the
// op to fail with that reason.
func (p *opPump) execInbound(
	ctx context.Context, conn *websocket.Conn, stdin io.WriteCloser, closeStdin func(),
) error {
	for {
		mt, raw, err := conn.Read(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// Broker closed the per-op WSS abnormally; not a protocol
			// violation we can pin on the broker, but the op can't
			// continue without inbound either. Surface as op_stream_closed.
			return errors.New("op_stream_closed")
		}
		if mt != websocket.MessageBinary {
			// Spec: per-op WSS frames are binary. Tolerate stray text.
			continue
		}
		f, err := DecodeFrame(raw, p.maxFrame)
		if err != nil {
			p.log.Printf("exec inbound: %v", err)
			return errors.New("bad_frame")
		}
		switch f.Channel {
		case ChannelStdin:
			switch f.Op {
			case FrameOpData:
				if _, werr := stdin.Write(f.Payload); werr != nil {
					// Child closed stdin (EPIPE) — not an error from
					// our side; just stop forwarding stdin.
					closeStdin()
					// Drain remaining inbound until ctx ends so the
					// broker doesn't see TCP backpressure.
					return drainInbound(ctx, conn)
				}
			case FrameOpClose:
				closeStdin()
			default:
				// Error/CancelAck on stdin from broker is unexpected;
				// log and ignore (forward-compat).
				p.log.Printf("exec inbound: unexpected op 0x%02x on stdin", uint8(f.Op))
			}
		default:
			// Other channels (control, etc.) — no exec-specific
			// signals defined in #5a; ignore.
		}
	}
}

// drainInbound reads-and-drops until ctx ends, after the child has
// closed stdin. Keeps the WSS healthy (back-pressure-free) while we
// wait for stdout/stderr to finish.
func drainInbound(ctx context.Context, conn *websocket.Conn) error {
	for {
		_, _, err := conn.Read(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return nil // benign — broker closed; not our concern now
		}
	}
}
