//go:build linux

// Build from the pinned Sliver module (see run.sh), keeping its dependencies out
// of malasada's library and CLI. This exercises the same RPC as Sliver's ping.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	clientassets "github.com/bishopfox/sliver/client/assets"
	consts "github.com/bishopfox/sliver/client/constants"
	clienttransport "github.com/bishopfox/sliver/client/transport"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
)

type options struct {
	server, malasada, runner, arch, logDir  string
	timeout, startupTimeout, sessionTimeout time.Duration
}

func main() {
	var opts options
	flag.StringVar(&opts.server, "server", "", "Sliver server executable")
	flag.StringVar(&opts.malasada, "malasada", "", "malasada CLI built from this checkout")
	flag.StringVar(&opts.runner, "runner", "", "native testdata/runner executable")
	flag.StringVar(&opts.arch, "arch", "", "expected Linux architecture (amd64 or arm64)")
	flag.StringVar(&opts.logDir, "log-dir", "", "directory for diagnostic logs")
	flag.DurationVar(&opts.timeout, "timeout", 40*time.Minute, "overall test timeout")
	flag.DurationVar(&opts.startupTimeout, "startup-timeout", 10*time.Minute, "daemon startup timeout")
	flag.DurationVar(&opts.sessionTimeout, "session-timeout", 3*time.Minute, "implant connection timeout")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, opts); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: Sliver mTLS E2E: %v\n", err)
		for _, name := range []string{"server.log", "operator.log", "conversion.log", "runner.log"} {
			printLogTail(filepath.Join(opts.logDir, name))
		}
		os.Exit(1)
	}
}

func run(parent context.Context, opts options) error {
	if runtime.GOOS != "linux" || (opts.arch != "amd64" && opts.arch != "arm64") || runtime.GOARCH != opts.arch {
		return fmt.Errorf("driver is %s/%s, expected linux/%s (amd64 or arm64)", runtime.GOOS, runtime.GOARCH, opts.arch)
	}
	if opts.timeout <= 0 || opts.startupTimeout <= 0 || opts.sessionTimeout <= 0 {
		return errors.New("timeouts must be positive")
	}
	for _, path := range []string{opts.server, opts.malasada, opts.runner, opts.logDir} {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("executable and log paths must be absolute: %q", path)
		}
	}
	if err := os.MkdirAll(opts.logDir, 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, opts.timeout)
	defer cancel()
	work, err := os.MkdirTemp("", "malasada-sliver-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	// Credentials, build products, and the server database never enter logDir.
	serverRoot, clientRoot := filepath.Join(work, "server"), filepath.Join(work, "client")
	for _, dir := range []string{serverRoot, clientRoot} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
	}
	env := isolatedEnv(serverRoot, clientRoot)
	grpcPort, err := unusedPort()
	if err != nil {
		return err
	}
	server, err := startProcess(ctx, env, filepath.Join(opts.logDir, "server.log"), opts.server,
		"daemon", "--lhost", "127.0.0.1", "--lport", fmt.Sprint(grpcPort), "--force", "--enable-wg=false")
	if err != nil {
		return fmt.Errorf("start server: %w", err)
	}
	defer server.stop()
	startupCtx, startupCancel := context.WithTimeout(ctx, opts.startupTimeout)
	err = waitForTCP(startupCtx, grpcPort, server)
	startupCancel()
	if err != nil {
		return fmt.Errorf("wait for daemon: %w", err)
	}
	profile := filepath.Join(work, "operator.cfg")
	if err := runCommand(ctx, 2*time.Minute, env, filepath.Join(opts.logDir, "operator.log"), opts.server,
		"operator", "--name", "malasada-e2e", "--lhost", "127.0.0.1", "--lport", fmt.Sprint(grpcPort),
		"--permissions", "all", "--save", profile); err != nil {
		return fmt.Errorf("create operator config: %w", err)
	}
	config, err := clientassets.ReadConfig(profile)
	if err != nil {
		return fmt.Errorf("read operator config: %w", err)
	}
	rpc, conn, err := clienttransport.MTLSConnect(config)
	if err != nil {
		return fmt.Errorf("connect operator: %w", err)
	}
	defer clienttransport.CloseGRPCConnection(conn)
	rpcCtx, rpcCancel := context.WithTimeout(ctx, 20*time.Second)
	_, err = rpc.GetVersion(rpcCtx, &commonpb.Empty{})
	rpcCancel()
	if err != nil {
		return fmt.Errorf("query server: %w", err)
	}

	mtlsPort, err := unusedPort()
	if err != nil {
		return err
	}
	rpcCtx, rpcCancel = context.WithTimeout(ctx, 20*time.Second)
	listener, err := rpc.StartMTLSListener(rpcCtx, &clientpb.MTLSListenerReq{Host: "127.0.0.1", Port: uint32(mtlsPort)})
	rpcCancel()
	if err != nil {
		return fmt.Errorf("start mTLS listener: %w", err)
	}
	if listener == nil || listener.JobID == 0 {
		return errors.New("mTLS listener returned no job")
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = rpc.KillJob(cleanupCtx, &clientpb.KillJobReq{ID: listener.JobID})
	}()
	listenerCtx, listenerCancel := context.WithTimeout(ctx, 20*time.Second)
	err = waitForTCP(listenerCtx, mtlsPort, server)
	listenerCancel()
	if err != nil {
		return fmt.Errorf("wait for mTLS listener: %w", err)
	}
	c2 := fmt.Sprintf("mtls://127.0.0.1:%d", mtlsPort)
	fmt.Printf("Generating linux/%s Sliver session shared library for %s\n", opts.arch, c2)
	buildCtx, buildCancel := context.WithTimeout(ctx, 20*time.Minute)
	generated, err := rpc.Generate(buildCtx, &clientpb.GenerateReq{
		Name: "malasada" + opts.arch,
		Config: &clientpb.ImplantConfig{
			GOOS: "linux", GOARCH: opts.arch, TemplateName: "sliver",
			IsBeacon: false, Format: clientpb.OutputFormat_SHARED_LIB, IsSharedLib: true,
			RunAtLoad: false, Exports: []string{"StartW"}, ObfuscateSymbols: false,
			C2: []*clientpb.ImplantC2{{URL: c2}}, IncludeMTLS: true,
			HTTPC2ConfigName: consts.DefaultC2Profile, ConnectionStrategy: "s",
			ReconnectInterval: int64(time.Second), PollTimeout: int64(time.Second),
			MaxConnectionErrors: 10, NetGoEnabled: true,
		},
	})
	buildCancel()
	if err != nil {
		return fmt.Errorf("generate shared library: %w", err)
	}
	if generated == nil || generated.File == nil || len(generated.File.Data) == 0 || generated.ImplantName == "" {
		return errors.New("Sliver returned an empty shared library or implant name")
	}
	library, blob := filepath.Join(work, "sliver.so"), filepath.Join(work, "sliver.bin")
	if err := os.WriteFile(library, generated.File.Data, 0o600); err != nil {
		return err
	}
	// Requesting Sliver SHELLCODE would test its vendored malasada. Always use
	// this checkout's CLI to convert the generated shared library instead.
	if err := runCommand(ctx, 3*time.Minute, env, filepath.Join(opts.logDir, "conversion.log"),
		opts.malasada, "--call-export", "StartW", "-o", blob, library); err != nil {
		return fmt.Errorf("convert shared library: %w", err)
	}
	runner, err := startProcess(ctx, env, filepath.Join(opts.logDir, "runner.log"), opts.runner, blob)
	if err != nil {
		return fmt.Errorf("execute converted blob: %w", err)
	}
	defer runner.stop()
	sessionCtx, sessionCancel := context.WithTimeout(ctx, opts.sessionTimeout)
	session, err := waitForSession(sessionCtx, rpc, server, runner, generated.ImplantName, opts.arch, c2)
	sessionCancel()
	if err != nil {
		return fmt.Errorf("wait for implant session: %w", err)
	}
	fmt.Printf("Connected mTLS session %s (%s, linux/%s, pid %d)\n", session.ID, session.Name, session.Arch, session.PID)
	const nonce = int32(0x5a17c0de)
	pingCtx, pingCancel := context.WithTimeout(ctx, 20*time.Second)
	response, err := rpc.Ping(pingCtx, &sliverpb.Ping{
		Nonce: nonce, Request: &commonpb.Request{SessionID: session.ID, Timeout: int64(20 * time.Second)},
	})
	pingCancel()
	if err != nil {
		return fmt.Errorf("ping session: %w", err)
	}
	if response == nil {
		return errors.New("ping returned no response")
	}
	if status := response.GetResponse(); status.GetErr() != "" || status.GetAsync() {
		return fmt.Errorf("ping failed or returned an asynchronous task: %v", status)
	}
	if response.Nonce != nonce {
		return fmt.Errorf("ping nonce mismatch: got %d, want %d", response.Nonce, nonce)
	}
	if err := runner.alive(); err != nil {
		return err
	}
	fmt.Printf("PASS: linux/%s Sliver mTLS session and ping (nonce %d)\n", opts.arch, nonce)
	return nil
}

func waitForSession(ctx context.Context, rpc rpcpb.SliverRPCClient, server, runner *process, name, arch, c2 string) (*clientpb.Session, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		for _, p := range []*process{server, runner} {
			if err := p.alive(); err != nil {
				return nil, err
			}
		}
		pollCtx, pollCancel := context.WithTimeout(ctx, 5*time.Second)
		sessions, err := rpc.GetSessions(pollCtx, &commonpb.Empty{})
		pollCancel()
		if err != nil {
			return nil, fmt.Errorf("list sessions: %w", err)
		}
		for _, session := range sessions.GetSessions() {
			if session.GetName() != name {
				continue
			}
			if session.ID == "" || session.IsDead || session.OS != "linux" || session.Arch != arch ||
				session.PID != int32(runner.cmd.Process.Pid) || session.Transport != "mtls" || session.ActiveC2 != c2 {
				return nil, fmt.Errorf("unexpected session: id=%q dead=%t os=%q arch=%q pid=%d transport=%q c2=%q",
					session.ID, session.IsDead, session.OS, session.Arch, session.PID, session.Transport, session.ActiveC2)
			}
			return session, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

type process struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

func startProcess(ctx context.Context, env []string, logPath, path string, args ...string) (*process, error) {
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Kill the whole process group, including compiler children, on timeout.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	p := &process{cmd: cmd, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		log.Close()
		close(p.done)
	}()
	return p, nil
}

func (p *process) stop() {
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	<-p.done
}

func (p *process) alive() error {
	select {
	case <-p.done:
		return fmt.Errorf("%s exited unexpectedly: %v", filepath.Base(p.cmd.Path), p.err)
	default:
		return nil
	}
}

func runCommand(ctx context.Context, timeout time.Duration, env []string, logPath, path string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	p, err := startProcess(ctx, env, logPath, path, args...)
	if err != nil {
		return err
	}
	defer p.stop()
	<-p.done
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return p.err
}

func isolatedEnv(serverRoot, clientRoot string) []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "SLIVER_ROOT_DIR=") && !strings.HasPrefix(entry, "SLIVER_CLIENT_ROOT_DIR=") {
			env = append(env, entry)
		}
	}
	return append(env, "SLIVER_ROOT_DIR="+serverRoot, "SLIVER_CLIENT_ROOT_DIR="+clientRoot)
}

func unusedPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func waitForTCP(ctx context.Context, port int, p *process) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := p.alive(); err != nil {
			return err
		}
		conn, err := (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func printLogTail(path string) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil && info.Size() > 32*1024 {
		_, _ = file.Seek(-32*1024, io.SeekEnd)
	}
	fmt.Fprintf(os.Stderr, "\n--- %s ---\n", filepath.Base(path))
	_, _ = io.Copy(os.Stderr, file)
}
