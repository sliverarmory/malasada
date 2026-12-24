//go:build linux

// Build from the pinned Sliver module (see run.sh), keeping its dependencies out
// of malasada's library and CLI. This exercises the same RPC as Sliver's ping.
package main

import (
	"context"
	"crypto/sha256"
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
	clienttransport "github.com/bishopfox/sliver/client/transport"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
)

type options struct {
	server, malasada, runner, arch, logDir  string
	transports, modes                       string
	timeout, startupTimeout, sessionTimeout time.Duration
}

func main() {
	var opts options
	flag.StringVar(&opts.server, "server", "", "Sliver server executable")
	flag.StringVar(&opts.malasada, "malasada", "", "malasada CLI built from this checkout")
	flag.StringVar(&opts.runner, "runner", "", "native testdata/runner executable")
	flag.StringVar(&opts.arch, "arch", "", "expected Linux architecture (amd64 or arm64)")
	flag.StringVar(&opts.logDir, "log-dir", "", "directory for diagnostic logs")
	flag.StringVar(&opts.transports, "transports", "mtls,wg,http", "comma-separated transports")
	flag.StringVar(&opts.modes, "implant-modes", "session,beacon", "comma-separated implant modes")
	flag.DurationVar(&opts.timeout, "timeout", 60*time.Minute, "overall test timeout")
	flag.DurationVar(&opts.startupTimeout, "startup-timeout", 10*time.Minute, "daemon startup timeout")
	flag.DurationVar(&opts.sessionTimeout, "session-timeout", 3*time.Minute, "implant connection timeout")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, opts); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: Sliver E2E: %v\n", err)
		for _, name := range []string{"server.log", "operator.log"} {
			printLogTail(filepath.Join(opts.logDir, name))
		}
		os.Exit(1)
	}
}

func run(parent context.Context, opts options) (resultErr error) {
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
	cases, err := matrixCases(opts.transports, opts.modes)
	if err != nil {
		return err
	}
	// Even startup failures produce a report with every expected case visible.
	defer func() { resultErr = errors.Join(resultErr, writeReport(opts.logDir, opts.arch, cases)) }()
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

	listeners := make(map[string]*listener)
	listenerErrors := make(map[string]error)
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		for _, l := range listeners {
			_, _ = rpc.KillJob(cleanupCtx, &clientpb.KillJobReq{ID: l.jobID})
		}
	}()
	for i := range cases {
		if err := ctx.Err(); err != nil {
			return errors.Join(err, matrixError(cases))
		}
		c := &cases[i]
		started := time.Now()
		l, exists := listeners[c.Transport]
		if !exists && listenerErrors[c.Transport] == nil {
			l, err = startListener(ctx, rpc, server, c.Transport)
			if err != nil {
				listenerErrors[c.Transport] = err
			} else {
				listeners[c.Transport] = l
			}
		}
		caseErr := listenerErrors[c.Transport]
		if caseErr == nil {
			caseErr = runCase(ctx, opts, rpc, server, l, env, work, c)
		}
		c.DurationMS = time.Since(started).Milliseconds()
		c.Status = "pass"
		if caseErr != nil {
			c.Status, c.Detail = "fail", caseErr.Error()
			fmt.Fprintf(os.Stderr, "FAIL: linux/%s %s: %v\n", opts.arch, c.name(), caseErr)
			for _, name := range []string{"conversion.log", "runner.log"} {
				printLogTail(filepath.Join(opts.logDir, "logs", c.name(), name))
			}
		} else {
			fmt.Printf("PASS: linux/%s %s registration and ping\n", opts.arch, c.name())
		}
		// Preserve completed results if the job is interrupted during a later case.
		if err := writeReport(opts.logDir, opts.arch, cases); err != nil {
			return err
		}
	}
	if err := matrixError(cases); err != nil {
		return err
	}
	fmt.Printf("PASS: linux/%s all %d Sliver matrix cases\n", opts.arch, len(cases))
	return nil
}

func runCase(ctx context.Context, opts options, rpc rpcpb.SliverRPCClient, server *process, l *listener, env []string, work string, c *caseResult) error {
	caseDir := filepath.Join(work, c.name())
	logDir := filepath.Join(opts.logDir, "logs", c.name())
	for _, dir := range []string{caseDir, logDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	defer os.RemoveAll(caseDir)
	config, err := implantConfig(ctx, rpc, opts.arch, c.Mode, l)
	if err != nil {
		return err
	}
	fmt.Printf("Generating linux/%s %s shared library for %s\n", opts.arch, c.name(), l.c2URL)
	buildCtx, buildCancel := context.WithTimeout(ctx, 20*time.Minute)
	generated, err := rpc.Generate(buildCtx, &clientpb.GenerateReq{
		Name: "malasada-" + opts.arch + "-" + c.name(), Config: config,
	})
	buildCancel()
	if err != nil {
		return fmt.Errorf("generate shared library: %w", err)
	}
	if generated == nil || generated.File == nil || len(generated.File.Data) == 0 || generated.ImplantName == "" {
		return errors.New("Sliver returned an empty shared library or implant name")
	}
	c.LibrarySHA256 = fmt.Sprintf("%x", sha256.Sum256(generated.File.Data))
	library, blob := filepath.Join(caseDir, "sliver.so"), filepath.Join(caseDir, "sliver.bin")
	if err := os.WriteFile(library, generated.File.Data, 0o600); err != nil {
		return err
	}
	// Requesting Sliver SHELLCODE would test its vendored malasada. Always use
	// this checkout's CLI to convert the generated shared library instead.
	args := []string{"--call-export", "StartW", "-o", blob}
	if c.Compression == "aplib" {
		args = append(args, "--compress")
	}
	args = append(args, library)
	if err := runCommand(ctx, 3*time.Minute, env, filepath.Join(logDir, "conversion.log"), opts.malasada, args...); err != nil {
		return fmt.Errorf("convert shared library: %w", err)
	}
	file, err := os.Open(blob)
	if err != nil {
		return err
	}
	hash := sha256.New()
	c.PayloadBytes, err = io.Copy(hash, file)
	file.Close()
	if err != nil {
		return err
	}
	c.PayloadSHA256 = fmt.Sprintf("%x", hash.Sum(nil))
	runner, err := startProcess(ctx, env, filepath.Join(logDir, "runner.log"), opts.runner, blob)
	if err != nil {
		return fmt.Errorf("execute converted blob: %w", err)
	}
	defer runner.stop()
	sessionCtx, sessionCancel := context.WithTimeout(ctx, opts.sessionTimeout)
	target, err := waitForTarget(sessionCtx, rpc, server, runner, l, generated.ImplantName, opts.arch, c.Mode)
	sessionCancel()
	if err != nil {
		return fmt.Errorf("wait for implant registration: %w", err)
	}
	fmt.Printf("Connected %s %s (%s, linux/%s, pid %d)\n", l.transport, c.Mode, generated.ImplantName, opts.arch, runner.cmd.Process.Pid)
	return pingTarget(ctx, rpc, server, runner, target)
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
