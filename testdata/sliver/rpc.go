//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	consts "github.com/bishopfox/sliver/client/constants"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"google.golang.org/protobuf/proto"
)

const pingNonce = int32(0x5a17c0de)

type listener struct {
	transport            string
	jobID                uint32
	c2URL                string
	port, nport, keyPort int
}

func startListener(ctx context.Context, rpc rpcpb.SliverRPCClient, server *process, transport string) (*listener, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	l := &listener{transport: transport}
	var job *clientpb.ListenerJob
	var err error
	if transport == "wg" {
		var udp *net.UDPConn
		udp, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			return nil, err
		}
		l.port = udp.LocalAddr().(*net.UDPAddr).Port
		udp.Close()
		l.nport, err = unusedPort()
		if err != nil {
			return nil, err
		}
		for l.keyPort == 0 || l.keyPort == l.nport {
			l.keyPort, err = unusedPort()
			if err != nil {
				return nil, err
			}
		}
		job, err = rpc.StartWGListener(ctx, &clientpb.WGListenerReq{
			Host: "127.0.0.1", Port: uint32(l.port), NPort: uint32(l.nport), KeyPort: uint32(l.keyPort),
		})
	} else {
		l.port, err = unusedPort()
		if err != nil {
			return nil, err
		}
		switch transport {
		case "mtls":
			job, err = rpc.StartMTLSListener(ctx, &clientpb.MTLSListenerReq{Host: "127.0.0.1", Port: uint32(l.port)})
		case "http":
			job, err = rpc.StartHTTPListener(ctx, &clientpb.HTTPListenerReq{
				Domain: "localhost", Host: "127.0.0.1", Port: uint32(l.port), LongPollTimeout: int64(time.Second),
			})
		default:
			return nil, fmt.Errorf("unsupported transport %q", transport)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("start %s listener: %w", transport, err)
	}
	if job == nil || job.JobID == 0 {
		return nil, fmt.Errorf("%s listener returned no job", transport)
	}
	l.jobID = job.JobID
	l.c2URL = fmt.Sprintf("%s://127.0.0.1:%d", transport, l.port)
	if transport == "http" {
		l.c2URL += "?force-http=true&poll-timeout=1s"
	}
	// WireGuard's TCP ports are inside its userspace network. A host TCP probe
	// cannot establish readiness; the actual implant registration verifies it.
	if transport != "wg" {
		if err := waitForTCP(ctx, l.port, server); err != nil {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cleanupCancel()
			_, _ = rpc.KillJob(cleanupCtx, &clientpb.KillJobReq{ID: l.jobID})
			return nil, fmt.Errorf("wait for %s listener: %w", transport, err)
		}
	}
	return l, nil
}

func implantConfig(ctx context.Context, rpc rpcpb.SliverRPCClient, arch, mode string, l *listener) (*clientpb.ImplantConfig, error) {
	if mode != "session" && mode != "beacon" {
		return nil, fmt.Errorf("unsupported implant mode %q", mode)
	}
	config := &clientpb.ImplantConfig{
		GOOS: "linux", GOARCH: arch, TemplateName: "sliver",
		IsBeacon: mode == "beacon", BeaconInterval: int64(10 * time.Second), BeaconJitter: 0,
		Format: clientpb.OutputFormat_SHARED_LIB, IsSharedLib: true,
		RunAtLoad: false, Exports: []string{"StartW"}, ObfuscateSymbols: false,
		C2: []*clientpb.ImplantC2{{URL: l.c2URL}}, HTTPC2ConfigName: consts.DefaultC2Profile,
		ConnectionStrategy: "s", ReconnectInterval: int64(time.Second), PollTimeout: int64(time.Second),
		MaxConnectionErrors: 20, NetGoEnabled: true,
	}
	switch l.transport {
	case "mtls":
		config.IncludeMTLS = true
	case "http":
		config.IncludeHTTP = true
	case "wg":
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		address, err := rpc.GenerateUniqueIP(ctx, &commonpb.Empty{})
		if err != nil {
			return nil, fmt.Errorf("allocate WireGuard peer: %w", err)
		}
		if address == nil || net.ParseIP(address.IP) == nil {
			return nil, errors.New("WireGuard returned an invalid peer address")
		}
		config.IncludeWG = true
		config.WGPeerTunIP = address.IP
		config.WGKeyExchangePort = uint32(l.keyPort)
		config.WGTcpCommsPort = uint32(l.nport)
	default:
		return nil, fmt.Errorf("unsupported transport %q", l.transport)
	}
	return config, nil
}

func validateConnection(transport, activeC2 string, l *listener) error {
	wantTransport := l.transport
	if wantTransport == "http" {
		wantTransport = "http(s)"
	}
	if !strings.EqualFold(strings.TrimSpace(transport), wantTransport) {
		return fmt.Errorf("transport got %q, want %q", transport, wantTransport)
	}
	actual, err := url.Parse(activeC2)
	if err != nil {
		return fmt.Errorf("invalid active C2: %w", err)
	}
	expected, err := url.Parse(l.c2URL)
	if err != nil {
		return err
	}
	if actual.Scheme != expected.Scheme || actual.Host != expected.Host || actual.Path != expected.Path ||
		actual.Query().Encode() != expected.Query().Encode() {
		return fmt.Errorf("active C2 got %q, want %q", activeC2, l.c2URL)
	}
	return nil
}

func waitForTarget(ctx context.Context, rpc rpcpb.SliverRPCClient, server, runner *process, l *listener, name, arch, mode string) (*commonpb.Request, error) {
	if mode != "session" && mode != "beacon" {
		return nil, fmt.Errorf("unsupported implant mode %q", mode)
	}
	ctx, cancel := watchProcesses(ctx, server, runner)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	pid := int32(runner.cmd.Process.Pid)
	for {
		if err := processesAlive(server, runner); err != nil {
			return nil, err
		}
		pollCtx, pollCancel := context.WithTimeout(ctx, 5*time.Second)
		var id, osName, targetArch, transport, activeC2 string
		var dead, found bool
		var err error
		if mode == "session" {
			var sessions *clientpb.Sessions
			sessions, err = rpc.GetSessions(pollCtx, &commonpb.Empty{})
			for _, s := range sessions.GetSessions() {
				if s.GetName() == name && s.GetPID() == pid {
					id, osName, targetArch, transport, activeC2, dead, found = s.ID, s.OS, s.Arch, s.Transport, s.ActiveC2, s.IsDead, true
					break
				}
			}
		} else {
			var beacons *clientpb.Beacons
			beacons, err = rpc.GetBeacons(pollCtx, &commonpb.Empty{})
			for _, b := range beacons.GetBeacons() {
				if b.GetName() == name && b.GetPID() == pid {
					id, osName, targetArch, transport, activeC2, dead, found = b.ID, b.OS, b.Arch, b.Transport, b.ActiveC2, b.IsDead, true
					break
				}
			}
		}
		pollCancel()
		if processErr := processesAlive(server, runner); processErr != nil {
			return nil, processErr
		}
		if err != nil {
			return nil, fmt.Errorf("list %ss: %w", mode, err)
		}
		if found {
			if id == "" || dead || osName != "linux" || targetArch != arch {
				return nil, fmt.Errorf("unexpected %s: id=%q dead=%t os=%q arch=%q pid=%d", mode, id, dead, osName, targetArch, pid)
			}
			if err := validateConnection(transport, activeC2, l); err != nil {
				return nil, err
			}
			request := &commonpb.Request{Timeout: int64(20 * time.Second)}
			if mode == "beacon" {
				request.Async, request.BeaconID = true, id
			} else {
				request.SessionID = id
			}
			fmt.Printf("Connected %s %s (%s, linux/%s, pid %d, transport %s)\n", mode, id, name, arch, pid, transport)
			return request, nil
		}
		select {
		case <-ctx.Done():
			if err := processesAlive(server, runner); err != nil {
				return nil, err
			}
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func pingTarget(ctx context.Context, rpc rpcpb.SliverRPCClient, server, runner *process, request *commonpb.Request) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	ctx, stopWatching := watchProcesses(ctx, server, runner)
	defer stopWatching()
	if err := processesAlive(server, runner); err != nil {
		return err
	}
	callCtx, callCancel := context.WithTimeout(ctx, 20*time.Second)
	response, err := rpc.Ping(callCtx, &sliverpb.Ping{Nonce: pingNonce, Request: request})
	callCancel()
	if err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	if response == nil || response.GetResponse().GetErr() != "" {
		return fmt.Errorf("ping returned an empty or failed response: %v", response)
	}
	if request.BeaconID == "" {
		if err := validatePing(response); err != nil {
			return err
		}
		return processesAlive(server, runner)
	}
	metadata := response.GetResponse()
	if !metadata.GetAsync() || metadata.GetTaskID() == "" || metadata.GetBeaconID() != request.BeaconID {
		return errors.New("ping did not return task metadata for the expected beacon")
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastState := ""
	for {
		if err := processesAlive(server, runner); err != nil {
			return err
		}
		pollCtx, pollCancel := context.WithTimeout(ctx, 5*time.Second)
		task, err := rpc.GetBeaconTaskContent(pollCtx, &clientpb.BeaconTask{ID: metadata.TaskID})
		pollCancel()
		if err != nil {
			return fmt.Errorf("fetch ping task: %w", err)
		}
		done, err := checkBeaconPing(task, metadata.TaskID, request.BeaconID)
		if err != nil {
			return err
		}
		if done {
			return processesAlive(server, runner)
		}
		lastState = task.State
		select {
		case <-ctx.Done():
			if err := processesAlive(server, runner); err != nil {
				return err
			}
			return fmt.Errorf("wait for ping task %s: %w (last state %q)", metadata.TaskID, ctx.Err(), lastState)
		case <-ticker.C:
		}
	}
}

func checkBeaconPing(task *clientpb.BeaconTask, taskID, beaconID string) (bool, error) {
	if task == nil || task.ID != taskID || task.BeaconID != beaconID {
		return false, errors.New("ping beacon task correlation mismatch")
	}
	switch task.State {
	case "pending", "sent":
		return false, nil
	case "completed":
		if task.CompletedAt <= 0 {
			return false, errors.New("ping task is completed without a completion timestamp")
		}
		response := &sliverpb.Ping{}
		if err := proto.Unmarshal(task.Response, response); err != nil {
			return false, fmt.Errorf("decode ping beacon response: %w", err)
		}
		if err := validatePing(response); err != nil {
			return false, err
		}
		return true, nil
	default:
		return false, fmt.Errorf("unexpected ping task state %q", task.State)
	}
}

func validatePing(response *sliverpb.Ping) error {
	if response == nil {
		return errors.New("ping returned no response")
	}
	if metadata := response.GetResponse(); metadata.GetErr() != "" || metadata.GetAsync() {
		return fmt.Errorf("ping returned a failure or unfinished asynchronous response: %v", metadata)
	}
	if response.Nonce != pingNonce {
		return fmt.Errorf("ping nonce mismatch: got %d, want %d", response.Nonce, pingNonce)
	}
	return nil
}

func processesAlive(processes ...*process) error {
	for _, p := range processes {
		if err := p.alive(); err != nil {
			return err
		}
	}
	return nil
}

func watchProcesses(ctx context.Context, server, runner *process) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-server.done:
			cancel()
		case <-runner.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}
