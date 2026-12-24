//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func TestValidateConnection(t *testing.T) {
	for _, tc := range []struct {
		name, transport, actual, expected, kind string
		valid                                   bool
	}{
		{"mtls", "mtls", "mtls://127.0.0.1:1234", "mtls://127.0.0.1:1234", "mtls", true},
		{"wireguard", "wg", "wg://127.0.0.1:1234", "wg://127.0.0.1:1234", "wg", true},
		{"http query ordering", "http(s)", "http://127.0.0.1:1234?poll-timeout=1s&force-http=true", "http://127.0.0.1:1234?force-http=true&poll-timeout=1s", "http", true},
		{"wrong transport", "http(s)", "mtls://127.0.0.1:1234", "mtls://127.0.0.1:1234", "mtls", false},
		{"wrong scheme", "mtls", "http://127.0.0.1:1234", "mtls://127.0.0.1:1234", "mtls", false},
		{"wrong listener", "mtls", "mtls://127.0.0.1:4321", "mtls://127.0.0.1:1234", "mtls", false},
		{"missing callback", "mtls", "", "mtls://127.0.0.1:1234", "mtls", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateConnection(tc.transport, tc.actual, &listener{transport: tc.kind, c2URL: tc.expected})
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t, error=%v", tc.valid, err)
			}
		})
	}
}

func TestCheckBeaconPing(t *testing.T) {
	payload, err := proto.Marshal(&sliverpb.Ping{Nonce: pingNonce})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*clientpb.BeaconTask)
		done   bool
		failed bool
	}{
		{"completed", func(*clientpb.BeaconTask) {}, true, false},
		{"pending with bytes", func(task *clientpb.BeaconTask) { task.State = "pending" }, false, false},
		{"sent with bytes", func(task *clientpb.BeaconTask) { task.State = "sent" }, false, false},
		{"wrong task", func(task *clientpb.BeaconTask) { task.ID = "other" }, false, true},
		{"wrong beacon", func(task *clientpb.BeaconTask) { task.BeaconID = "other" }, false, true},
		{"canceled", func(task *clientpb.BeaconTask) { task.State = "canceled" }, false, true},
		{"missing timestamp", func(task *clientpb.BeaconTask) { task.CompletedAt = 0 }, false, true},
		{"malformed response", func(task *clientpb.BeaconTask) { task.Response = []byte{0xff} }, false, true},
		{"empty response", func(task *clientpb.BeaconTask) { task.Response = nil }, false, true},
		{"wrong nonce", func(task *clientpb.BeaconTask) {
			task.Response, _ = proto.Marshal(&sliverpb.Ping{Nonce: 42})
		}, false, true},
		{"implant error", func(task *clientpb.BeaconTask) {
			task.Response, _ = proto.Marshal(&sliverpb.Ping{Nonce: pingNonce, Response: &commonpb.Response{Err: "failed"}})
		}, false, true},
		{"unfinished response", func(task *clientpb.BeaconTask) {
			task.Response, _ = proto.Marshal(&sliverpb.Ping{Nonce: pingNonce, Response: &commonpb.Response{Async: true}})
		}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := &clientpb.BeaconTask{ID: "task", BeaconID: "beacon", State: "completed", CompletedAt: 1, Response: payload}
			tc.change(task)
			done, err := checkBeaconPing(task, "task", "beacon")
			if done != tc.done || (err != nil) != tc.failed {
				t.Fatalf("done=%t, error=%v", done, err)
			}
		})
	}
}

type fakeRPC struct {
	rpcpb.SliverRPCClient
	beacons   []*clientpb.Beacon
	taskCalls int
	complete  bool
}

func (f *fakeRPC) GetBeacons(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Beacons, error) {
	return &clientpb.Beacons{Beacons: f.beacons}, nil
}

func (f *fakeRPC) Ping(context.Context, *sliverpb.Ping, ...grpc.CallOption) (*sliverpb.Ping, error) {
	return &sliverpb.Ping{Response: &commonpb.Response{Async: true, TaskID: "task", BeaconID: "beacon"}}, nil
}

func (f *fakeRPC) GetBeaconTaskContent(context.Context, *clientpb.BeaconTask, ...grpc.CallOption) (*clientpb.BeaconTask, error) {
	f.taskCalls++
	response, _ := proto.Marshal(&sliverpb.Ping{Nonce: pingNonce})
	task := &clientpb.BeaconTask{ID: "task", BeaconID: "beacon", State: "sent", Response: response}
	if f.complete && f.taskCalls > 1 {
		task.State, task.CompletedAt = "completed", 1
	}
	return task, nil
}

func fakeProcess(pid int) *process {
	return &process{cmd: &exec.Cmd{Path: "test-process", Process: &os.Process{Pid: pid}}, done: make(chan struct{})}
}

func TestWaitForTargetIgnoresPreviousExecution(t *testing.T) {
	l := &listener{transport: "mtls", c2URL: "mtls://127.0.0.1:1234"}
	rpc := &fakeRPC{beacons: []*clientpb.Beacon{
		{ID: "stale", Name: "same-library", PID: 1, IsDead: true},
		{ID: "beacon", Name: "same-library", PID: 2, OS: "linux", Arch: "amd64", Transport: "mtls", ActiveC2: l.c2URL},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	request, err := waitForTarget(ctx, rpc, fakeProcess(3), fakeProcess(2), l, "same-library", "amd64", "beacon")
	if err != nil || request.GetBeaconID() != "beacon" || !request.GetAsync() {
		t.Fatalf("request=%v, error=%v", request, err)
	}
}

func TestPingTargetRequiresCompletedTask(t *testing.T) {
	for _, complete := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending is not success", true: "waits for completion"}[complete], func(t *testing.T) {
			rpc := &fakeRPC{complete: complete}
			timeout := 20 * time.Millisecond
			if complete {
				timeout = 2 * time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			err := pingTarget(ctx, rpc, fakeProcess(1), fakeProcess(2), &commonpb.Request{Async: true, BeaconID: "beacon"})
			if (err == nil) != complete {
				t.Fatalf("complete=%t, task calls=%d, error=%v", complete, rpc.taskCalls, err)
			}
			if complete && rpc.taskCalls < 2 {
				t.Fatal("accepted a task before completion")
			}
		})
	}
}
