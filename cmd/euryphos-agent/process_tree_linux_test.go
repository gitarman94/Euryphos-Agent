//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunManagedProcessKillsLinuxProcessGroupOnForceCancel(t *testing.T) {
	pidFile:=filepath.Join(t.TempDir(),"child.pid")
	ctx,cancel:=context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)
	command:= "sleep 60 & echo $! > "+pidFile+"; wait"
	type result struct{output string;stopped bool;err error}
	done:=make(chan result,1)
	go func(){output,stopped,err:=runManagedProcess(ctx,"sh","-c",command);done<-result{output,stopped,err}}()
	deadline:=time.Now().Add(5*time.Second)
	var childPID int
	for time.Now().Before(deadline){
		raw,err:=os.ReadFile(pidFile)
		if err==nil{
			childPID,_=strconv.Atoi(strings.TrimSpace(string(raw)))
			if childPID>0{break}
		}
		time.Sleep(20*time.Millisecond)
	}
	if childPID<=0{t.Fatal("child process did not start")}
	cancel(errAgentForceCancelRequested)
	select{
	case result:=<-done:
		if !result.stopped||result.err!=nil{t.Fatalf("managed process group cancellation output=%q stopped=%t err=%v",result.output,result.stopped,result.err)}
	case <-time.After(8*time.Second):
		t.Fatal("managed process group did not terminate")
	}
	deadline=time.Now().Add(3*time.Second)
	for time.Now().Before(deadline){
		err:=syscall.Kill(childPID,0)
		if err!=nil&&err==syscall.ESRCH{return}
		stat,readErr:=os.ReadFile(filepath.Join("/proc",strconv.Itoa(childPID),"stat"))
		if readErr!=nil{return}
		fields:=strings.Fields(string(stat))
		if len(fields)>2&&fields[2]=="Z"{return}
		time.Sleep(25*time.Millisecond)
	}
	t.Fatalf("child process %d remained active after Force cancel",childPID)
}

func TestRunManagedProcessPreservesNaturalExitWhenForceCancelArrivesAfterExit(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "parent.pid")
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)

	type processResult struct {
		output  string
		stopped bool
		err     error
	}
	done := make(chan processResult, 1)
	go func() {
		output, stopped, err := runManagedProcess(ctx, "sh", "-c", `printf '%s' "$$" > "$1"; exit 0`, "sh", pidFile)
		done <- processResult{output: output, stopped: stopped, err: err}
	}()

	deadline := time.Now().Add(5 * time.Second)
	parentPID := 0
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(pidFile)
		if err == nil {
			parentPID, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
			if parentPID > 0 && errors.Is(syscall.Kill(parentPID, 0), syscall.ESRCH) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	if parentPID <= 0 {
		t.Fatal("managed process did not write its PID")
	}
	if err := syscall.Kill(parentPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("managed process %d has not exited and been reaped: %v", parentPID, err)
	}

	// The child has exited and cmd.Wait has reaped it, but the caller has not
	// consumed the buffered completion result yet. A late Force Cancel must
	// preserve that natural completion rather than claim it stopped the process.
	cancel(errAgentForceCancelRequested)
	select {
	case result := <-done:
		if result.stopped || result.err != nil {
			t.Fatalf("natural completion was misreported as Force Cancel: output=%q stopped=%t err=%v",
				result.output, result.stopped, result.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("managed process completion was not returned after its natural exit")
	}
}
