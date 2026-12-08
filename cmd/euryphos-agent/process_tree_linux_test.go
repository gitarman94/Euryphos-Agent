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
