//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRunProcessTreeForceCancelStopsDescendant(t *testing.T) {
	ctx,cancel:=context.WithTimeout(context.Background(),250*time.Millisecond)
	defer cancel()
	var output bytes.Buffer
	command:=exec.Command("sh","-c","sleep 30 & echo $!; wait")
	command.Stdout=&output
	command.Stderr=&output
	err:=runProcessTree(ctx,command)
	if !errors.Is(err,context.DeadlineExceeded) {
		t.Fatalf("Force cancel command error=%v, want context deadline exceeded",err)
	}
	fields:=strings.Fields(output.String())
	if len(fields)==0 {
		t.Fatalf("shell did not report child PID before cancellation: %q",output.String())
	}
	childPID,err:=strconv.Atoi(fields[0])
	if err!=nil||childPID<=0 {
		t.Fatalf("invalid child PID %q: %v",fields[0],err)
	}
	deadline:=time.Now().Add(2*time.Second)
	for time.Now().Before(deadline) {
		stat,readErr:=os.ReadFile("/proc/"+strconv.Itoa(childPID)+"/stat")
		if os.IsNotExist(readErr) {
			return
		}
		if readErr==nil {
			// A killed orphan may remain briefly as a zombie until init reaps
			// it. A zombie is no longer executing and cannot survive cancel.
			closeParen:=strings.LastIndex(string(stat),")")
			if closeParen>=0 {
				fields:=strings.Fields(string(stat)[closeParen+1:])
				if len(fields)>0&&fields[0]=="Z" { return }
			}
		}
		time.Sleep(20*time.Millisecond)
	}
	stat,_:=os.ReadFile("/proc/"+strconv.Itoa(childPID)+"/stat")
	t.Fatalf("child process %d remained active after Force cancel: %s",childPID,stat)
}
