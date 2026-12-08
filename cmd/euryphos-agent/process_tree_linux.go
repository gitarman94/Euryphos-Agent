//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

func runManagedProcess(ctx context.Context,name string,args ...string)(string,bool,error){
	if ctx==nil{return "",false,errors.New("managed process requires a context")}
	if err:=ctx.Err();err!=nil{return "",false,err}
	cmd:=exec.Command(name,args...)
	cmd.SysProcAttr=&syscall.SysProcAttr{Setpgid:true}
	output:=&boundedProcessOutput{limit:64<<10}
	cmd.Stdout=output
	cmd.Stderr=output
	if err:=cmd.Start();err!=nil{return output.String(),false,err}
	done:=make(chan error,1)
	go func(){done<-cmd.Wait()}()
	select{
	case err:=<-done:
		return output.String(),false,err
	case <-ctx.Done():
		killErr:=syscall.Kill(-cmd.Process.Pid,syscall.SIGKILL)
		if errors.Is(killErr,syscall.ESRCH){
			select{
			case waitErr:=<-done:return output.String(),false,waitErr
			case <-time.After(10*time.Second):return output.String(),false,errors.New("managed process exited but child-process group did not settle")
			}
		}
		if killErr!=nil{return output.String(),false,fmt.Errorf("terminate managed process group %d: %w",cmd.Process.Pid,killErr)}
		select{
		case <-done:
			if errors.Is(context.Cause(ctx),errAgentForceCancelRequested){return output.String(),true,nil}
			return output.String(),false,ctx.Err()
		case <-time.After(10*time.Second):
			return output.String(),false,errors.New("managed process group did not terminate after SIGKILL")
		}
	}
}
