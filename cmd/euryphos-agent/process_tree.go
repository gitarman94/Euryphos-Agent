package main

import (
	"bytes"
	"context"
	"errors"
)

var errManagedProcessTreeStopped = errors.New("managed process tree stopped")

type boundedProcessOutput struct {
	buffer bytes.Buffer
	limit int
	truncated bool
}

func (w *boundedProcessOutput) Write(p []byte) (int,error) {
	n:=len(p)
	remaining:=w.limit-w.buffer.Len()
	if remaining>0 {
		if remaining>n { remaining=n }
		_,_=w.buffer.Write(p[:remaining])
	}
	if remaining<n { w.truncated=true }
	return n,nil
}

func (w *boundedProcessOutput) String() string {
	value:=w.buffer.String()
	if w.truncated { value+="\n[output truncated]" }
	return value
}

type processTreeRunner func(context.Context,string,...string)(string,bool,error)
