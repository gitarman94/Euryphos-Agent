package main

import (
	"bytes"
	"context"
	"errors"
	"sync"
)

var errManagedProcessTreeStopped = errors.New("managed process tree stopped")

type boundedProcessOutput struct {
	mu sync.Mutex
	buffer bytes.Buffer
	limit int
	truncated bool
}

// Write appends process output while enforcing the configured capture limit.
func (w *boundedProcessOutput) Write(p []byte) (int,error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n:=len(p)
	remaining:=w.limit-w.buffer.Len()
	if remaining>0 {
		if remaining>n { remaining=n }
		_,_=w.buffer.Write(p[:remaining])
	}
	if remaining<n { w.truncated=true }
	return n,nil
}

// String returns captured process output with a truncation notice when required.
func (w *boundedProcessOutput) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	value:=w.buffer.String()
	if w.truncated { value+="\n[output truncated]" }
	return value
}

type processTreeRunner func(context.Context,string,...string)(string,bool,error)
