/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package podexec runs commands in pod containers.
package podexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
	utilexec "k8s.io/client-go/util/exec"
)

// Result is the outcome of a command that ran.
type Result struct {
	Stdout []byte
	Stderr []byte
	// ExitCode is the exit status of the command.
	ExitCode int
}

// Executor runs a command in a container.
type Executor interface {
	// Exec runs cmd and returns its output. A command that runs and exits
	// with a non-zero status is not an error: see Result.ExitCode.
	Exec(ctx context.Context, namespace, pod, container string, cmd []string, stdin io.Reader) (*Result, error)
}

// SPDY runs commands through the API server.
type SPDY struct {
	Config    *rest.Config
	Clientset kubernetes.Interface
}

// Exec implements Executor.
func (s *SPDY) Exec(ctx context.Context, namespace, pod, container string, cmd []string, stdin io.Reader) (*Result, error) {
	req := s.Clientset.CoreV1().RESTClient().Post().
		Resource("pods").Name(pod).Namespace(namespace).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   cmd,
			Stdin:     stdin != nil,
			Stdout:    true,
			Stderr:    true,
		}, scheme.ParameterCodec)
	exec, err := remotecommand.NewSPDYExecutor(s.Config, "POST", req.URL())
	if err != nil {
		return nil, fmt.Errorf("exec in %s/%s: %w", namespace, pod, err)
	}
	var stdout, stderr bytes.Buffer
	err = exec.StreamWithContext(ctx, remotecommand.StreamOptions{Stdin: stdin, Stdout: &stdout, Stderr: &stderr})
	res := &Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if exitErr, ok := errors.AsType[utilexec.ExitError](err); ok {
		res.ExitCode = exitErr.ExitStatus()
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("exec in %s/%s: %w", namespace, pod, err)
	}
	return res, nil
}
