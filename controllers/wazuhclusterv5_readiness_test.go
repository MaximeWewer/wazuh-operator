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

package controllers

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
)

func TestDeploymentRolledOut(t *testing.T) {
	status := func(replicas, ready, updated int32) *appsv1.Deployment {
		return &appsv1.Deployment{Spec: appsv1.DeploymentSpec{Replicas: new(int32(1))},
			Status: appsv1.DeploymentStatus{Replicas: replicas, ReadyReplicas: ready, UpdatedReplicas: updated}}
	}
	if !deploymentRolledOut(status(1, 1, 1)) {
		t.Error("one current, ready pod is rolled out")
	}
	if deploymentRolledOut(status(2, 1, 1)) {
		t.Error("the old pod is ready and the new one is not")
	}
	if deploymentRolledOut(status(1, 1, 0)) {
		t.Error("the pod runs the old template")
	}
}
