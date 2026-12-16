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
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

// ReasonNameConflict is reported when a WazuhCluster and a WazuhClusterV5 share a name
// in a namespace: both derive their object names (Services, Secrets) from it.
const ReasonNameConflict = "NameConflict"

// nameConflict reports whether self must stand back because a cluster of the other
// kind with the same name was created first. Equal creation times go to the
// WazuhCluster, so an existing Wazuh 4 deployment is never stopped by a new object.
func nameConflict(ctx context.Context, c client.Reader, self client.Object) (string, error) {
	var other client.Object
	selfIsV4 := false
	switch self.(type) {
	case *wazuhv1.WazuhCluster:
		other, selfIsV4 = &wazuhv1alpha1.WazuhClusterV5{}, true
	case *wazuhv1alpha1.WazuhClusterV5:
		other = &wazuhv1.WazuhCluster{}
	default:
		return "", fmt.Errorf("unexpected cluster type %T", self)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(self), other); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return "", nil
		}
		return "", err
	}
	if !olderWins(other.GetCreationTimestamp(), self.GetCreationTimestamp(), !selfIsV4) {
		return "", nil
	}
	kind := "WazuhClusterV5"
	if !selfIsV4 {
		kind = "WazuhCluster"
	}
	return fmt.Sprintf("a %s named %q already exists in namespace %q: rename one of them",
		kind, self.GetName(), self.GetNamespace()), nil
}

// olderWins reports whether other takes the name from self: it was created first, or at
// the same time and otherWinsTies.
func olderWins(other, self metav1.Time, otherWinsTies bool) bool {
	if other.Equal(&self) {
		return otherWinsTies
	}
	return other.Before(&self)
}
