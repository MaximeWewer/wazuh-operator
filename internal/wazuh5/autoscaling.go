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

package wazuh5

import (
	autoscalingv2 "k8s.io/api/autoscaling/v2"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/hpa"
)

// BuildWorkerAutoscaler returns the HorizontalPodAutoscaler of the workers, or nil when
// autoscaling is off. It scales the WazuhClusterV5, not the StatefulSet: the operator
// then removes workers through the drain.
func BuildWorkerAutoscaler(c *wazuhv1alpha1.WazuhClusterV5) *autoscalingv2.HorizontalPodAutoscaler {
	spec := c.Spec.Manager.Workers.Autoscaling
	if spec == nil || !spec.Enabled {
		return nil
	}
	h := hpa.NewWorkerHPABuilder(c.Name, c.Namespace).WithSpec(spec).Build()
	if h == nil {
		return nil
	}
	h.Name = NamesFor(c.Name).ManagerWorker()
	h.Labels = managerLabels(c, NodeTypeWorker)
	h.Spec.ScaleTargetRef = autoscalingv2.CrossVersionObjectReference{
		APIVersion: wazuhv1alpha1.GroupVersion.String(), Kind: "WazuhClusterV5", Name: c.Name,
	}
	return h
}
