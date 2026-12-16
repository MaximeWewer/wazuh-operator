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

// Package wazuh5 builds the Kubernetes objects of a WazuhClusterV5 (Wazuh 5.x).
// It does not share builders with the Wazuh 4 engine: the 5.0 images start as root,
// read their passwords from a credentials file and use other paths and plugins
// (see docs/dev/architecture/wazuh-v5-plan.md, V1 and V2).
package wazuh5

import (
	"strconv"

	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// Names of the objects owned by one WazuhClusterV5.
type Names struct {
	Cluster string
}

// NamesFor returns the object names of the cluster.
func NamesFor(cluster string) Names { return Names{Cluster: cluster} }

func (n Names) Indexer() string            { return n.Cluster + "-indexer" }
func (n Names) IndexerHeadless() string    { return n.Cluster + "-indexer-nodes" }
func (n Names) IndexerCerts() string       { return n.Cluster + "-indexer-certs" }
func (n Names) IndexerCredentials() string { return n.Cluster + "-indexer-credentials" }
func (n Names) Dashboard() string          { return n.Cluster + "-dashboard" }
func (n Names) DashboardCerts() string     { return n.Cluster + "-dashboard-certs" }
func (n Names) DashboardCredentials() string {
	return n.Cluster + "-dashboard-credentials"
}
func (n Names) CA() string          { return n.Cluster + "-ca" }
func (n Names) Credentials() string { return n.Cluster + "-credentials" }

// AppliedCredentials holds the passwords the components use now; Credentials
// holds the ones they should use, which the operator rotates to.
func (n Names) AppliedCredentials() string { return n.Cluster + "-credentials-applied" }

// ManagerAPI is the Service name the dashboard reaches the Server API through.
func (n Names) ManagerAPI() string { return n.Cluster + "-manager-api" }

func (n Names) ManagerMaster() string      { return n.Cluster + "-manager-master" }
func (n Names) ManagerWorker() string      { return n.Cluster + "-manager-worker" }
func (n Names) ManagerCluster() string     { return n.Cluster + "-manager-cluster" }
func (n Names) ManagerAgents() string      { return n.Cluster + "-manager-agents" }
func (n Names) ManagerEnrollment() string  { return n.Cluster + "-manager-enrollment" }
func (n Names) ManagerCerts() string       { return n.Cluster + "-manager-certs" }
func (n Names) ManagerCredentials() string { return n.Cluster + "-manager-credentials" }
func (n Names) ManagerConfig() string      { return n.Cluster + "-manager-config" }
func (n Names) ManagerClusterKey() string  { return n.Cluster + "-manager-cluster-key" }

// ManagerEnrollmentPassword holds the password agents enroll with.
func (n Names) ManagerEnrollmentPassword() string { return n.Cluster + "-manager-enrollment" }

// ManagerMasterHost is the DNS name of the master node, which workers join.
func (n Names) ManagerMasterHost(namespace string) string {
	return n.ManagerMaster() + "-0." + n.ManagerCluster() + "." + namespace + ".svc"
}

// IndexerPodHost is the DNS name a node publishes, which its certificate must carry.
func (n Names) IndexerPodHost(ordinal int, namespace string) string {
	return n.Indexer() + "-" + strconv.Itoa(ordinal) + "." + n.IndexerHeadless() + "." + namespace + ".svc.cluster.local"
}

// Labels of every object of a component.
func Labels(cluster, component, version string) map[string]string {
	l := SelectorLabels(cluster, component)
	l[constants.LabelVersion] = version
	l[constants.LabelPartOf] = constants.AppName
	l[constants.LabelManagedBy] = constants.OperatorName
	return l
}

// SelectorLabels select the pods of a component. They differ from the Wazuh 4 selectors
// by their name label, so a WazuhCluster and a WazuhClusterV5 never select each other's pods.
func SelectorLabels(cluster, component string) map[string]string {
	return map[string]string{
		constants.LabelName:      "wazuh5-" + component,
		constants.LabelInstance:  cluster,
		constants.LabelComponent: component,
	}
}

// IndexerAdminUser is the indexer administrator of the 5.0 images.
const IndexerAdminUser = "admin"

// IndexerURL is the in-cluster URL of the indexer REST API. The .svc form is in the
// certificate whatever the cluster domain.
func IndexerURL(n Names, namespace string) string {
	return "https://" + n.Indexer() + "." + namespace + ".svc:" + strconv.Itoa(portIndexerHTTP)
}

// DashboardURL is the in-cluster URL of the dashboard.
func DashboardURL(n Names, namespace string) string {
	return "https://" + n.Dashboard() + "." + namespace + ".svc:" + strconv.Itoa(portDashboardService)
}

// ManagerAPIUser is the Server API administrator of the 5.0 images.
const ManagerAPIUser = "wazuh"

// ManagerAPIURL is the in-cluster URL of the Server API, a name its certificate carries.
func ManagerAPIURL(n Names, namespace string) string {
	return "https://" + n.ManagerAPI() + "." + namespace + ".svc:" + strconv.Itoa(portManagerAPI)
}
