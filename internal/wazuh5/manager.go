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
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

const (
	// ComponentManager is the app.kubernetes.io/component value of the manager nodes;
	// constants.LabelManagerNodeType tells the master from the workers.
	ComponentManager = "manager"
	NodeTypeMaster   = "master"
	NodeTypeWorker   = "worker"

	// AnnotationConfigHash records the wazuh-manager.conf a pod was started with.
	AnnotationConfigHash = constants.AnnotationConfigHash

	// KeyClusterKey is the key of the manager cluster key Secret.
	KeyClusterKey = "key"
	// KeyEnrollmentPassword is the key of the enrollment password Secret.
	KeyEnrollmentPassword = "password"

	managerImage = "wazuh/wazuh-manager"

	portManagerAgents     = 1517
	portManagerLegacy     = 1514
	portManagerEnrollment = 1515
	portManagerCluster    = 1516
	portManagerAPI        = 55000

	volEnrollment = "enrollment"
)

// managerDirs are the persisted manager directories: subPath of the data volume to
// mount path. They follow the PERMANENT_DATA list of the image.
var managerDirs = [][2]string{
	{"etc", managerConfDir},
	{"api-configuration", managerHome + "/api/configuration"},
	{"logs", managerHome + "/logs"},
	{"queue", managerHome + "/queue"},
	{"multigroups", managerHome + "/var/multigroups"},
	{"data", managerHome + "/data"},
	// wazuh-db snapshots of global.db, the fallback of a backup without sqlite3.
	{"backup", managerHome + "/backup"},
}

// ManagerParams are the inputs of one manager StatefulSet.
type ManagerParams struct {
	Cluster    *wazuhv1alpha1.WazuhClusterV5
	NodeType   string
	CertHash   string
	ConfigHash string
}

// ManagerImage returns the manager image of a node type.
func ManagerImage(c *wazuhv1alpha1.WazuhClusterV5, nodeType string) string {
	return managerNodeSpec(c, nodeType).Image.ResolveImage(managerImage, c.Spec.Version)
}

func managerNodeSpec(c *wazuhv1alpha1.WazuhClusterV5, nodeType string) *wazuhv1alpha1.ManagerNodeV5Spec {
	if nodeType == NodeTypeWorker {
		return &c.Spec.Manager.Workers.ManagerNodeV5Spec
	}
	return &c.Spec.Manager.Master
}

// ManagerSelectorLabels select the manager pods; with a node type, only those nodes.
func ManagerSelectorLabels(cluster, nodeType string) map[string]string {
	l := SelectorLabels(cluster, ComponentManager)
	if nodeType != "" {
		l[constants.LabelManagerNodeType] = nodeType
	}
	return l
}

func managerLabels(c *wazuhv1alpha1.WazuhClusterV5, nodeType string) map[string]string {
	l := Labels(c.Name, ComponentManager, c.Spec.Version)
	if nodeType != "" {
		l[constants.LabelManagerNodeType] = nodeType
	}
	return l
}

// BuildManagerConfigMap holds wazuh-manager.conf, installed on every pod start.
func BuildManagerConfigMap(c *wazuhv1alpha1.WazuhClusterV5) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: NamesFor(c.Name).ManagerConfig(), Namespace: c.Namespace, Labels: managerLabels(c, "")},
		Data:       map[string]string{managerConfFile: ManagerConfig(c)},
	}
}

// BuildManagerClusterService is the headless Service the nodes find each other through.
func BuildManagerClusterService(c *wazuhv1alpha1.WazuhClusterV5) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: NamesFor(c.Name).ManagerCluster(), Namespace: c.Namespace, Labels: managerLabels(c, "")},
		Spec: corev1.ServiceSpec{
			ClusterIP:                corev1.ClusterIPNone,
			PublishNotReadyAddresses: true,
			Selector:                 ManagerSelectorLabels(c.Name, ""),
			Ports:                    []corev1.ServicePort{tcpPort("cluster", portManagerCluster)},
		},
	}
}

// BuildManagerAgentsService is the Service agents send their events to: every node.
func BuildManagerAgentsService(c *wazuhv1alpha1.WazuhClusterV5) *corev1.Service {
	ports := []corev1.ServicePort{tcpPort("agents-https", portManagerAgents)}
	if c.Spec.Manager.LegacyAgentsEnabled() {
		ports = append(ports, tcpPort("agents-legacy", portManagerLegacy))
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: NamesFor(c.Name).ManagerAgents(), Namespace: c.Namespace, Labels: managerLabels(c, "")},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: ManagerSelectorLabels(c.Name, ""), Ports: ports},
	}
	applyServiceSpec(svc, c.Spec.Manager.AgentsService)
	return svc
}

// BuildManagerEnrollmentService is the Service agents enroll through: the master.
func BuildManagerEnrollmentService(c *wazuhv1alpha1.WazuhClusterV5) *corev1.Service {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: NamesFor(c.Name).ManagerEnrollment(), Namespace: c.Namespace, Labels: managerLabels(c, NodeTypeMaster)},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: ManagerSelectorLabels(c.Name, NodeTypeMaster),
			Ports:    []corev1.ServicePort{tcpPort("enrollment", portManagerEnrollment)},
		},
	}
	applyServiceSpec(svc, c.Spec.Manager.AgentsService)
	return svc
}

// BuildManagerAPIService is the Server API Service: the master.
func BuildManagerAPIService(c *wazuhv1alpha1.WazuhClusterV5) *corev1.Service {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: NamesFor(c.Name).ManagerAPI(), Namespace: c.Namespace, Labels: managerLabels(c, NodeTypeMaster)},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: ManagerSelectorLabels(c.Name, NodeTypeMaster),
			Ports:    []corev1.ServicePort{tcpPort("api", portManagerAPI)},
		},
	}
	applyServiceSpec(svc, c.Spec.Manager.APIService)
	return svc
}

func tcpPort(name string, port int32) corev1.ServicePort {
	return corev1.ServicePort{Name: name, Port: port, TargetPort: intstr.FromInt32(port), Protocol: corev1.ProtocolTCP}
}

// managerPrepareScript lays out /etc/wazuh-manager on the volume. The image defaults
// are copied once; the files the image owns (schema, internal options) are copied on
// every start so an image upgrade takes effect; wazuh-manager.conf, the enrollment
// password and the trust material are written on every start (V8).
func managerPrepareScript() string {
	inst := func(mode, src, dst string) string {
		return fmt.Sprintf("install -o 0 -g %d -m %s %s %s", serviceGID, mode, src, dst)
	}
	lines := []string{
		"set -e",
		`[ -n "$(ls -A /pvc/etc)" ] || cp -a ` + managerConfDir + "/. /pvc/etc/",
		`[ -n "$(ls -A /pvc/data)" ] || cp -a ` + managerHome + "/data/. /pvc/data/",
	}
	for _, f := range []string{"wazuh-manager.schema.json", "wazuh-manager-internal-options.conf"} {
		lines = append(lines, inst("0640", managerConfDir+"/"+f, "/pvc/etc/"+f))
	}
	lines = append(lines,
		inst("0660", "/config/"+managerConfFile, "/pvc/etc/"+managerConfFile),
		// authd generates a random password when the file is missing: write the known one.
		fmt.Sprintf("install -o %[1]d -g %[1]d -m 0640 /enrollment/%[2]s /pvc/etc/authd.pass", serviceGID, KeyEnrollmentPassword),
		// The image ships backup/ as root:wazuh-manager and backup/db as wazuh-manager.
		fmt.Sprintf("install -d -o 0 -g %[1]d -m 0750 /pvc/backup && install -d -o %[1]d -g %[1]d -m 0750 /pvc/backup/db", serviceGID),
		"install -d -o 0 -g "+fmt.Sprint(serviceGID)+" -m 0750 /pvc/etc/certs",
		"install -d -o 0 -g 0 -m 0700 /pvc/etc/ca",
		inst("0640", "/certs-raw/"+KeyRootCA, "/pvc/etc/certs/root-ca.pem"),
		inst("0640", "/certs-raw/"+KeyRootCA, "/pvc/etc/certs/indexer-ca.pem"),
		inst("0640", "/certs-raw/"+KeyManagerCA, "/pvc/etc/ca/root-ca.pem"),
		inst("0640", "/certs-raw/"+KeyRemotedCert, "/pvc/etc/certs/remoted.pem"),
		inst("0640", "/certs-raw/"+KeyRemotedKey, "/pvc/etc/certs/remoted-key.pem"),
		inst("0640", "/certs-raw/"+KeyAPICert, "/pvc/etc/certs/apid.pem"),
		inst("0640", "/certs-raw/"+KeyAPIKey, "/pvc/etc/certs/apid-key.pem"),
	)
	return strings.Join(lines, "\n")
}

// BuildManagerStatefulSet returns the master (one node) or the worker nodes.
func BuildManagerStatefulSet(p ManagerParams) *appsv1.StatefulSet {
	c := p.Cluster
	n := NamesFor(c.Name)
	spec := managerNodeSpec(c, p.NodeType)
	image := ManagerImage(c, p.NodeType)
	pullPolicy := imagePullPolicy(spec.Image)
	master := p.NodeType == NodeTypeMaster

	name, replicas := n.ManagerMaster(), int32(1)
	if !master {
		name, replicas = n.ManagerWorker(), c.Spec.Manager.Workers.Replicas
	}
	storage := spec.StorageSize
	if storage == "" {
		storage = "5Gi"
	}
	storageClass := spec.StorageClassName
	if storageClass == nil {
		storageClass = c.Spec.StorageClassName
	}

	prepareMounts := []corev1.VolumeMount{
		{Name: volConfig, MountPath: "/config", ReadOnly: true},
		{Name: volCertsRaw, MountPath: "/certs-raw", ReadOnly: true},
		{Name: volEnrollment, MountPath: "/enrollment", ReadOnly: true},
		{Name: volData, MountPath: "/pvc/etc", SubPath: "etc"},
		{Name: volData, MountPath: "/pvc/data", SubPath: "data"},
		{Name: volData, MountPath: "/pvc/backup", SubPath: "backup"},
	}
	mounts := []corev1.VolumeMount{{Name: volCredentials, MountPath: "/run/secrets", ReadOnly: true}}
	for _, d := range managerDirs {
		mounts = append(mounts, corev1.VolumeMount{Name: volData, MountPath: d[1], SubPath: d[0]})
	}

	ports := []corev1.ContainerPort{
		{Name: "agents-https", ContainerPort: portManagerAgents},
		{Name: "cluster", ContainerPort: portManagerCluster},
	}
	if c.Spec.Manager.LegacyAgentsEnabled() {
		ports = append(ports, corev1.ContainerPort{Name: "agents-legacy", ContainerPort: portManagerLegacy})
	}
	// A worker does not run the Server API: its status lists apid as stopped.
	status := managerControl + " status 2>/dev/null"
	if master {
		ports = append(ports,
			corev1.ContainerPort{Name: "enrollment", ContainerPort: portManagerEnrollment},
			corev1.ContainerPort{Name: "api", ContainerPort: portManagerAPI})
	} else {
		status += " | grep -v apid"
	}
	probe := []string{"/bin/sh", "-c", status + " | grep -qE 'not running|failed to start|refused its configuration' && exit 1 || exit 0"}

	labels := managerLabels(c, p.NodeType)
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace, Labels: labels},
		Spec: appsv1.StatefulSetSpec{
			Replicas:            new(replicas),
			ServiceName:         n.ManagerCluster(),
			PodManagementPolicy: appsv1.ParallelPodManagement,
			Selector:            &metav1.LabelSelector{MatchLabels: ManagerSelectorLabels(c.Name, p.NodeType)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labels,
					Annotations: map[string]string{AnnotationCertHash: p.CertHash, AnnotationConfigHash: p.ConfigHash},
				},
				Spec: corev1.PodSpec{
					// Root start on purpose, as for the indexer (V2).
					AutomountServiceAccountToken: new(false),
					ImagePullSecrets:             c.Spec.ImagePullSecrets,
					NodeSelector:                 spec.NodeSelector,
					Tolerations:                  spec.Tolerations,
					Affinity:                     spec.Affinity,
					Volumes: []corev1.Volume{
						credentialsVolume(),
						secretVolume(volCredentialsSecret, n.ManagerCredentials()),
						secretVolume(volCertsRaw, n.ManagerCerts()),
						secretVolume(volEnrollment, n.ManagerEnrollmentPassword()),
						{Name: volConfig, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: n.ManagerConfig()},
						}}},
					},
					InitContainers: []corev1.Container{
						installCredentialsContainer(image, pullPolicy),
						{
							Name:            "prepare",
							Image:           image,
							ImagePullPolicy: pullPolicy,
							Command:         []string{"/bin/sh", "-c", managerPrepareScript()},
							Resources:       smallResources(),
							VolumeMounts:    prepareMounts,
						},
					},
					Containers: []corev1.Container{{
						Name:            "wazuh-manager",
						Image:           image,
						ImagePullPolicy: pullPolicy,
						Env: []corev1.EnvVar{
							{Name: "WAZUH_NODE_NAME", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}}},
							{Name: "WAZUH_NODE_TYPE", Value: p.NodeType},
							{Name: "WAZUH_CLUSTER_KEY", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: n.ManagerClusterKey()}, Key: KeyClusterKey,
							}}},
						},
						Ports:          ports,
						Resources:      resourcesOr(spec.Resources, "500m", "1Gi", "2Gi"),
						VolumeMounts:   mounts,
						StartupProbe:   managerProbe(probe, 10, 30),
						ReadinessProbe: managerProbe(probe, 15, 4),
						LivenessProbe:  managerProbe(probe, 30, 5),
					}},
				},
			},
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{
				ObjectMeta: metav1.ObjectMeta{Name: volData},
				Spec: corev1.PersistentVolumeClaimSpec{
					AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					StorageClassName: storageClass,
					Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse(storage)}},
				},
			}},
		},
	}
}

// managerProbe runs wazuh-manager-control status, which queries every daemon and can
// take over 10 seconds on a busy node: a short timeout restarts healthy managers.
func managerProbe(cmd []string, period, failures int32) *corev1.Probe {
	p := execProbe(cmd, period, failures)
	p.TimeoutSeconds = 30
	return p
}
