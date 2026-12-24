package controllers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.f110.dev/kubeproto/go/apis/corev1"
	"go.f110.dev/kubeproto/go/apis/metav1"
	"k8s.io/apimachinery/pkg/labels"

	"go.f110.dev/heimdallr/pkg/k8s/api/etcd"
	"go.f110.dev/heimdallr/pkg/k8s/api/etcdv1alpha2"
	"go.f110.dev/heimdallr/pkg/k8s/controllers/controllertest"
	"go.f110.dev/heimdallr/pkg/k8s/k8sfactory"
	"go.f110.dev/heimdallr/pkg/logger"
)

func TestEtcdController(t *testing.T) {
	etcdClusterBase := etcd.Factory(nil,
		k8sfactory.Name(normalizeName(t.Name())),
		k8sfactory.Namespace(metav1.NamespaceDefault),
		k8sfactory.Created,
		etcd.Member(3),
		etcd.EnableAntiAffinity,
		etcd.MemberStatus(nil),
	)

	t.Run("CreatingFirstMember", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		etcdMockMaintenance := NewMockMaintenance()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			mockOpt,
		)

		e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhasePending))
		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated := etcd.Factory(e, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseInitializing))
		updated.Status.ClientEndpoint = fmt.Sprintf("https://%s-client.%s.svc.cluster.local:2379", e.Name, e.Namespace)
		updated.Status.ClientCertSecretName = fmt.Sprintf("etcd-%s-client-cert", e.Name)
		runner.AssertUpdateAction(t, "status", updated)
		namespace := k8sfactory.Namespace(e.Namespace)
		runner.AssertCreateAction(t, k8sfactory.SecretFactory(nil, k8sfactory.Namef("etcd-%s-ca", e.Name), namespace))
		runner.AssertCreateAction(t, k8sfactory.SecretFactory(nil, k8sfactory.Namef("etcd-%s-server-cert", e.Name), namespace))
		runner.AssertCreateAction(t, k8sfactory.SecretFactory(nil, k8sfactory.Namef("etcd-%s-client-cert", e.Name), namespace))
		runner.AssertCreateAction(t, k8sfactory.ServiceAccountFactory(nil, k8sfactory.Namef("%s-etcd", e.Name), namespace))
		runner.AssertCreateAction(t, k8sfactory.RoleFactory(nil, k8sfactory.Namef("%s-etcd", e.Name), namespace))
		runner.AssertCreateAction(t, k8sfactory.RoleBindingFactory(nil, k8sfactory.Namef("%s-etcd", e.Name), namespace))
		runner.AssertCreateAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-1", e.Name), namespace))
		runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), namespace))
		runner.AssertCreateAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-client", e.Name), namespace))
		updated = etcd.Factory(e, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseInitializing))
		runner.AssertUpdateAction(t, "status", updated)
		runner.AssertNoUnexpectedAction(t)

		pod, err := runner.CoreClient.CoreV1.GetPod(context.TODO(), e.Namespace, fmt.Sprintf("%s-1", e.Name), metav1.GetOptions{})
		require.NoError(t, err)

		assert.Contains(t, pod.Spec.Containers[0].Args, "--initial-cluster-state=new")
		require.NotNil(t, pod.Spec.Affinity)
		assert.NotNil(t, pod.Spec.Affinity.PodAntiAffinity)
	})

	t.Run("CreatingMember", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		etcdMockMaintenance := NewMockMaintenance()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			mockOpt,
		)
		require.NoError(t, err)

		e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseCreating))
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		cluster.registerBasicObjectOfEtcdCluster(runner)
		member := cluster.AllMembers()[0]
		member.Pod = k8sfactory.PodFactory(member.Pod, k8sfactory.Created, k8sfactory.Ready)
		runner.RegisterFixtures(member.Pod)

		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated := e.DeepCopy()
		updated.Status.ClientEndpoint = fmt.Sprintf("https://%s-client.%s.svc.cluster.local:2379", e.Name, e.Namespace)
		updated.Status.ClientCertSecretName = fmt.Sprintf("etcd-%s-client-cert", e.Name)
		// The member that the operator has added before creating the Pod hasn't joined the cluster yet.
		updated.Status.Members = append([]etcdv1alpha2.MemberStatus{{}}, updated.Status.Members...)
		runner.AssertCreateAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-2", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertUpdateAction(t, "", k8sfactory.PodFactory(member.Pod, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))
		runner.AssertUpdateAction(t, "status", updated)
		runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertNoUnexpectedAction(t)

		pods, err := runner.CoreClient.CoreV1.ListPod(context.TODO(), e.Namespace, metav1.ListOptions{LabelSelector: etcd.LabelNameClusterName + "=" + e.Name})
		require.NoError(t, err)
		assert.Len(t, pods.Items, 2)

		found := false
		for _, v := range pods.Items {
			if slices.Contains(v.Spec.Containers[0].Args, "--initial-cluster-state=existing") {
				if found {
					assert.Fail(t, "Both nodes has initial-cluster-state=existing")
				}

				found = true
			}
		}
		assert.True(t, found, "Both nodes has initial-cluster-state=new")

		portNames := make([]string, 0)
		for _, v := range member.Pod.Spec.Containers[0].Ports {
			portNames = append(portNames, v.Name)
		}
		assert.Contains(t, portNames, "metrics")
	})

	t.Run("RetryCreating", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		etcdMockMaintenance := NewMockMaintenance()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			mockOpt,
		)
		require.NoError(t, err)

		e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseCreating))
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		cluster.registerBasicObjectOfEtcdCluster(runner)
		members := cluster.AllMembers()
		runner.RegisterFixtures(
			k8sfactory.PodFactory(members[0].Pod, k8sfactory.Created, k8sfactory.NotReady, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))),
			k8sfactory.PodFactory(members[1].Pod, k8sfactory.Created, k8sfactory.PodFailed),
		)

		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.Background(), e.Namespace, e.Name, metav1.GetOptions{})
		require.NoError(t, err)
		runner.AssertDeleteAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-1", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertDeleteAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-2", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertUpdateAction(t, "status", updated)
		runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertNoUnexpectedAction(t)
	})

	t.Run("PreparingUpdate", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		etcdMockMaintenance := NewMockMaintenance()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			mockOpt,
		)
		require.NoError(t, err)

		e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning), etcd.Ready)
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		cluster.registerBasicObjectOfEtcdCluster(runner)
		for _, v := range cluster.AllMembers() {
			v.Pod = k8sfactory.PodFactory(v.Pod, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339)))
			runner.RegisterFixtures(v.Pod)
			etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
			e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})
		}
		e = etcd.Factory(e, etcd.Version("v3.6.15"))

		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated := e.DeepCopy()
		updated.Status.ClientEndpoint = fmt.Sprintf("https://%s-client.%s.svc.cluster.local:2379", e.Name, e.Namespace)
		updated.Status.ClientCertSecretName = fmt.Sprintf("etcd-%s-client-cert", e.Name)
		updated.Status.OperatorVersion = controller.operatorVersion
		// The member that the operator has added before creating the Pod hasn't joined the cluster yet.
		updated.Status.Members = append([]etcdv1alpha2.MemberStatus{{}}, updated.Status.Members...)
		runner.AssertCreateAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-4", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertUpdateAction(t, "status", updated)
		runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertNoUnexpectedAction(t)

		pods, err := runner.CoreClient.CoreV1.ListPod(context.TODO(), e.Namespace, metav1.ListOptions{LabelSelector: etcd.LabelNameClusterName + "=" + e.Name})
		require.NoError(t, err)
		require.Len(t, pods.Items, 4)

		var temporaryMember *corev1.Pod
		for _, v := range pods.Items {
			if metav1.HasAnnotation(v.ObjectMeta, etcd.AnnotationKeyTemporaryMember) {
				temporaryMember = &v
				break
			}
		}
		require.NotNil(t, temporaryMember, "Could not find temporary member")
		assert.Contains(t, temporaryMember.Spec.Containers[0].Args, "--initial-cluster-state=existing")
		assert.Contains(t, temporaryMember.Annotations, etcd.AnnotationKeyTemporaryMember)
		assert.Nil(t, temporaryMember.Spec.Affinity)
	})

	t.Run("UpdatingMember", func(t *testing.T) {
		t.Parallel()

		t.Run("DeleteMember", func(t *testing.T) {
			t.Parallel()

			runner := controllertest.NewTestRunner()
			etcdMockCluster := NewMockCluster()
			etcdMockMaintenance := NewMockMaintenance()
			mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
			controller, err := NewEtcdController(
				runner.SharedInformerFactory,
				runner.CoreSharedInformerFactory,
				metav1.NamespaceAll,
				&runner.CoreClient.Set,
				runner.Client.EtcdV1alpha2,
				runner.K8sCoreClient,
				nil,
				"cluster.local",
				false,
				nil,
				mockOpt,
			)
			require.NoError(t, err)

			e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning), etcd.Ready)
			cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
			cluster.registerBasicObjectOfEtcdCluster(runner)
			for _, v := range cluster.AllMembers() {
				v.Pod.Labels[etcd.LabelNameEtcdVersion] = "v3.3.0"
				runner.RegisterFixtures(
					k8sfactory.PodFactory(v.Pod,
						k8sfactory.Created,
						k8sfactory.Ready,
						k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339)),
					),
				)
				etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
				e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})
			}
			tempMemberPod := cluster.newTemporaryMemberPodSpec(etcd.RecommendedVersion, []string{})
			runner.RegisterFixtures(k8sfactory.PodFactory(tempMemberPod, k8sfactory.Created, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))

			err = runner.Reconcile(controller, e)
			require.NoError(t, err)

			updated := etcd.Factory(e, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseUpdating), etcd.CreatedStatus)
			updated.Status.Members = updated.Status.Members[1:]
			runner.AssertDeleteAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-1", e.Name), k8sfactory.Namespace(e.Namespace)))
			runner.AssertUpdateAction(t, "status", updated)
			runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
			runner.AssertNoUnexpectedAction(t)
		})

		t.Run("StartMember", func(t *testing.T) {
			t.Parallel()

			runner := controllertest.NewTestRunner()
			etcdMockCluster := NewMockCluster()
			etcdMockMaintenance := NewMockMaintenance()
			mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
			controller, err := NewEtcdController(
				runner.SharedInformerFactory,
				runner.CoreSharedInformerFactory,
				metav1.NamespaceAll,
				&runner.CoreClient.Set,
				runner.Client.EtcdV1alpha2,
				runner.K8sCoreClient,
				nil,
				"cluster.local",
				false,
				nil,
				mockOpt,
			)
			require.NoError(t, err)

			e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseUpdating), etcd.Ready)
			cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
			cluster.registerBasicObjectOfEtcdCluster(runner)
			for _, v := range cluster.AllMembers()[1:] {
				v.Pod.Labels[etcd.LabelNameEtcdVersion] = "v3.3.0"
				runner.RegisterFixtures(
					k8sfactory.PodFactory(v.Pod,
						k8sfactory.Ready,
						k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339)),
					),
				)
				etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
				e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})
			}
			tempMemberPod := cluster.newTemporaryMemberPodSpec(etcd.RecommendedVersion, []string{})
			runner.RegisterFixtures(k8sfactory.PodFactory(tempMemberPod, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))

			err = runner.Reconcile(controller, e)
			require.NoError(t, err)

			updated := etcd.Factory(e, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseUpdating), etcd.CreatedStatus)
			// The member that the operator has added before creating the Pod hasn't joined the cluster yet.
			updated.Status.Members = append([]etcdv1alpha2.MemberStatus{{}}, updated.Status.Members...)
			runner.AssertCreateAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-1", e.Name), k8sfactory.Namespace(e.Namespace)))
			runner.AssertUpdateAction(t, "status", updated)
			runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
			runner.AssertNoUnexpectedAction(t)
		})
	})

	t.Run("TeardownUpdating", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		etcdMockMaintenance := NewMockMaintenance()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			mockOpt,
		)
		require.NoError(t, err)

		e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseUpdating), etcd.Ready)
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		cluster.registerBasicObjectOfEtcdCluster(runner)
		for _, v := range cluster.AllMembers() {
			runner.RegisterFixtures(k8sfactory.PodFactory(v.Pod, k8sfactory.Created, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))
			etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
			e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})
		}
		tempMemberPod := cluster.newTemporaryMemberPodSpec(etcd.RecommendedVersion, []string{})
		runner.RegisterFixtures(k8sfactory.PodFactory(tempMemberPod, k8sfactory.Created, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))

		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated := etcd.Factory(e, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseUpdating), etcd.CreatedStatus)
		runner.AssertDeleteAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-4", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertUpdateAction(t, "status", updated)
		runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertNoUnexpectedAction(t)
	})

	t.Run("Repair", func(t *testing.T) {
		t.Parallel()

		etcdContainerExited := func(object interface{}) {
			pod := object.(*corev1.Pod)
			statuses := make([]corev1.ContainerStatus, 0)
			for _, cs := range pod.Status.ContainerStatuses {
				if cs.Name == "etcd" {
					cs.Ready = false
					cs.State = &corev1.ContainerState{
						Terminated: &corev1.ContainerStateTerminated{
							ExitCode: 1,
							Reason:   "Error",
						},
					}
				}
				statuses = append(statuses, cs)
			}
			pod.Status.ContainerStatuses = statuses
		}

		cases := []struct {
			Name        string
			PodMutation []k8sfactory.Trait
		}{
			{
				Name:        "PodSucceeded",
				PodMutation: []k8sfactory.Trait{k8sfactory.PodSucceeded},
			},
			{
				Name:        "PodFailed",
				PodMutation: []k8sfactory.Trait{k8sfactory.PodFailed},
			},
			{
				Name:        "EtcdPodError",
				PodMutation: []k8sfactory.Trait{etcdContainerExited},
			},
			{
				Name: "PodNotRunning",
				PodMutation: []k8sfactory.Trait{
					k8sfactory.NotReady,
					k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, ""),
					etcdContainerExited,
				},
			},
		}

		for _, tc := range cases {
			if tc.PodMutation == nil {
				t.Fatalf("PodMutation of %s is nil", tc.Name)
			}

			tc := tc
			t.Run(tc.Name, func(t *testing.T) {
				t.Parallel()

				runner := controllertest.NewTestRunner()
				etcdMockCluster := NewMockCluster()
				etcdMockMaintenance := NewMockMaintenance()
				mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
				controller, err := NewEtcdController(
					runner.SharedInformerFactory,
					runner.CoreSharedInformerFactory,
					metav1.NamespaceAll,
					&runner.CoreClient.Set,
					runner.Client.EtcdV1alpha2,
					runner.K8sCoreClient,
					nil,
					"cluster.local",
					false,
					nil,
					mockOpt,
				)
				require.NoError(t, err)

				e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning), etcd.Ready)
				cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
				cluster.registerBasicObjectOfEtcdCluster(runner)
				for i, v := range cluster.AllMembers() {
					v.Pod = k8sfactory.PodFactory(v.Pod,
						k8sfactory.CreatedAt(time.Now().Add(-6*time.Minute)),
						k8sfactory.Ready,
						k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339)),
					)
					etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
					e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})

					if i == 0 {
						v.Pod = k8sfactory.PodFactory(v.Pod, tc.PodMutation...)
					}
				}
				for _, v := range cluster.AllMembers() {
					runner.RegisterFixtures(v.Pod)
				}

				err = runner.Reconcile(controller, e)
				require.NoError(t, err)

				updated := etcd.Factory(e, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseDegrading), etcd.CreatedStatus)
				updated.Status.Members = updated.Status.Members[1:]
				runner.AssertDeleteAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-1", e.Name), k8sfactory.Namespace(e.Namespace)))
				runner.AssertUpdateAction(t, "status", updated)
				runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
				runner.AssertNoUnexpectedAction(t)
			})
		}
	})

	t.Run("TemporaryMemberOnly", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		etcdMockMaintenance := NewMockMaintenance()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			mockOpt,
		)
		require.NoError(t, err)

		e := etcd.Factory(etcdClusterBase,
			etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning),
			etcd.Ready,
			etcd.Backup(30, 5),
			etcd.BackupToMinIO(
				"etcdcontroller",
				"/backup",
				false,
				"test",
				metav1.NamespaceDefault,
				&etcdv1alpha2.AWSCredentialSelector{
					Name:               "test",
					Namespace:          metav1.NamespaceDefault,
					AccessKeyIDKey:     "accesskey",
					SecretAccessKeyKey: "secretkey",
				},
			),
		)
		e.Status.Backup = &etcdv1alpha2.BackupStatus{
			Succeeded: true,
			History: []etcdv1alpha2.BackupStatusHistory{
				{
					Succeeded: true,
					Path:      "backup/latest",
				},
			},
		}
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		cluster.registerBasicObjectOfEtcdCluster(runner)
		for _, v := range cluster.AllMembers() {
			etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
			e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})
		}
		tempMemberPod := cluster.newTemporaryMemberPodSpec(etcd.RecommendedVersion, []string{})
		// If only exists a temporary member, always failed the readiness probe of the etcd controller.
		// Hence, The status of the Pod is not ready.
		tempMemberPod = k8sfactory.PodFactory(tempMemberPod,
			k8sfactory.NotReady,
			k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339)),
		)
		runner.RegisterFixtures(tempMemberPod)

		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated := etcd.Factory(e, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseInitializing), etcd.CreatedStatus)
		updated.Status.LastReadyTransitionTime = nil
		updated.Status.Restored = &etcdv1alpha2.RestoredStatus{Path: "backup/latest"}
		runner.AssertUpdateAction(t, "status", updated)
		runner.AssertDeleteAction(t, tempMemberPod)
		runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertNoUnexpectedAction(t)
	})

	t.Run("LostQuorumWithoutBackup", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			Name          string
			ClusterTraits []k8sfactory.Trait
			PodTraits     [][]k8sfactory.Trait
			Recreate      bool
		}{
			{
				Name:     "NoPods",
				Recreate: true,
			},
			{
				Name:      "AllPodsFailed",
				PodTraits: [][]k8sfactory.Trait{{k8sfactory.PodFailed}, {k8sfactory.PodFailed}, {k8sfactory.PodFailed}},
				Recreate:  true,
			},
			{
				Name:      "MinorityRunning",
				PodTraits: [][]k8sfactory.Trait{{k8sfactory.Ready}, {k8sfactory.PodFailed}, {k8sfactory.PodFailed}},
				Recreate:  false,
			},
			{
				Name:          "PersistentData",
				ClusterTraits: []k8sfactory.Trait{etcd.PersistentData},
				Recreate:      false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.Name, func(t *testing.T) {
				t.Parallel()

				runner := controllertest.NewTestRunner()
				etcdMockCluster := NewMockCluster()
				etcdMockMaintenance := NewMockMaintenance()
				mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
				controller, err := NewEtcdController(
					runner.SharedInformerFactory,
					runner.CoreSharedInformerFactory,
					metav1.NamespaceAll,
					&runner.CoreClient.Set,
					runner.Client.EtcdV1alpha2,
					runner.K8sCoreClient,
					nil,
					"cluster.local",
					false,
					nil,
					mockOpt,
				)
				require.NoError(t, err)

				e := etcd.Factory(etcdClusterBase, append([]k8sfactory.Trait{
					k8sfactory.Name(normalizeName(t.Name())),
					etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning),
					etcd.Ready,
					etcd.CreatingCompleted,
				}, tc.ClusterTraits...)...)
				cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
				cluster.registerBasicObjectOfEtcdCluster(runner)
				members := cluster.AllMembers()
				for i, traits := range tc.PodTraits {
					pod := k8sfactory.PodFactory(members[i].Pod, append([]k8sfactory.Trait{
						k8sfactory.CreatedAt(time.Now().Add(-6 * time.Minute)),
						k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339)),
					}, traits...)...)
					runner.RegisterFixtures(pod)
				}

				err = runner.Reconcile(controller, e)
				require.NoError(t, err)

				for i := range tc.PodTraits {
					if tc.Recreate {
						runner.AssertDeleteAction(t, members[i].Pod)
					} else {
						_, err := runner.CoreClient.CoreV1.GetPod(context.Background(), e.Namespace, members[i].Pod.Name, metav1.GetOptions{})
						assert.NoError(t, err)
					}
				}

				updated, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.Background(), e.Namespace, e.Name, metav1.GetOptions{})
				require.NoError(t, err)
				if tc.Recreate {
					assert.Nil(t, updated.Status.LastReadyTransitionTime)
				} else {
					assert.NotNil(t, updated.Status.LastReadyTransitionTime)
				}
				assert.Nil(t, updated.Status.Restored)
			})
		}
	})

	t.Run("WatchOnlyTheNamespace", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			"watched",
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			nil,
		)
		require.NoError(t, err)
		for _, ns := range []string{"watched", "unwatched"} {
			require.NoError(t, runner.Client.Tracker().Add(etcd.Factory(nil, k8sfactory.Name("test"), k8sfactory.Namespace(ns))))
		}
		startInformers(t, runner, controller.ListerSynced())

		clusters, err := controller.clusterLister.List(metav1.NamespaceAll, labels.Everything())
		require.NoError(t, err)
		require.Len(t, clusters, 1)
		assert.Equal(t, "watched", clusters[0].Namespace)
	})
}

func TestEtcdController_Backup(t *testing.T) {
	etcdClusterBase := etcd.Factory(nil,
		k8sfactory.Name(normalizeName(t.Name())),
		k8sfactory.Namespace(metav1.NamespaceDefault),
		k8sfactory.Created,
		etcd.Member(3),
		etcd.EnableAntiAffinity,
		etcd.MemberStatus(nil),
	)

	t.Run("MinIO", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		etcdMockMaintenance := NewMockMaintenance()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
		transport := httpmock.NewMockTransport()
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			transport,
			mockOpt,
		)
		require.NoError(t, err)

		minIOService, minIOSecret := minIOFixtures()
		runner.RegisterFixtures(minIOService, minIOSecret)

		e := etcd.Factory(etcdClusterBase,
			k8sfactory.Name(normalizeName(t.Name())),
			etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning),
		)
		e.Spec.Backup = &etcdv1alpha2.BackupSpec{
			IntervalInSeconds: 30,
			Storage: &etcdv1alpha2.BackupStorageSpec{
				MinIO: &etcdv1alpha2.BackupStorageMinIOSpec{
					ServiceSelector: &etcdv1alpha2.ObjectSelector{Name: minIOService.Name, Namespace: minIOService.Namespace},
					CredentialSelector: &etcdv1alpha2.AWSCredentialSelector{
						Name:               minIOSecret.Name,
						Namespace:          minIOSecret.Namespace,
						AccessKeyIDKey:     "accesskey",
						SecretAccessKeyKey: "secretkey",
					},
					Path:   "/backup",
					Bucket: "etcdcontroller",
				},
			},
			MaxBackups: 0,
		}
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		cluster.registerBasicObjectOfEtcdCluster(runner)
		for _, v := range cluster.AllMembers() {
			runner.RegisterFixtures(k8sfactory.PodFactory(v.Pod, k8sfactory.Created, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))
		}

		// Get bucket location
		transport.RegisterResponder(
			http.MethodGet,
			"/etcdcontroller/?location=",
			httpmock.NewStringResponder(http.StatusOK, `<LocationConstraint>us-west-2</LocationConstraint>`),
		)
		// Put object
		transport.RegisterResponder(
			http.MethodPut,
			fmt.Sprintf(`=~/backup/%s_\d+\z`, strings.Replace(t.Name(), "/", "-", -1)),
			httpmock.NewStringResponder(http.StatusOK, ""),
		)
		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.Background(), e.Namespace, e.Name, metav1.GetOptions{})
		require.NoError(t, err)
		runner.AssertUpdateAction(t, "status", updated)
		runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertNoUnexpectedAction(t)

		updatedEC, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.Background(), cluster.Namespace, cluster.Name, metav1.GetOptions{})
		require.NoError(t, err)

		assert.NotNil(t, updatedEC.Status.Backup)
		assert.True(t, updatedEC.Status.Backup.Succeeded)
		assert.Len(t, updatedEC.Status.Backup.History, 1)
		assert.Equal(t, updatedEC.Status.Backup.LastSucceededTime, updatedEC.Status.Backup.History[0].ExecuteTime)
	})

	t.Run("MinIO_Rotate", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		etcdMockMaintenance := NewMockMaintenance()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
		transport := httpmock.NewMockTransport()
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			transport,
			mockOpt,
		)
		require.NoError(t, err)

		minIOService, minIOSecret := minIOFixtures()
		runner.RegisterFixtures(minIOService, minIOSecret)

		e := etcd.Factory(etcdClusterBase,
			k8sfactory.Name(normalizeName(t.Name())),
			etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning),
			etcd.Backup(30, 5),
			etcd.BackupToMinIO(
				"etcdcontroller",
				"/backup",
				false,
				minIOService.Name,
				minIOService.Namespace,
				&etcdv1alpha2.AWSCredentialSelector{
					Name:               minIOSecret.Name,
					Namespace:          minIOSecret.Namespace,
					AccessKeyIDKey:     "accesskey",
					SecretAccessKeyKey: "secretkey",
				},
			),
		)
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		cluster.registerBasicObjectOfEtcdCluster(runner)
		for _, v := range cluster.AllMembers() {
			runner.RegisterFixtures(k8sfactory.PodFactory(v.Pod, k8sfactory.Created, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))
		}

		// Get bucket location
		transport.RegisterResponder(
			http.MethodGet,
			"/etcdcontroller/?location=",
			httpmock.NewStringResponder(http.StatusOK, `<LocationConstraint>us-west-2</LocationConstraint>`),
		)
		// Put object
		transport.RegisterResponder(
			http.MethodPut,
			fmt.Sprintf(`=~/backup/%s_\d+\z`, strings.Replace(t.Name(), "/", "-", -1)),
			httpmock.NewStringResponder(http.StatusOK, ""),
		)
		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.Background(), e.Namespace, e.Name, metav1.GetOptions{})
		require.NoError(t, err)
		runner.AssertUpdateAction(t, "status", updated)
		runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
		runner.AssertNoUnexpectedAction(t)
	})
}

func TestEtcdController_RotateBackup(t *testing.T) {
	const bucket = "etcdcontroller"

	newFixture := func(t *testing.T, path string, maxBackups int) (*EtcdController, *EtcdCluster, *httpmock.MockTransport) {
		runner := controllertest.NewTestRunner()
		mockOpt := &MockOption{Cluster: NewMockCluster(), Maintenance: NewMockMaintenance()}
		transport := httpmock.NewMockTransport()
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			transport,
			mockOpt,
		)
		require.NoError(t, err)

		minIOService, minIOSecret := minIOFixtures()
		runner.RegisterFixtures(minIOService, minIOSecret)

		e := etcd.Factory(nil,
			k8sfactory.Name(normalizeName(t.Name())),
			k8sfactory.Namespace(metav1.NamespaceDefault),
			k8sfactory.Created,
			etcd.Member(3),
			etcd.MemberStatus(nil),
			etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning),
			etcd.Backup(30, maxBackups),
			etcd.BackupToMinIO(bucket, path, false, minIOService.Name, minIOService.Namespace, &etcdv1alpha2.AWSCredentialSelector{
				Name:               minIOSecret.Name,
				Namespace:          minIOSecret.Namespace,
				AccessKeyIDKey:     "accesskey",
				SecretAccessKeyKey: "secretkey",
			}),
		)

		// Get bucket location
		transport.RegisterResponder(
			http.MethodGet,
			fmt.Sprintf("/%s/?location=", bucket),
			httpmock.NewStringResponder(http.StatusOK, `<LocationConstraint>us-west-2</LocationConstraint>`),
		)

		return controller, NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil), transport
	}

	t.Run("NormalizePathPrefix", func(t *testing.T) {
		controller, cluster, transport := newFixture(t, "/backup", 2)

		var gotPrefix string
		transport.RegisterResponder(http.MethodGet, fmt.Sprintf("/%s/", bucket), func(req *http.Request) (*http.Response, error) {
			gotPrefix = req.URL.Query().Get("prefix")
			return httpmock.NewStringResponse(http.StatusOK, listObjectsResponse(bucket, gotPrefix)), nil
		})

		err := controller.doRotateBackup(context.Background(), cluster)
		require.NoError(t, err)

		// storeBackupFile trims the leading slash, so the rotation has to look up the same key space.
		assert.Equal(t, "backup/", gotPrefix)
	})

	t.Run("ReturnsListError", func(t *testing.T) {
		controller, cluster, transport := newFixture(t, "backup", 2)

		transport.RegisterResponder(http.MethodGet, fmt.Sprintf("/%s/", bucket), httpmock.NewStringResponder(http.StatusInternalServerError, ""))

		err := controller.doRotateBackup(context.Background(), cluster)
		require.Error(t, err)
	})

	t.Run("DeletesInBulk", func(t *testing.T) {
		controller, cluster, transport := newFixture(t, "backup", 2)

		keys := make([]string, 0, 5)
		for i := 1; i <= 5; i++ {
			keys = append(keys, fmt.Sprintf("backup/%s_%d", cluster.Name, 1789400000+i))
		}
		transport.RegisterResponder(http.MethodGet, fmt.Sprintf("/%s/", bucket), httpmock.NewStringResponder(http.StatusOK, listObjectsResponse(bucket, "backup/", keys...)))

		var deleteRequests int
		var deleted []string
		transport.RegisterResponder(http.MethodPost, fmt.Sprintf("/%s/?delete=", bucket), func(req *http.Request) (*http.Response, error) {
			deleteRequests++
			keys, err := deleteRequestKeys(req)
			if err != nil {
				return nil, err
			}
			deleted = append(deleted, keys...)
			return httpmock.NewStringResponse(http.StatusOK, `<?xml version="1.0" encoding="UTF-8"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></DeleteResult>`), nil
		})

		err := controller.doRotateBackup(context.Background(), cluster)
		require.NoError(t, err)

		assert.Equal(t, 1, deleteRequests)
		assert.ElementsMatch(t, []string{keys[0], keys[1], keys[2]}, deleted)
	})

	t.Run("ReturnsDeleteError", func(t *testing.T) {
		controller, cluster, transport := newFixture(t, "backup", 2)

		keys := make([]string, 0, 4)
		for i := 1; i <= 4; i++ {
			keys = append(keys, fmt.Sprintf("backup/%s_%d", cluster.Name, 1789400000+i))
		}
		transport.RegisterResponder(http.MethodGet, fmt.Sprintf("/%s/", bucket), httpmock.NewStringResponder(http.StatusOK, listObjectsResponse(bucket, "backup/", keys...)))
		transport.RegisterResponder(http.MethodPost, fmt.Sprintf("/%s/?delete=", bucket), httpmock.NewStringResponder(http.StatusOK,
			fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Error><Key>%s</Key><Code>AccessDenied</Code><Message>Access Denied</Message></Error></DeleteResult>`, keys[0]),
		))

		err := controller.doRotateBackup(context.Background(), cluster)
		require.Error(t, err)
		assert.Contains(t, err.Error(), keys[0])
	})

	t.Run("LimitsReportedDeleteError", func(t *testing.T) {
		const objects = 32
		controller, cluster, transport := newFixture(t, "backup", 2)

		keys := make([]string, 0, objects)
		for i := 1; i <= objects; i++ {
			keys = append(keys, fmt.Sprintf("backup/%s_%d", cluster.Name, 1789400000+i))
		}
		transport.RegisterResponder(http.MethodGet, fmt.Sprintf("/%s/", bucket), httpmock.NewStringResponder(http.StatusOK, listObjectsResponse(bucket, "backup/", keys...)))
		transport.RegisterResponder(http.MethodPost, fmt.Sprintf("/%s/?delete=", bucket), func(req *http.Request) (*http.Response, error) {
			keys, err := deleteRequestKeys(req)
			if err != nil {
				return nil, err
			}
			var buf strings.Builder
			buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
			for _, v := range keys {
				fmt.Fprintf(&buf, `<Error><Key>%s</Key><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`, v)
			}
			buf.WriteString(`</DeleteResult>`)
			return httpmock.NewStringResponse(http.StatusOK, buf.String()), nil
		})

		err := controller.doRotateBackup(context.Background(), cluster)
		require.Error(t, err)

		// All of the 30 purge targets fail but the error message has to stay short.
		assert.Len(t, strings.Split(err.Error(), "\n"), maxReportedRemoveError+1)
		assert.Contains(t, err.Error(), fmt.Sprintf("and %d more errors", objects-cluster.Spec.Backup.MaxBackups-maxReportedRemoveError))
	})
}

func TestBackupContext(t *testing.T) {
	reservation := 5 * time.Second

	t.Run("NoDeadline", func(t *testing.T) {
		backupCtx, cancel, ok := backupContext(context.Background(), reservation)
		require.True(t, ok)
		defer cancel()

		_, hasDeadline := backupCtx.Deadline()
		assert.False(t, hasDeadline)
	})

	t.Run("ReservesTimeForStatusUpdate", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		backupCtx, backupCancel, ok := backupContext(ctx, reservation)
		require.True(t, ok)
		defer backupCancel()

		deadline, hasDeadline := backupCtx.Deadline()
		require.True(t, hasDeadline)
		assert.InDelta(t, 25*time.Second, time.Until(deadline), float64(time.Second))
	})

	t.Run("NotEnoughTime", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), reservation/2)
		defer cancel()

		_, _, ok := backupContext(ctx, reservation)
		assert.False(t, ok)
	})
}

func TestEtcdController_Restore(t *testing.T) {
	runner := controllertest.NewTestRunner()
	etcdMockCluster := NewMockCluster()
	etcdMockMaintenance := NewMockMaintenance()
	mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: etcdMockMaintenance}
	transport := httpmock.NewMockTransport()
	controller, err := NewEtcdController(
		runner.SharedInformerFactory,
		runner.CoreSharedInformerFactory,
		metav1.NamespaceAll,
		&runner.CoreClient.Set,
		runner.Client.EtcdV1alpha2,
		runner.K8sCoreClient,
		nil,
		"cluster.local",
		false,
		transport,
		mockOpt,
	)
	require.NoError(t, err)

	e := etcd.Factory(nil,
		k8sfactory.Name(normalizeName(t.Name())),
		k8sfactory.Namespace(metav1.NamespaceDefault),
		k8sfactory.Created,
		etcd.Member(3),
		etcd.EnableAntiAffinity,
		etcd.Ready,
		etcd.Backup(30, 5),
		etcd.BackupToMinIO(
			"etcdcontroller",
			"/backup",
			false,
			"test",
			metav1.NamespaceDefault,
			&etcdv1alpha2.AWSCredentialSelector{
				Name:               "test",
				Namespace:          metav1.NamespaceDefault,
				AccessKeyIDKey:     "accesskey",
				SecretAccessKeyKey: "secretkey",
			},
		),
	)
	e.Status.Backup = &etcdv1alpha2.BackupStatus{
		Succeeded: true,
		History: []etcdv1alpha2.BackupStatusHistory{
			{
				Succeeded: true,
				Path:      "backup/latest",
			},
		},
	}
	cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
	cluster.registerBasicObjectOfEtcdCluster(runner)
	for _, v := range cluster.AllMembers() {
		v.Pod = k8sfactory.PodFactory(v.Pod, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339)))

		v.Pod.Status.Phase = corev1.PodPhaseSucceeded
		runner.RegisterFixtures(v.Pod)
	}

	// Get bucket location
	transport.RegisterResponder(
		http.MethodGet,
		"/etcdcontroller/?location=",
		httpmock.NewStringResponder(http.StatusOK, `<LocationConstraint>us-west-2</LocationConstraint>`),
	)
	// Put object
	transport.RegisterResponder(
		http.MethodPut,
		fmt.Sprintf(`=~/backup/%s_\d+\z`, strings.Replace(t.Name(), "/", "-", -1)),
		httpmock.NewStringResponder(http.StatusOK, ""),
	)

	// Delete all members
	err = runner.Reconcile(controller, e)
	require.NoError(t, err)

	updated, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.Background(), e.Namespace, e.Name, metav1.GetOptions{})
	require.NoError(t, err)
	runner.AssertUpdateAction(t, "status", updated)
	runner.AssertDeleteAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-1", e.Name), k8sfactory.Namespace(e.Namespace)))
	runner.AssertDeleteAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-2", e.Name), k8sfactory.Namespace(e.Namespace)))
	runner.AssertDeleteAction(t, k8sfactory.PodFactory(nil, k8sfactory.Namef("%s-3", e.Name), k8sfactory.Namespace(e.Namespace)))
	runner.AssertApplyAction(t, k8sfactory.ServiceFactory(nil, k8sfactory.Namef("%s-discovery", e.Name), k8sfactory.Namespace(e.Namespace)))
	runner.AssertNoUnexpectedAction(t)

	updatedEC, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.Background(), cluster.Namespace, cluster.Name, metav1.GetOptions{})
	require.NoError(t, err)

	require.NotNil(t, updatedEC.Status.Restored)
	assert.Equal(t, "backup/latest", updatedEC.Status.Restored.Path)
	assert.True(t, updatedEC.Status.Restored.Completed)
}

func TestEtcdController_StartMember(t *testing.T) {
	type etcdMember struct {
		Name    string
		PeerURL string
	}
	cases := []struct {
		Name    string
		Version string
		// Members is the members that belong to the cluster before starting the new member.
		// "new" in PeerURL is replaced with the peer url of the new member.
		Members []etcdMember
		// Remain is the names of the members that have to remain after starting the new member.
		Remain []string
		// Added is true if the new member has to be added to the cluster by the operator.
		Added bool
	}{
		{
			Name:    "AddTheMember",
			Version: "v3.6.15",
			Members: []etcdMember{{"other", "https://other:2380"}},
			Remain:  []string{"other"},
			Added:   true,
		},
		{
			Name:    "ReplaceTheMemberThatHasTheSameName",
			Version: "v3.6.15",
			Members: []etcdMember{{"other", "https://other:2380"}, {"self", "https://10-0-0-1.default.pod.cluster.local:2380"}},
			Remain:  []string{"other"},
			Added:   true,
		},
		{
			Name:    "ReplaceTheMemberThatHasTheSamePeerURL",
			Version: "v3.6.15",
			Members: []etcdMember{{"other", "https://other:2380"}, {"", "new"}},
			Remain:  []string{"other"},
			Added:   true,
		},
		{
			Name:    "InitContainerAddsTheMember",
			Version: "v3.4.3",
			Members: []etcdMember{{"other", "https://other:2380"}},
			Remain:  []string{"other"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			runner := controllertest.NewTestRunner()
			etcdMockCluster := NewMockCluster()
			mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: NewMockMaintenance()}
			controller, err := NewEtcdController(
				runner.SharedInformerFactory,
				runner.CoreSharedInformerFactory,
				metav1.NamespaceAll,
				&runner.CoreClient.Set,
				runner.Client.EtcdV1alpha2,
				runner.K8sCoreClient,
				nil,
				"cluster.local",
				false,
				nil,
				mockOpt,
			)
			require.NoError(t, err)

			e := etcd.Factory(nil,
				k8sfactory.Name(normalizeName(t.Name())),
				k8sfactory.Namespace(metav1.NamespaceDefault),
				k8sfactory.Created,
				etcd.Member(3),
				etcd.MemberStatus(nil),
				etcd.Version(tc.Version),
				etcd.Phase(etcdv1alpha2.EtcdClusterPhaseCreating),
			)
			cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, mockOpt)
			cluster.registerBasicObjectOfEtcdCluster(runner)
			first := k8sfactory.PodFactory(cluster.newEtcdPod(tc.Version, 1, "new", nil, false), k8sfactory.Created, k8sfactory.Ready)
			first.Status.PodIP = "10.0.0.2"
			cluster.SetOwnedPods([]*corev1.Pod{first})

			var member *EtcdMember
			for _, v := range cluster.AllMembers() {
				if v.Pod.CreationTimestamp.IsZero() {
					member = v
					break
				}
			}
			require.NotNil(t, member)
			peerURL := member.Pod.Annotations[etcd.AnnotationKeyPeerURL]
			for _, v := range tc.Members {
				m := &etcdserverpb.Member{Name: v.Name, PeerURLs: []string{v.PeerURL}}
				if v.Name == "self" {
					m.Name = member.Pod.Name
				}
				if v.PeerURL == "new" {
					m.PeerURLs = []string{peerURL}
				}
				etcdMockCluster.AddMember(m)
			}

			err = controller.startMember(context.Background(), cluster, member)
			require.NoError(t, err)

			_, err = runner.CoreClient.CoreV1.GetPod(context.Background(), member.Pod.Namespace, member.Pod.Name, metav1.GetOptions{})
			require.NoError(t, err)

			res, err := etcdMockCluster.MemberList(context.Background())
			require.NoError(t, err)
			var remain []string
			var added []*etcdserverpb.Member
			for _, v := range res.Members {
				if v.Name != "" {
					remain = append(remain, v.Name)
				} else {
					added = append(added, v)
				}
			}
			assert.ElementsMatch(t, tc.Remain, remain)
			if tc.Added {
				require.Len(t, added, 1)
				assert.Equal(t, []string{peerURL}, added[0].PeerURLs)
			} else {
				assert.Len(t, added, 0)
			}
		})
	}
}

func TestEtcdController_DeleteMember(t *testing.T) {
	etcdClusterBase := etcd.Factory(nil,
		k8sfactory.Name(normalizeName(t.Name())),
		k8sfactory.Namespace(metav1.NamespaceDefault),
		k8sfactory.Created,
		etcd.Member(3),
		etcd.MemberStatus(nil),
		// The Pods of etcd v3.4 use the peer url that is derived from the ip address of the Pod.
		etcd.Version("v3.4.3"),
	)

	peerURL := func(podIP string) string {
		return fmt.Sprintf("https://%s.%s.pod.cluster.local:%d", strings.ReplaceAll(podIP, ".", "-"), metav1.NamespaceDefault, EtcdPeerPort)
	}

	// An empty name means the member that hasn't joined the cluster yet.
	type etcdMember struct {
		Name  string
		PodIP string
	}
	cases := []struct {
		Name string
		// PodIP is the ip address of the Pod that is going to be deleted.
		PodIP string
		// Members is the members that belong to the cluster.
		Members []etcdMember
		// Remain is the ip addresses of the members that have to remain after deleting the member.
		Remain []string
	}{
		{
			Name:    "RemoveTheMemberOfThePod",
			PodIP:   "10.0.0.1",
			Members: []etcdMember{{"self", "10.0.0.1"}, {"other-2", "10.0.0.2"}, {"other-3", "10.0.0.3"}},
			Remain:  []string{"10.0.0.2", "10.0.0.3"},
		},
		{
			Name:    "RemoveTheMemberThatHasOutdatedPeerURL",
			PodIP:   "10.0.0.9",
			Members: []etcdMember{{"self", "10.0.0.1"}, {"other-2", "10.0.0.2"}},
			Remain:  []string{"10.0.0.2"},
		},
		{
			Name:    "KeepTheMemberThatHasSimilarAddress",
			PodIP:   "10.0.0.1",
			Members: []etcdMember{{"", "10.0.0.1"}, {"", "10.0.0.11"}},
			Remain:  []string{"10.0.0.11"},
		},
		{
			Name:    "KeepAllMembersIfThePodDoesNotHaveAddress",
			PodIP:   "",
			Members: []etcdMember{{"", "10.0.0.1"}, {"", "10.0.0.2"}},
			Remain:  []string{"10.0.0.1", "10.0.0.2"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			runner := controllertest.NewTestRunner()
			etcdMockCluster := NewMockCluster()
			mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: NewMockMaintenance()}
			controller, err := NewEtcdController(
				runner.SharedInformerFactory,
				runner.CoreSharedInformerFactory,
				metav1.NamespaceAll,
				&runner.CoreClient.Set,
				runner.Client.EtcdV1alpha2,
				runner.K8sCoreClient,
				nil,
				"cluster.local",
				false,
				nil,
				mockOpt,
			)
			require.NoError(t, err)

			e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning), etcd.Ready)
			cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, mockOpt)
			cluster.registerBasicObjectOfEtcdCluster(runner)

			member := cluster.AllMembers()[0]
			member.Pod = k8sfactory.PodFactory(member.Pod, k8sfactory.Created, k8sfactory.Ready)
			member.Pod.Status.PodIP = tc.PodIP
			runner.RegisterFixtures(member.Pod)
			for _, v := range tc.Members {
				name := v.Name
				if name == "self" {
					name = member.Pod.Name
				}
				etcdMockCluster.AddMember(&etcdserverpb.Member{Name: name, PeerURLs: []string{peerURL(v.PodIP)}})
			}

			err = controller.deleteMember(context.Background(), cluster, member)
			require.NoError(t, err)

			res, err := etcdMockCluster.MemberList(context.Background())
			require.NoError(t, err)
			got := make([]string, 0, len(res.Members))
			for _, v := range res.Members {
				got = append(got, v.PeerURLs[0])
			}
			expect := make([]string, 0, len(tc.Remain))
			for _, v := range tc.Remain {
				expect = append(expect, peerURL(v))
			}
			assert.ElementsMatch(t, expect, got)
		})
	}

	t.Run("RemoveTheMemberThatHasNameBasedURL", func(t *testing.T) {
		t.Parallel()

		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: NewMockMaintenance()}
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			mockOpt,
		)
		require.NoError(t, err)

		e := etcd.Factory(etcdClusterBase, etcd.Version("v3.6.15"), etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning), etcd.Ready)
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, mockOpt)
		cluster.registerBasicObjectOfEtcdCluster(runner)

		member := cluster.AllMembers()[0]
		member.Pod = k8sfactory.PodFactory(member.Pod, k8sfactory.Created)
		member.Pod.Status.PodIP = "10.0.0.1"
		runner.RegisterFixtures(member.Pod)
		// The member hasn't joined the cluster yet.
		etcdMockCluster.AddMember(&etcdserverpb.Member{PeerURLs: []string{member.Pod.Annotations[etcd.AnnotationKeyPeerURL]}})
		etcdMockCluster.AddMember(&etcdserverpb.Member{Name: "other", PeerURLs: []string{peerURL("10.0.0.2")}})

		err = controller.deleteMember(context.Background(), cluster, member)
		require.NoError(t, err)

		res, err := etcdMockCluster.MemberList(context.Background())
		require.NoError(t, err)
		require.Len(t, res.Members, 1)
		assert.Equal(t, "other", res.Members[0].Name)
	})
}

func TestEtcdController_RotateCertificate(t *testing.T) {
	etcdClusterBase := etcd.Factory(nil,
		k8sfactory.Name(normalizeName(t.Name())),
		k8sfactory.Namespace(metav1.NamespaceDefault),
		k8sfactory.Created,
		etcd.Member(3),
		etcd.MemberStatus(nil),
	)

	// The controller has to regenerate a certificate that expires within 90 days.
	issueExpiringCertificate := func(t *testing.T, c *EtcdCluster, dnsNames []string) (certPem, privateKeyPem []byte) {
		caPair, err := c.parseCASecret(c.caSecret)
		require.NoError(t, err)

		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		require.NoError(t, err)
		template := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: dnsNames[0]},
			NotBefore:    time.Now().AddDate(0, 0, -335),
			NotAfter:     time.Now().AddDate(0, 0, 30),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			DNSNames:     dnsNames,
		}
		b, err := x509.CreateCertificate(rand.Reader, template, caPair.Cert, &privateKey.PublicKey, caPair.PrivateKey)
		require.NoError(t, err)
		marshaledPrivateKey, err := x509.MarshalECPrivateKey(privateKey)
		require.NoError(t, err)

		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: marshaledPrivateKey})
	}

	parseCertificate := func(t *testing.T, certPem []byte) *x509.Certificate {
		block, _ := pem.Decode(certPem)
		require.NotNil(t, block)
		c, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		return c
	}

	newRunner := func(t *testing.T) (*controllertest.TestRunner, *EtcdController, *MockCluster) {
		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: NewMockMaintenance()}
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			mockOpt,
		)
		require.NoError(t, err)

		return runner, controller, etcdMockCluster
	}

	t.Run("ServerCertificate", func(t *testing.T) {
		t.Parallel()

		runner, controller, etcdMockCluster := newRunner(t)

		e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning), etcd.Ready)
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		ca, err := cluster.CA()
		require.NoError(t, err)
		cluster.SetCASecret(ca)
		certPem, privateKeyPem := issueExpiringCertificate(t, cluster, cluster.DNSNames())
		serverS := k8sfactory.SecretFactory(nil,
			k8sfactory.Name(cluster.ServerCertSecretName()),
			k8sfactory.Namespace(cluster.Namespace),
			k8sfactory.Data(serverCertSecretCertName, certPem),
			k8sfactory.Data(serverCertSecretPrivateKeyName, privateKeyPem),
		)
		cluster.SetServerCertSecret(serverS)
		clientS, err := cluster.ClientCertSecret()
		require.NoError(t, err)
		runner.RegisterFixtures(ca, serverS, clientS, cluster.DiscoveryService(), cluster.ClientService(), cluster.ServiceAccount(), cluster.EtcdRole(), cluster.EtcdRoleBinding())
		for _, v := range cluster.AllMembers() {
			runner.RegisterFixtures(k8sfactory.PodFactory(v.Pod, k8sfactory.Created, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))
			etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
			e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})
		}

		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		got, err := runner.CoreClient.CoreV1.GetSecret(context.TODO(), e.Namespace, cluster.ServerCertSecretName(), metav1.GetOptions{})
		require.NoError(t, err)
		rotated := parseCertificate(t, got.Data[serverCertSecretCertName])
		assert.True(t, rotated.NotAfter.After(time.Now().AddDate(0, 0, 90)), "The server certificate is not rotated")
		assert.Equal(t, cluster.DNSNames(), rotated.DNSNames)
	})

	t.Run("ClientCertificate", func(t *testing.T) {
		t.Parallel()

		runner, controller, etcdMockCluster := newRunner(t)

		e := etcd.Factory(etcdClusterBase, etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning), etcd.Ready)
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		ca, err := cluster.CA()
		require.NoError(t, err)
		cluster.SetCASecret(ca)
		serverS, err := cluster.ServerCertSecret()
		require.NoError(t, err)
		cluster.SetServerCertSecret(serverS)
		clientCertDNSName := fmt.Sprintf("%s.%s.%s.svc.%s", e.Name, cluster.ServerDiscoveryServiceName(), e.Namespace, cluster.ClusterDomain)
		certPem, privateKeyPem := issueExpiringCertificate(t, cluster, []string{clientCertDNSName})
		clientS := k8sfactory.SecretFactory(nil,
			k8sfactory.Name(cluster.ClientCertSecretName()),
			k8sfactory.Namespace(cluster.Namespace),
			k8sfactory.Data(clientCertSecretCACertName, ca.Data[caSecretCertName]),
			k8sfactory.Data(clientCertSecretCertName, certPem),
			k8sfactory.Data(clientCertSecretPrivateKeyName, privateKeyPem),
		)
		cluster.SetClientCertSecret(clientS)
		runner.RegisterFixtures(ca, serverS, clientS, cluster.DiscoveryService(), cluster.ClientService(), cluster.ServiceAccount(), cluster.EtcdRole(), cluster.EtcdRoleBinding())
		for _, v := range cluster.AllMembers() {
			runner.RegisterFixtures(k8sfactory.PodFactory(v.Pod, k8sfactory.Created, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))
			etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
			e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})
		}

		err = runner.Reconcile(controller, e)
		require.NoError(t, err)

		got, err := runner.CoreClient.CoreV1.GetSecret(context.TODO(), e.Namespace, cluster.ClientCertSecretName(), metav1.GetOptions{})
		require.NoError(t, err)
		rotated := parseCertificate(t, got.Data[clientCertSecretCertName])
		assert.True(t, rotated.NotAfter.After(time.Now().AddDate(0, 0, 90)), "The client certificate is not rotated")
		assert.Equal(t, []string{clientCertDNSName}, rotated.DNSNames)
	})
}

func minIOFixtures() (*corev1.Service, *corev1.Secret) {
	svc := k8sfactory.ServiceFactory(nil,
		k8sfactory.Name("minio"),
		k8sfactory.Namespace(metav1.NamespaceDefault),
		k8sfactory.Port("http", corev1.ProtocolTCP, 80),
	)
	secret := k8sfactory.SecretFactory(nil,
		k8sfactory.Name("minio"),
		k8sfactory.Namespace(metav1.NamespaceDefault),
		k8sfactory.Data("accesskey", []byte("accesskey")),
		k8sfactory.Data("secret", []byte("secret")),
	)

	return svc, secret
}

func TestEtcdController_DiscoveryService(t *testing.T) {
	runner := controllertest.NewTestRunner()
	etcdMockCluster := NewMockCluster()
	mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: NewMockMaintenance()}
	controller, err := NewEtcdController(
		runner.SharedInformerFactory,
		runner.CoreSharedInformerFactory,
		metav1.NamespaceAll,
		&runner.CoreClient.Set,
		runner.Client.EtcdV1alpha2,
		runner.K8sCoreClient,
		nil,
		"cluster.local",
		false,
		nil,
		mockOpt,
	)
	require.NoError(t, err)

	e := etcd.Factory(nil,
		k8sfactory.Name(normalizeName(t.Name())),
		k8sfactory.Namespace(metav1.NamespaceDefault),
		k8sfactory.Created,
		etcd.Member(3),
		etcd.MemberStatus(nil),
		etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning),
		etcd.Ready,
	)
	cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
	ca, err := cluster.CA()
	require.NoError(t, err)
	cluster.SetCASecret(ca)
	serverS, err := cluster.ServerCertSecret()
	require.NoError(t, err)
	cluster.SetServerCertSecret(serverS)
	clientS, err := cluster.ClientCertSecret()
	require.NoError(t, err)
	// The discovery service that is created by the older operator doesn't publish the addresses of not-ready Pods.
	svc := cluster.DiscoveryService()
	svc.Spec.PublishNotReadyAddresses = false
	runner.RegisterFixtures(ca, serverS, clientS, svc, cluster.ClientService(), cluster.ServiceAccount(), cluster.EtcdRole(), cluster.EtcdRoleBinding())
	for _, v := range cluster.AllMembers() {
		runner.RegisterFixtures(k8sfactory.PodFactory(v.Pod, k8sfactory.Created, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))
		etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
		e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})
	}

	err = runner.Reconcile(controller, e)
	require.NoError(t, err)

	got, err := runner.CoreClient.CoreV1.GetService(context.TODO(), e.Namespace, cluster.ServerDiscoveryServiceName(), metav1.GetOptions{})
	require.NoError(t, err)
	assert.True(t, got.Spec.PublishNotReadyAddresses)
}

func TestEtcdController_OperatorVersion(t *testing.T) {
	newRunner := func(t *testing.T, operatorVersion string) (*controllertest.TestRunner, *EtcdController, *MockCluster) {
		runner := controllertest.NewTestRunner()
		etcdMockCluster := NewMockCluster()
		mockOpt := &MockOption{Cluster: etcdMockCluster, Maintenance: NewMockMaintenance()}
		controller, err := NewEtcdController(
			runner.SharedInformerFactory,
			runner.CoreSharedInformerFactory,
			metav1.NamespaceAll,
			&runner.CoreClient.Set,
			runner.Client.EtcdV1alpha2,
			runner.K8sCoreClient,
			nil,
			"cluster.local",
			false,
			nil,
			mockOpt,
		)
		require.NoError(t, err)
		controller.operatorVersion = operatorVersion

		return runner, controller, etcdMockCluster
	}
	newRunningCluster := func(t *testing.T, runner *controllertest.TestRunner, controller *EtcdController, etcdMockCluster *MockCluster, operatorVersion string) *etcdv1alpha2.EtcdCluster {
		e := etcd.Factory(nil,
			k8sfactory.Name("test"),
			k8sfactory.Namespace(metav1.NamespaceDefault),
			k8sfactory.Created,
			etcd.Member(3),
			etcd.MemberStatus(nil),
			etcd.Phase(etcdv1alpha2.EtcdClusterPhaseRunning),
			etcd.Ready,
		)
		e.Status.OperatorVersion = operatorVersion
		cluster := NewEtcdCluster(e, controller.clusterDomain, logger.Log, nil)
		cluster.registerBasicObjectOfEtcdCluster(runner)
		for _, v := range cluster.AllMembers() {
			runner.RegisterFixtures(k8sfactory.PodFactory(v.Pod, k8sfactory.Created, k8sfactory.Ready, k8sfactory.Annotation(etcd.PodAnnotationKeyRunningAt, runner.Now.Format(time.RFC3339))))
			etcdMockCluster.AddMember(&etcdserverpb.Member{Name: v.Pod.Name})
			e.Status.Members = append(e.Status.Members, etcdv1alpha2.MemberStatus{Name: v.Pod.Name})
		}

		return e
	}

	t.Run("RecordWhenRunning", func(t *testing.T) {
		t.Parallel()

		runner, controller, etcdMockCluster := newRunner(t, "v0.10.0")
		e := newRunningCluster(t, runner, controller, etcdMockCluster, "v0.9.0")

		err := runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.TODO(), e.Namespace, e.Name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, etcdv1alpha2.EtcdClusterPhaseRunning, updated.Status.Phase)
		assert.Equal(t, "v0.10.0", updated.Status.OperatorVersion)
	})

	t.Run("NotRecordWhenNotRunning", func(t *testing.T) {
		t.Parallel()

		runner, controller, _ := newRunner(t, "v0.10.0")
		e := etcd.Factory(nil,
			k8sfactory.Name("test"),
			k8sfactory.Namespace(metav1.NamespaceDefault),
			k8sfactory.Created,
			etcd.Member(3),
			etcd.MemberStatus(nil),
			etcd.Phase(etcdv1alpha2.EtcdClusterPhasePending),
		)

		err := runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.TODO(), e.Namespace, e.Name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.NotEqual(t, etcdv1alpha2.EtcdClusterPhaseRunning, updated.Status.Phase)
		assert.Empty(t, updated.Status.OperatorVersion)
	})

	t.Run("SkipWhenReconciledByNewerOperator", func(t *testing.T) {
		t.Parallel()

		runner, controller, etcdMockCluster := newRunner(t, "v0.9.0")
		e := newRunningCluster(t, runner, controller, etcdMockCluster, "v0.10.0")

		err := runner.Reconcile(controller, e)
		require.NoError(t, err)
		runner.AssertNoUnexpectedAction(t)
	})

	t.Run("DevelopmentOperatorDoesNotSkip", func(t *testing.T) {
		t.Parallel()

		runner, controller, etcdMockCluster := newRunner(t, "latest")
		e := newRunningCluster(t, runner, controller, etcdMockCluster, "v0.10.0")

		err := runner.Reconcile(controller, e)
		require.NoError(t, err)

		updated, err := runner.Client.EtcdV1alpha2.GetEtcdCluster(context.TODO(), e.Namespace, e.Name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, "latest", updated.Status.OperatorVersion)
	})
}

func (c *EtcdCluster) registerBasicObjectOfEtcdCluster(runner *controllertest.TestRunner) {
	ca, _ := c.CA()
	serverS, _ := c.ServerCertSecret()
	clientS, _ := c.ClientCertSecret()
	c.SetCASecret(ca)
	c.SetServerCertSecret(serverS)
	runner.RegisterFixtures(ca, serverS, clientS, c.DiscoveryService(), c.ClientService(), c.ServiceAccount(), c.EtcdRole(), c.EtcdRoleBinding())
}

// listObjectsResponse builds a ListObjectsV2 response that contains the given keys.
func listObjectsResponse(bucket, prefix string, keys ...string) string {
	var buf strings.Builder
	fmt.Fprintf(&buf, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>%s</Name><Prefix>%s</Prefix><KeyCount>%d</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>`, bucket, prefix, len(keys))
	for _, v := range keys {
		fmt.Fprintf(&buf, `<Contents><Key>%s</Key><LastModified>2026-09-14T16:00:00.000Z</LastModified><ETag>&quot;etag&quot;</ETag><Size>24608</Size><StorageClass>STANDARD</StorageClass></Contents>`, v)
	}
	buf.WriteString(`</ListBucketResult>`)
	return buf.String()
}

// deleteRequestKeys returns the object keys that the multi object delete request holds.
func deleteRequestKeys(req *http.Request) ([]string, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Object []struct {
			Key string `xml:"Key"`
		} `xml:"Object"`
	}
	if err := xml.Unmarshal(body, &payload); err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(payload.Object))
	for _, v := range payload.Object {
		keys = append(keys, v.Key)
	}
	return keys, nil
}
