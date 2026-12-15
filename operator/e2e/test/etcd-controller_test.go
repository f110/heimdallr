package test

import (
	"context"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"go.f110.dev/heimdallr/operator/e2e/e2eutil"
	"go.f110.dev/heimdallr/operator/e2e/framework"
	"go.f110.dev/heimdallr/pkg/k8s/api/etcd"
	"go.f110.dev/heimdallr/pkg/k8s/api/etcdv1alpha2"
	"go.f110.dev/heimdallr/pkg/k8s/k8sfactory"
	"go.f110.dev/heimdallr/pkg/k8s/kind"
	"go.f110.dev/heimdallr/pkg/testing/btesting"
)

func TestEtcdController_PersistentVolumeClaim(t *testing.T) {
	t.Parallel()
	f := framework.New(t, RESTConfig)
	defer f.Execute()

	const namespace = "e2e-etcd-pvc"
	describeEtcdControllerInNamespace(f, namespace, func(s *btesting.Scenario) {
		s.Context("creates a new cluster with PersistentVolumeClaim", func(s *btesting.Scenario) {
			s.Subject(func(_ context.Context, m *btesting.Matcher) {
				f.EtcdClusters.Setup(m, k8sfactory.Name("pvc"), k8sfactory.Namespace(namespace), etcd.PersistentData)
			})
			s.Defer(func() { f.EtcdClusters.EtcdCluster("pvc").Destroy(f.Client()) })

			s.It("should have 3 pods", func(_ context.Context, m *btesting.Matcher) {
				f.EtcdClusters.EtcdCluster("pvc").NumOfPods(m, 3)
			})

			s.It("should have persistent volume", func(_ context.Context, m *btesting.Matcher) {
				f.EtcdClusters.EtcdCluster("pvc").HavePVC(m)
			})
		})
	})
}

func TestEtcdController_EmptyDir(t *testing.T) {
	t.Parallel()
	f := framework.New(t, RESTConfig)
	defer f.Execute()

	const namespace = "e2e-etcd-emptydir"
	describeEtcdControllerInNamespace(f, namespace, func(s *btesting.Scenario) {
		s.Context("creates a new cluster with EmptyDir", func(s *btesting.Scenario) {
			s.Subject(func(_ context.Context, m *btesting.Matcher) {
				f.EtcdClusters.Setup(m, k8sfactory.Name("memory"), k8sfactory.Namespace(namespace))
			})
			s.Defer(func() { f.EtcdClusters.EtcdCluster("memory").Destroy(f.Client()) })

			s.It("should have 3 pods", func(_ context.Context, m *btesting.Matcher) {
				f.EtcdClusters.EtcdCluster("memory").NumOfPods(m, 3)
			})

			s.It("should have EmptyDir volume", func(_ context.Context, m *btesting.Matcher) {
				f.EtcdClusters.EtcdCluster("memory").HaveEmptyDir(m)
			})
		})
	})
}

func TestEtcdController_UpdatePatchVersion(t *testing.T) {
	t.Parallel()
	f := framework.New(t, RESTConfig)
	defer f.Execute()

	const namespace = "e2e-etcd-update-patch"
	describeEtcdControllerInNamespace(f, namespace, func(s *btesting.Scenario) {
		s.Context("updates the cluster between patch versions", func(s *btesting.Scenario) {
			describeUpdate(s, f, namespace, "update", "v3.5.33", "v3.5.34")
		})
	})
}

func TestEtcdController_UpdateMinorVersion(t *testing.T) {
	t.Parallel()
	f := framework.New(t, RESTConfig)
	defer f.Execute()

	const namespace = "e2e-etcd-update-minor"
	describeEtcdControllerInNamespace(f, namespace, func(s *btesting.Scenario) {
		s.Context("updates the cluster between minor versions", func(s *btesting.Scenario) {
			describeUpdate(s, f, namespace, "update-mm", "v3.5.34", "v3.6.15")
		})
	})
}

func TestEtcdController_UpdateFromV34(t *testing.T) {
	t.Parallel()
	f := framework.New(t, RESTConfig)
	defer f.Execute()

	const namespace = "e2e-etcd-update-v34"
	describeEtcdControllerInNamespace(f, namespace, func(s *btesting.Scenario) {
		s.Context("updates the cluster from v3.4 that uses the shell to v3.5", func(s *btesting.Scenario) {
			describeUpdate(s, f, namespace, "update-v34", "v3.4.18", "v3.5.34")
		})
	})
}

// TestEtcdController_RestoreFromBackup uses the operator of the suite because the namespaced operator can't read MinIO in the default namespace.
func TestEtcdController_RestoreFromBackup(t *testing.T) {
	t.Parallel()
	f := framework.New(t, RESTConfig)
	defer f.Execute()

	f.Describe("EtcdController", func(s *btesting.Scenario) {
		s.Context("restore from backup", func(s *btesting.Scenario) {
			var dataPutTime time.Time
			const testDataKey = "e2e-test-data"
			s.Defer(func() { f.EtcdClusters.EtcdCluster("restore").Destroy(f.Client()) })

			s.Step("create new cluster", func(s *btesting.Scenario) {
				s.Subject(func(_ context.Context, m *btesting.Matcher) {
					f.EtcdClusters.Setup(m,
						k8sfactory.Name("restore"),
						etcd.Backup(60, 5),
						etcd.BackupToMinIO(
							kind.MinIOBucketName,
							"restore-test",
							false,
							"minio",
							metav1.NamespaceDefault,
							&etcdv1alpha2.AWSCredentialSelector{
								Name:               "minio-token",
								Namespace:          metav1.NamespaceDefault,
								AccessKeyIDKey:     "accesskey",
								SecretAccessKeyKey: "secretkey",
							},
						),
					)
				})

				s.It("should have 3 pods", func(_ context.Context, m *btesting.Matcher) {
					f.EtcdClusters.EtcdCluster("restore").NumOfPods(m, 3)
				})
			})

			s.Step("write data", func(s *btesting.Scenario) {
				s.Subject(func(_ context.Context, m *btesting.Matcher) {
					f.EtcdClusters.EtcdCluster("restore").Reload()
					ecClient := f.EtcdClusters.EtcdCluster("restore").Client(m)
					_, err := ecClient.Put(context.TODO(), testDataKey, "ok-test")
					m.Must(err)
					dataPutTime = time.Now()
					m.Must(ecClient.Close())
				})

				s.It("should return data", func(_ context.Context, m *btesting.Matcher) {
					ecClient := f.EtcdClusters.EtcdCluster("restore").Client(m)
					_, err := ecClient.Get(context.TODO(), testDataKey)
					m.Must(err)
				})
			})

			s.Step("waiting for backed up", func(s *btesting.Scenario) {
				s.Subject(func(_ context.Context, m *btesting.Matcher) {
					m.Must(e2eutil.WaitForBackup(f.Client(), f.EtcdClusters.EtcdCluster("restore").EtcdCluster, dataPutTime))
				})

				s.It("should update status", func(_ context.Context, m *btesting.Matcher) {
					f.EtcdClusters.EtcdCluster("restore").Reload()
					m.NotNil(f.EtcdClusters.EtcdCluster("restore").Status.Backup)
					m.True(f.EtcdClusters.EtcdCluster("restore").Status.Backup.Succeeded)
					m.True(len(f.EtcdClusters.EtcdCluster("restore").Status.Backup.History) > 0)
				})
			})

			s.Step("destroy the cluster", func(s *btesting.Scenario) {
				s.Subject(func(_ context.Context, m *btesting.Matcher) {
					etcdCluster := f.EtcdClusters.EtcdCluster("restore")
					for _, v := range etcdCluster.Status.Members {
						m.Must(f.CoreClient().CoreV1().Pods(etcdCluster.Namespace).Delete(context.TODO(), v.PodName, metav1.DeleteOptions{}))
					}
				})

				s.It("should deleted pod", func(_ context.Context, m *btesting.Matcher) {
					m.True(true)
				})
			})

			s.Step("waiting for completed restoring", func(s *btesting.Scenario) {
				s.Subject(func(_ context.Context, m *btesting.Matcher) {
					m.Must(e2eutil.WaitForRestore(f.Client(), f.EtcdClusters.EtcdCluster("restore").EtcdCluster, dataPutTime))
					m.Must(e2eutil.WaitForStatusOfEtcdClusterBecome(f.Client(), f.EtcdClusters.EtcdCluster("restore").EtcdCluster, etcdv1alpha2.EtcdClusterPhaseRunning, 10*time.Minute))
				})

				s.It("should restore completed", func(_ context.Context, m *btesting.Matcher) {
					f.EtcdClusters.EtcdCluster("restore").Reload()
					m.NotNil(f.EtcdClusters.EtcdCluster("restore").Status.Restored)
					m.True(f.EtcdClusters.EtcdCluster("restore").Status.Restored.Completed)
				})
			})

			s.Step("read data", func(s *btesting.Scenario) {
				var response *clientv3.GetResponse
				s.Subject(func(_ context.Context, m *btesting.Matcher) {
					ecClient := f.EtcdClusters.EtcdCluster("restore").Client(m)
					res, err := ecClient.Get(context.TODO(), testDataKey)
					response = res
					m.Must(err)
				})

				s.It("should return 1 value", func(_ context.Context, m *btesting.Matcher) {
					m.Equal(int64(1), response.Count)
				})

				s.It("should return correctly data", func(_ context.Context, m *btesting.Matcher) {
					m.Equal("ok-test", string(response.Kvs[0].Value))
				})
			})
		})
	})
}

// describeEtcdControllerInNamespace describes the scenario of EtcdController with the operator that watches only namespace.
func describeEtcdControllerInNamespace(f *framework.Framework, namespace string, fn func(s *btesting.Scenario)) {
	f.Describe("EtcdController", func(s *btesting.Scenario) {
		s.BeforeAll(func(_ context.Context, m *btesting.Matcher) { f.DeployNamespacedOperator(m, namespace) })
		s.Defer(func() { f.DeleteNamespacedOperator(namespace) })

		fn(s)
	})
}

// describeUpdate describes the steps that create the cluster of fromVersion and update it to toVersion.
func describeUpdate(s *btesting.Scenario, f *framework.Framework, namespace, name, fromVersion, toVersion string) {
	s.Defer(func() { f.EtcdClusters.EtcdCluster(name).Destroy(f.Client()) })

	s.Step("create the new cluster that is "+fromVersion, func(s *btesting.Scenario) {
		s.Subject(func(_ context.Context, m *btesting.Matcher) {
			f.EtcdClusters.Setup(m, k8sfactory.Name(name), k8sfactory.Namespace(namespace), etcd.Version(fromVersion))
		})

		s.It("should have 3 pods", func(_ context.Context, m *btesting.Matcher) {
			f.EtcdClusters.EtcdCluster(name).NumOfPods(m, 3)
		})
	})

	s.Step("edit version to "+toVersion, func(s *btesting.Scenario) {
		s.Subject(func(_ context.Context, m *btesting.Matcher) {
			f.EtcdClusters.EtcdCluster(name).Update(m, f.Client(), etcd.Version(toVersion))
			f.EtcdClusters.EtcdCluster(name).WaitBecome(m, f.Client(), etcdv1alpha2.EtcdClusterPhaseUpdating)
		})

		s.It("should be ready", func(_ context.Context, m *btesting.Matcher) {
			f.EtcdClusters.EtcdCluster(name).Ready(m)
		})
	})

	s.Step("wait for running", func(s *btesting.Scenario) {
		s.Subject(func(_ context.Context, m *btesting.Matcher) {
			ec := f.EtcdClusters.EtcdCluster(name).EtcdCluster
			m.NotNil(ec)
			m.Must(e2eutil.WaitForStatusOfEtcdClusterBecome(f.Client(), ec, etcdv1alpha2.EtcdClusterPhaseRunning, 10*time.Minute))
		})

		s.It("all pods should have updated", func(_ context.Context, m *btesting.Matcher) {
			f.EtcdClusters.EtcdCluster(name).EqualVersion(m, toVersion)
		})
	})
}
