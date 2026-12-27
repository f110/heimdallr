package upgrade

import (
	"context"
	"net/http"
	"testing"

	"go.f110.dev/heimdallr/operator/e2e/e2eutil"
	"go.f110.dev/heimdallr/operator/e2e/framework"
	"go.f110.dev/heimdallr/pkg/k8s/api/etcd"
	"go.f110.dev/heimdallr/pkg/k8s/api/etcdv1alpha2"
	"go.f110.dev/heimdallr/pkg/k8s/api/proxy"
	"go.f110.dev/heimdallr/pkg/k8s/api/proxyv1alpha2"
	"go.f110.dev/heimdallr/pkg/testing/btesting"
)

func TestUpgradeFromPreviousRelease(t *testing.T) {
	f := framework.New(t, RESTConfig)
	defer f.Execute()

	f.Describe("Upgrade from the previous release", func(s *btesting.Scenario) {
		const testUserId = "e2e@f110.dev"
		var datastoreName string
		sendRequest := func(_ context.Context, m *btesting.Matcher) {
			f.Proxy.Agent(true).Get(m, f.Proxy.Backend, nil)
		}
		shouldReturnOK := func(_ context.Context, m *btesting.Matcher) { m.StatusCode(http.StatusOK) }

		s.BeforeAll(func(_ context.Context, m *btesting.Matcher) {
			f.Proxy.Setup(m, testUserId, proxy.Version(previousReleaseVersion), proxy.EtcdVersion(previousReleaseEtcdVersion))
			f.Proxy.WaitRollout(m, previousReleaseVersion)

			datastore := f.Proxy.Datastore(m)
			datastoreName = datastore.Name
			f.EtcdClusters.Add(datastore)
		})

		s.Step("send a request to the proxy created by the previous release", func(s *btesting.Scenario) {
			s.Subject(sendRequest)

			s.It("should return status OK", shouldReturnOK)

			s.It("should use the etcd version of the previous release", func(_ context.Context, m *btesting.Matcher) {
				f.EtcdClusters.EtcdCluster(datastoreName).EqualVersion(m, previousReleaseEtcdVersion)
			})
		})

		s.Step("upgrade the operator", func(s *btesting.Scenario) {
			s.Subject(func(_ context.Context, m *btesting.Matcher) {
				manifest, err := framework.LoadManifest(framework.Config.AllInOneManifest)
				m.Must(err)
				m.Must(e2eutil.KeepWebhookCertificate(manifest, PreviousReleaseManifest))
				m.Must(framework.InstallOperator(RESTConfig, manifest))
				f.Proxy.WaitTakeover(m)
				f.Proxy.WaitRollout(m, previousReleaseVersion)
			})

			s.It("should keep running", func(_ context.Context, m *btesting.Matcher) {
				p := f.Proxy.Reload(m)
				m.Equal(proxyv1alpha2.ProxyPhaseRunning, p.Status.Phase)
				m.True(p.Status.Ready)
			})

			s.It("should not change the etcd version", func(_ context.Context, m *btesting.Matcher) {
				f.EtcdClusters.EtcdCluster(datastoreName).EqualVersion(m, previousReleaseEtcdVersion)
			})
		})

		s.Step("send a request after upgrading the operator", func(s *btesting.Scenario) {
			s.Subject(sendRequest)

			s.It("should return status OK", shouldReturnOK)
		})

		s.Step("update the proxy", func(s *btesting.Scenario) {
			s.Subject(func(_ context.Context, m *btesting.Matcher) {
				f.Proxy.Update(m, proxy.Version(framework.Config.ProxyVersion), proxy.EtcdVersion(etcd.RecommendedVersion))
				f.EtcdClusters.EtcdCluster(datastoreName).WaitBecome(m, f.Client(), etcdv1alpha2.EtcdClusterPhaseUpdating)
				f.EtcdClusters.EtcdCluster(datastoreName).WaitBecome(m, f.Client(), etcdv1alpha2.EtcdClusterPhaseRunning)
				f.Proxy.WaitRollout(m, framework.Config.ProxyVersion)
			})

			s.It("should update all pods of the datastore", func(_ context.Context, m *btesting.Matcher) {
				f.EtcdClusters.EtcdCluster(datastoreName).EqualVersion(m, etcd.RecommendedVersion)
			})

			s.It("should update all pods of the proxy", func(_ context.Context, m *btesting.Matcher) {
				f.Proxy.EqualVersion(m, framework.Config.ProxyVersion)
			})
		})

		// The client certificate was issued before upgrading, so the request succeeds only when the data of etcd is kept.
		s.Step("send a request with the client certificate issued before upgrading", func(s *btesting.Scenario) {
			s.Subject(sendRequest)

			s.It("should return status OK", shouldReturnOK)
		})
	})
}
