package upgrade

import (
	"flag"
	"log"
	"math/rand"
	"testing"

	"k8s.io/client-go/rest"

	"go.f110.dev/heimdallr/operator/e2e/e2eutil"
	"go.f110.dev/heimdallr/operator/e2e/framework"
	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/k8s"
	"go.f110.dev/heimdallr/pkg/logger"
)

var (
	RESTConfig              *rest.Config
	PreviousReleaseManifest k8s.Objects
)

var (
	previousReleaseManifestFile string
	previousReleaseVersion      string
	previousReleaseEtcdVersion  string
)

func init() {
	framework.Flags(flag.CommandLine)
	flag.StringVar(&previousReleaseManifestFile, "previous-release-manifest", "", "Manifest file for the operator of the previous release")
	flag.StringVar(&previousReleaseVersion, "previous-release-version", "", "Version of the previous release")
	flag.StringVar(&previousReleaseEtcdVersion, "previous-release-etcd-version", "", "Recommended etcd version of the previous release")
}

func TestMain(m *testing.M) {
	flag.Parse()

	rand.Seed(framework.Config.RandomSeed)
	// The prefix avoids the conflict with the cluster of the other tests because the id depends on the current time.
	id := "upgrade-" + e2eutil.MakeId()

	logLevel := "fatal"
	if framework.Config.Verbose {
		logLevel = "debug"
	}
	if err := logger.Init(&configv2.Logger{Level: logLevel}); err != nil {
		panic(err)
	}
	if err := logger.OverrideKlog(); err != nil {
		panic(err)
	}

	log.Printf("%+v", framework.Config)

	k8sCluster, cfg, err := framework.SetupCluster(id)
	if err != nil {
		log.Fatalf("%+v", err)
	}
	RESTConfig = cfg
	PreviousReleaseManifest, err = framework.LoadManifest(previousReleaseManifestFile)
	if err != nil {
		log.Fatalf("%+v", err)
	}
	if err := framework.InstallOperator(cfg, PreviousReleaseManifest); err != nil {
		log.Fatalf("%+v", err)
	}

	defer func() {
		if !framework.Config.Retain {
			if err := k8sCluster.Delete(); err != nil {
				log.Fatalf("Could not delete a cluster: %v", err)
			}
		}
	}()

	m.Run()
}
