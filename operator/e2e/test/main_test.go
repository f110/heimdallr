package test

import (
	"flag"
	"log"
	"math/rand"
	"testing"

	"k8s.io/client-go/rest"

	"go.f110.dev/heimdallr/operator/e2e/e2eutil"
	"go.f110.dev/heimdallr/operator/e2e/framework"
	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/logger"
)

var (
	RESTConfig *rest.Config
)

func init() {
	framework.Flags(flag.CommandLine)
}

func TestMain(m *testing.M) {
	flag.Parse()

	rand.Seed(framework.Config.RandomSeed)
	id := e2eutil.MakeId()

	logLevel := "fatal"
	if framework.Config.Verbose {
		logLevel = "debug"
	}
	if err := logger.Init(&configv2.Logger{Level: logLevel}); err != nil {
		panic(err)
		return
	}
	if err := logger.OverrideKlog(); err != nil {
		panic(err)
		return
	}

	log.Printf("%+v", framework.Config)

	k8sCluster, cfg, err := framework.SetupCluster(id)
	if err != nil {
		log.Fatalf("%+v", err)
	}
	RESTConfig = cfg
	manifest, err := framework.LoadManifest(framework.Config.AllInOneManifest)
	if err != nil {
		log.Fatalf("%+v", err)
	}
	if err := framework.InstallOperator(cfg, manifest); err != nil {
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
