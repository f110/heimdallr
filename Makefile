BAZEL ?= bazel
GO ?= $(BAZEL) run @rules_go//go --

DATABASE_HOST = localhost
DATABASE_USER = heimdallr
DATABASE_NAME = heimdallr

DSN = $(DATABASE_USER)@tcp($(DATABASE_HOST))/$(DATABASE_NAME)
WEBHOOK_CERT = --cert $(CURDIR)/operator/webhook.crt --key $(CURDIR)/operator/webhook.key
OPERATOR_ARG = --lease-lock-name operator --kubeconfig $(CURDIR)/.kubeconfig --lease-lock-namespace default --cluster-domain cluster.local --dev --log-level=debug --log-encoding=console $(WEBHOOK_CERT)

run:
	$(BAZEL) run //cmd/heimdallr-proxy -- -c $(CURDIR)/config_debug.yaml

run-dashboard:
	$(BAZEL) run //cmd/heim-dashboard -- -c $(CURDIR)/dashboard_config_debug.yaml

run-dashboard-front:
	cd $(CURDIR)/ts/apps/dashboard && pnpm dev

run-rpcserver:
	$(BAZEL) run //cmd/heim-rpcserver -- -c $(CURDIR)/rpcserver_config_debug.yaml

run-operator:
	$(BAZEL) run //cmd/heimdallrcontroller -- $(OPERATOR_ARG)

test:
	$(BAZEL) test //...

update-deps: gen
	$(GO) mod tidy
	$(BAZEL) mod tidy
	$(BAZEL) run //:gazelle

gen:
	@$(BAZEL) query 'attr(generator_function, vendor_grpc_source, //...)' | xargs -n1 bazel run
	$(BAZEL) run //pkg/database/mysql/entity:vendor_schema
	$(BAZEL) run //pkg/database/mysql/entity:vendor_entity
	$(BAZEL) run //pkg/database/mysql/dao:vendor_dao
	$(BAZEL) run //ts/apps/dashboard/src/connect:vendor_dashboard

gen-operator: third_party_protos
	$(BAZEL) query 'attr(generator_function, k8s_code_generator, //...)' | xargs -n1 bazel run
	$(BAZEL) query 'kind(vendor_kubeproto, //...)' | xargs -n1 bazel run

third_party_protos: \
	operator/proto/github.com/jetstack/cert-manager/pkg/apis/metav1/generated.proto \
	operator/proto/github.com/jetstack/cert-manager/pkg/apis/acmev1/generated.proto \
	operator/proto/github.com/jetstack/cert-manager/pkg/apis/certmanagerv1/generated.proto \
	operator/proto/github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoringv1/generated.proto

.PHONY: operator/proto/github.com/jetstack/cert-manager/pkg/apis/certmanagerv1/generated.proto
operator/proto/github.com/jetstack/cert-manager/pkg/apis/certmanagerv1/generated.proto:
	$(BAZEL) build //$(@D):gen
	mkdir -p $(@D)
	cp ./bazel-bin/$@ $(@D)

.PHONY: operator/proto/github.com/jetstack/cert-manager/pkg/apis/metav1/generated.proto
operator/proto/github.com/jetstack/cert-manager/pkg/apis/metav1/generated.proto:
	$(BAZEL) build //$(@D):gen
	mkdir -p $(@D)
	cp ./bazel-bin/$@ $(@D)

.PHONY: operator/proto/github.com/jetstack/cert-manager/pkg/apis/acmev1/generated.proto
operator/proto/github.com/jetstack/cert-manager/pkg/apis/acmev1/generated.proto:
	$(BAZEL) build //$(@D):gen
	mkdir -p $(@D)
	cp ./bazel-bin/$@ $(@D)

.PHONY: operator/proto/github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoringv1/generated.proto
operator/proto/github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoringv1/generated.proto:
	$(BAZEL) build //$(@D):gen
	mkdir -p $(@D)
	cp ./bazel-bin/$@ $(@D)

create-cluster:
	$(BAZEL) run //:create_cluster
	$(BAZEL) run @kind//:bin -- export kubeconfig --name heimdallr

delete-cluster:
	$(BAZEL) run //:delete_cluster

push:
	$(BAZEL) query 'kind(oci_push, //...)' | xargs -n1 $(BAZEL) run --stamp

tag-container:
	$(BAZEL) query 'kind(sh_binary, //container/...)' | xargs -n1 $(BAZEL) run --stamp

update-previous-release:
	$(BAZEL) run //cmd/release -- update-previous --repo f110/heimdallr --version $(VERSION) --release-file $(CURDIR)/build/root/RELEASE.bzl
	$(BAZEL) mod tidy

run-e2e:
	$(BAZEL) test --config e2e //operator/e2e/test:test_test //operator/e2e/upgrade:upgrade_test

migrate:
	$(BAZEL) run @dev_f110_protoc_ddl//cmd/migrate -- --schema $(CURDIR)/pkg/database/mysql/entity/schema.sql --driver mysql --dsn "$(DSN)" --execute

.PHONY: run run-dashboard run-dashboard-front run-operator test update-deps gen generate-deploy-manifests gen-operator push update-previous-release run-e2e migrate
