K8S_CLUSTER_VERSION = "v1.35.8"

# E2E_ARGS is the arguments that all e2e tests need. The test also needs E2E_DATA.
E2E_ARGS = [
    "-test.v=true",
    "-crd=$(location //operator/config/crd:crd)",
    "-cluster-version=" + K8S_CLUSTER_VERSION,
    "-kind-file=$(location @kind//:file)",
    "-proxy-image=container/proxy",
    "-rpc-image=container/rpcserver",
    "-dashboard-image=container/dashboard",
    "-operator-image=container/operator",
    "-all-in-one-manifest=$(location //operator/e2e:release_assets)",
]

E2E_DATA = [
    "//container:dashboard",
    "//container:operator",
    "//container:proxy",
    "//container:rpcserver",
    "//operator/config/crd",
    "//operator/e2e:release_assets",
    "@kind//:file",
]
