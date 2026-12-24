VERSION = "latest"
RELEASE_BRANCH = "master"

# The latest stable release. The e2e test upgrades the operator from this release.
PREVIOUS_RELEASE = "v0.17.0"
PREVIOUS_RELEASE_ETCD_VERSION = "v3.5.1"
PREVIOUS_RELEASE_MANIFEST_SHA256 = "f3ae7af4cca9134ff198ca573ee26f973333ecf52181779f7cafe5ee9db4b921"

PLATFORMS = [
    "linux_amd64",
    "darwin_amd64",
    "darwin_arm64",
    "windows_amd64",
]

RELEASE_MESSAGE = """We have been published container images in ghcr.io.

* proxy: `{proxy_repository}:{version}`
* rpcserver: `{rpcserver_repository}:{version}`
* dashboard: `{dashboard_repository}:{version}`
* CLI: `{ctl_repository}:{version}`
* operator: `{operator_repository}:{version}`
"""

ASSET_FILES = [
    "//operator/deploy/prod:all-in-one",
    "//cmd/heim:heim_darwin_amd64",
    "//cmd/heim:heim_darwin_arm64",
    "//cmd/heim:heim_linux_amd64",
    "//cmd/heim:heim_windows_amd64",
    "//cmd/docker-credential-heimdallr:docker-credential-heimdallr_darwin_amd64",
    "//cmd/docker-credential-heimdallr:docker-credential-heimdallr_darwin_arm64",
    "//cmd/docker-credential-heimdallr:docker-credential-heimdallr_linux_amd64",
    "//cmd/docker-credential-heimdallr:docker-credential-heimdallr_windows_amd64",
    "//cmd/heim-connector:heim-connector_darwin_amd64",
    "//cmd/heim-connector:heim-connector_darwin_arm64",
    "//cmd/heim-connector:heim-connector_linux_amd64",
    "//cmd/heim-connector:heim-connector_windows_amd64",
    "//cmd/heim-tunnel:heim-tunnel_darwin_amd64",
    "//cmd/heim-tunnel:heim-tunnel_darwin_arm64",
    "//cmd/heim-tunnel:heim-tunnel_linux_amd64",
    "//cmd/heim-tunnel:heim-tunnel_windows_amd64",
]
