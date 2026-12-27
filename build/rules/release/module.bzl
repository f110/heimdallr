load("@bazel_tools//tools/build_defs/repo:http.bzl", "http_file")
load("//:RELEASE.bzl", "PREVIOUS_RELEASE", "PREVIOUS_RELEASE_MANIFEST_SHA256")

def _previous_release_impl(module_ctx):
    http_file(
        name = "heimdallr_previous_release_manifest",
        downloaded_file_path = "all-in-one.yaml",
        sha256 = PREVIOUS_RELEASE_MANIFEST_SHA256,
        urls = ["https://github.com/f110/heimdallr/releases/download/%s/all-in-one.yaml" % PREVIOUS_RELEASE],
    )

previous_release_extension = module_extension(implementation = _previous_release_impl)
