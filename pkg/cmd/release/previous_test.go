package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-github/v41/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.f110.dev/githubmock"
)

const testPreviousReleaseFile = `VERSION = "latest"
RELEASE_BRANCH = "master"

# The latest stable release.
PREVIOUS_RELEASE = "%s"
PREVIOUS_RELEASE_ETCD_VERSION = "%s"
PREVIOUS_RELEASE_MANIFEST_SHA256 = "%s"
`

// assetTransport serves the release assets because githubmock doesn't support downloading them.
type assetTransport struct {
	http.RoundTripper
	repo *githubmock.Repository
}

func (a *assetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.Contains(req.URL.Path, "/releases/assets/") {
		for _, release := range a.repo.GetReleases() {
			for _, v := range release.GetAssets() {
				if strings.HasSuffix(req.URL.Path, fmt.Sprintf("/releases/assets/%d", v.GetID())) {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(v.Body)), Request: req}, nil
				}
			}
		}
	}
	return a.RoundTripper.RoundTrip(req)
}

func TestUpdatePreviousRelease(t *testing.T) {
	const etcdVersionFile = "pkg/k8s/api/etcd/register.go"
	original := fmt.Sprintf(testPreviousReleaseFile, "v0.9.0", "v3.5.1", "old")
	sum := sha256.Sum256([]byte(testManifest))
	manifestSHA256 := hex.EncodeToString(sum[:])
	manifestAsset := &githubmock.ReleaseAsset{Name: "all-in-one.yaml", Body: []byte(testManifest)}

	run := func(t *testing.T, version, etcdRegister, releaseFile string, assets ...*githubmock.ReleaseAsset) (string, error) {
		mock := githubmock.NewMock()
		repo := mock.Repository("f110/heimdallr")
		repo.DefaultBranch("master")
		tagged := githubmock.NewCommit().Files(&githubmock.File{Name: etcdVersionFile, Body: []byte(etcdRegister)})
		head := githubmock.NewCommit().IsHead().Parents(tagged).Files(&githubmock.File{Name: etcdVersionFile, Body: []byte("package etcd\n\nconst (\n\tRecommendedVersion = \"v3.6.18\"\n)\n")})
		require.NoError(t, repo.Commits(tagged, head))
		// The branch is the substitute for the tag because githubmock resolves only the branch and the hash as the ref.
		repo.Branch(version, tagged)
		repo.Releases(githubmock.NewRelease().TagName(version).Assets(assets...))

		file := filepath.Join(t.TempDir(), "RELEASE.bzl")
		require.NoError(t, os.WriteFile(file, []byte(releaseFile), 0644))
		client := github.NewClient(&http.Client{Transport: &assetTransport{RoundTripper: mock.Transport(), repo: repo}})
		err := updatePreviousRelease(t.Context(), client, &previousOpt{Version: version, GithubRepo: "f110/heimdallr", ReleaseFile: file, EtcdVersionFile: etcdVersionFile})

		buf, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		return string(buf), err
	}

	const register = "package etcd\n\nconst (\n\t// RecommendedVersion is the etcd version recommended for this release.\n\tRecommendedVersion = \"v3.5.34\"\n)\n"

	t.Run("Update", func(t *testing.T) {
		got, err := run(t, "v1.0.0", register, original, manifestAsset)
		require.NoError(t, err)
		assert.Equal(t, fmt.Sprintf(testPreviousReleaseFile, "v1.0.0", "v3.5.34", manifestSHA256), got)
	})

	errCases := []struct {
		Name         string
		Version      string
		EtcdRegister string
		ReleaseFile  string
		Assets       []*githubmock.ReleaseAsset
	}{
		{Name: "PreRelease", Version: "v1.0.0-rc.1", EtcdRegister: register, ReleaseFile: original, Assets: []*githubmock.ReleaseAsset{manifestAsset}},
		{Name: "ManifestIsNotAttached", Version: "v1.0.0", EtcdRegister: register, ReleaseFile: original},
		{Name: "RecommendedVersionIsNotDefined", Version: "v1.0.0", EtcdRegister: "package etcd\n", ReleaseFile: original, Assets: []*githubmock.ReleaseAsset{manifestAsset}},
		{Name: "VariableIsNotFound", Version: "v1.0.0", EtcdRegister: register, ReleaseFile: "PREVIOUS_RELEASE = \"v0.9.0\"\n", Assets: []*githubmock.ReleaseAsset{manifestAsset}},
	}
	for _, tc := range errCases {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := run(t, tc.Version, tc.EtcdRegister, tc.ReleaseFile, tc.Assets...)
			require.Error(t, err)
			assert.Equal(t, tc.ReleaseFile, got, "the file should not be changed")
		})
	}
}
