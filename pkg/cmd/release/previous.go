package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/Masterminds/semver/v3"
	"github.com/google/go-github/v41/github"
	"go.f110.dev/xerrors"

	"go.f110.dev/heimdallr/pkg/cmd"
)

const operatorManifestName = "all-in-one.yaml"

var recommendedEtcdVersionPattern = regexp.MustCompile(`(?m)^\s*RecommendedVersion\s*=\s*"(.+)"$`)

type previousOpt struct {
	Version         string
	GithubRepo      string
	ReleaseFile     string
	EtcdVersionFile string
}

// updatePreviousRelease updates PREVIOUS_RELEASE* in the release file to the published release.
// The release file is not changed when any of the values can't be determined.
func updatePreviousRelease(ctx context.Context, client *github.Client, opt *previousOpt) error {
	owner, repo, ok := strings.Cut(opt.GithubRepo, "/")
	if !ok {
		return xerrors.NewfWithStack("invalid repo name: %s", opt.GithubRepo)
	}
	ver, err := semver.NewVersion(opt.Version)
	if err != nil {
		return xerrors.WithStack(err)
	}
	if ver.Prerelease() != "" {
		return xerrors.NewfWithStack("%s is not the stable release", opt.Version)
	}

	manifestSHA256, err := operatorManifestSHA256(ctx, client, owner, repo, opt.Version)
	if err != nil {
		return err
	}
	etcdVersion, err := recommendedEtcdVersion(ctx, client, owner, repo, opt.Version, opt.EtcdVersionFile)
	if err != nil {
		return err
	}

	buf, err := os.ReadFile(opt.ReleaseFile)
	if err != nil {
		return xerrors.WithStack(err)
	}
	content := string(buf)
	for _, v := range []struct{ Name, Value string }{
		{Name: "PREVIOUS_RELEASE", Value: opt.Version},
		{Name: "PREVIOUS_RELEASE_ETCD_VERSION", Value: etcdVersion},
		{Name: "PREVIOUS_RELEASE_MANIFEST_SHA256", Value: manifestSHA256},
	} {
		pattern := regexp.MustCompile(fmt.Sprintf(`(?m)^%s = ".*"$`, v.Name))
		if !pattern.MatchString(content) {
			return xerrors.NewfWithStack("%s is not found in %s", v.Name, opt.ReleaseFile)
		}
		content = pattern.ReplaceAllLiteralString(content, fmt.Sprintf("%s = %q", v.Name, v.Value))
	}
	if err := os.WriteFile(opt.ReleaseFile, []byte(content), 0644); err != nil {
		return xerrors.WithStack(err)
	}
	return nil
}

func operatorManifestSHA256(ctx context.Context, client *github.Client, owner, repo, version string) (string, error) {
	release, _, err := client.Repositories.GetReleaseByTag(ctx, owner, repo, version)
	if err != nil {
		return "", xerrors.WithStack(err)
	}
	for _, v := range release.Assets {
		if v.GetName() != operatorManifestName {
			continue
		}
		r, _, err := client.Repositories.DownloadReleaseAsset(ctx, owner, repo, v.GetID(), http.DefaultClient)
		if err != nil {
			return "", xerrors.WithStack(err)
		}
		defer r.Close()
		h := sha256.New()
		if _, err := io.Copy(h, r); err != nil {
			return "", xerrors.WithStack(err)
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	return "", xerrors.NewfWithStack("%s is not attached to %s", operatorManifestName, version)
}

func recommendedEtcdVersion(ctx context.Context, client *github.Client, owner, repo, version, path string) (string, error) {
	file, _, _, err := client.Repositories.GetContents(ctx, owner, repo, path, &github.RepositoryContentGetOptions{Ref: version})
	if err != nil {
		return "", xerrors.WithStack(err)
	}
	content, err := file.GetContent()
	if err != nil {
		return "", xerrors.WithStack(err)
	}
	m := recommendedEtcdVersionPattern.FindStringSubmatch(content)
	if m == nil {
		return "", xerrors.NewfWithStack("RecommendedVersion is not found in %s of %s", path, version)
	}
	return m[1], nil
}

func UpdatePrevious(rootCmd *cmd.Command) {
	opt := previousOpt{}

	c := &cmd.Command{
		Use:   "update-previous",
		Short: "Update the previous release in the release file to the published release",
		Run: func(ctx context.Context, _ *cmd.Command, _ []string) error {
			return updatePreviousRelease(ctx, github.NewClient(nil), &opt)
		},
	}
	c.Flags().String("version", "Version of the published release (e.g. v0.18.0)").Var(&opt.Version).Required()
	c.Flags().String("repo", "Repository name (e.g. f110/heimdallr)").Var(&opt.GithubRepo).Required()
	c.Flags().String("release-file", "The local path of RELEASE.bzl").Var(&opt.ReleaseFile).Required()
	c.Flags().String("etcd-version-file", "The path of the file that defines RecommendedVersion of etcd in the repository").Var(&opt.EtcdVersionFile).Default("pkg/k8s/api/etcd/register.go")
	rootCmd.AddCommand(c)
}
