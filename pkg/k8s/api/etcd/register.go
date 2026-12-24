package etcd

const (
	// RecommendedVersion is the etcd version recommended for this release.
	// It is used as the default version when the version is not specified.
	RecommendedVersion = "v3.5.34"

	LabelNameClusterName = "etcdcluster.f110.dev/name"
	LabelNameEtcdVersion = "etcdcluster.f110.dev/version"
	LabelNameRole        = "etcdcluster.f110.dev/role"

	AnnotationKeyTemporaryMember   = "etcdcluster.f110.dev/tempmember"
	AnnotationKeyServerCertificate = "etcdcluster.f110.dev/servercert"
	AnnotationKeyRestartedAt       = "etcdcluster.f110.dev/restartedAt"
	AnnotationKeyPodSpecHash       = "etcdcluster.f110.dev/podspechash"
	AnnotationKeyPeerURL           = "etcdcluster.f110.dev/peerurl"

	PodAnnotationKeyRunningAt = "etcdcluster.f110.dev/runningAt"
)
