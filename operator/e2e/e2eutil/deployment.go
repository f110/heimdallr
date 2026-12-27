package e2eutil

import (
	"context"
	"time"

	"go.f110.dev/xerrors"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"go.f110.dev/heimdallr/pkg/poll"
)

// WaitForRollout waits until all pods of the deployment are replaced with the pods that use image.
func WaitForRollout(ctx context.Context, coreClient kubernetes.Interface, namespace, name, image string, timeout time.Duration) error {
	err := poll.PollImmediate(ctx, 1*time.Second, timeout, func(ctx context.Context) (bool, error) {
		d, err := coreClient.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, xerrors.WithStack(err)
		}
		pods, err := coreClient.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: metav1.FormatLabelSelector(d.Spec.Selector)})
		if err != nil {
			return false, xerrors.WithStack(err)
		}

		return rolloutCompleted(d, pods.Items, image), nil
	})
	if err != nil {
		return xerrors.WithMessagef(err, "the rollout of %s/%s to %s is not completed", namespace, name, image)
	}

	return nil
}

func rolloutCompleted(d *appsv1.Deployment, pods []corev1.Pod, image string) bool {
	if d.Spec.Template.Spec.Containers[0].Image != image || d.Status.ObservedGeneration < d.Generation {
		return false
	}
	replicas := *d.Spec.Replicas
	if d.Status.Replicas != replicas || d.Status.UpdatedReplicas != replicas || d.Status.AvailableReplicas != replicas {
		return false
	}

	// The status of Deployment doesn't count the terminating pods, but they can still handle the requests.
	return len(pods) == int(replicas)
}
