package e2eutil

import (
	"testing"

	"github.com/stretchr/testify/assert"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRolloutCompleted(t *testing.T) {
	const newImage = "ghcr.io/f110/heimdallr/operator:e2e"
	const oldImage = "ghcr.io/f110/heimdallr/operator:v0.17.0"

	deployment := func(image string, fn func(d *appsv1.Deployment)) *appsv1.Deployment {
		replicas := int32(2)
		d := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Generation: 2},
			Spec: appsv1.DeploymentSpec{
				Replicas: &replicas,
				Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Image: image}}}},
			},
			Status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 2, UpdatedReplicas: 2, AvailableReplicas: 2},
		}
		if fn != nil {
			fn(d)
		}
		return d
	}
	now := metav1.Now()
	terminating := corev1.Pod{ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: &now}}

	cases := map[string]struct {
		Deployment *appsv1.Deployment
		Pods       []corev1.Pod
		Want       bool
	}{
		"Completed":        {Deployment: deployment(newImage, nil), Pods: make([]corev1.Pod, 2), Want: true},
		"ImageIsNotUpdate": {Deployment: deployment(oldImage, nil), Pods: make([]corev1.Pod, 2)},
		"NotObserved": {
			Deployment: deployment(newImage, func(d *appsv1.Deployment) { d.Status.ObservedGeneration = 1 }),
			Pods:       make([]corev1.Pod, 2),
		},
		"OldReplicaRemains": {
			Deployment: deployment(newImage, func(d *appsv1.Deployment) { d.Status.Replicas = 3 }),
			Pods:       make([]corev1.Pod, 3),
		},
		"NotUpdated": {
			Deployment: deployment(newImage, func(d *appsv1.Deployment) { d.Status.UpdatedReplicas = 1 }),
			Pods:       make([]corev1.Pod, 2),
		},
		"NotAvailable": {
			Deployment: deployment(newImage, func(d *appsv1.Deployment) { d.Status.AvailableReplicas = 1 }),
			Pods:       make([]corev1.Pod, 2),
		},
		"OldPodIsTerminating": {Deployment: deployment(newImage, nil), Pods: []corev1.Pod{{}, {}, terminating}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.Want, rolloutCompleted(tc.Deployment, tc.Pods, newImage))
		})
	}
}
