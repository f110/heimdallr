package controllers

import (
	"context"
	"encoding/json"
	"slices"

	"go.f110.dev/kubeproto/go/apis/corev1"
	"go.f110.dev/kubeproto/go/apis/metav1"
	"go.f110.dev/xerrors"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/csaupgrade"
)

const (
	// FieldManager is the name of the field manager of the operator.
	// The operator uses it as the User-Agent too, so that the fields updated by Update are recorded with the same name.
	FieldManager = "heimdallr-operator"

	beforeFirstApplyManager = "before-first-apply"
)

var applyOptions = metav1.ApplyOptions{FieldManager: FieldManager, Force: true}

// applyObject applies obj with Server-Side Apply.
//
// The objects created before the operator uses Server-Side Apply have no managed fields.
// When such object is applied first time, the API server records all fields of it as owned by "before-first-apply".
// The fields owned by "before-first-apply" are never removed even if obj doesn't have them.
// Hence, applyObject transfers the ownership of "before-first-apply" to the operator before applying obj.
func applyObject[T metav1.Object](
	ctx context.Context,
	obj T,
	get func(ctx context.Context, namespace, name string, opts metav1.GetOptions) (T, error),
	update func(ctx context.Context, obj T, opts metav1.UpdateOptions) (T, error),
	apply func(ctx context.Context, obj T, opts metav1.ApplyOptions) (T, error),
) (T, error) {
	var zero T
	meta := obj.GetObjectMeta()
	current, err := get(ctx, meta.Namespace, meta.Name, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return zero, xerrors.WithStack(err)
	}
	if err == nil {
		if len(current.GetObjectMeta().ManagedFields) == 0 {
			current, err = apply(ctx, current, applyOptions)
			if err != nil {
				return zero, xerrors.WithStack(err)
			}
		}
		if slices.ContainsFunc(current.GetObjectMeta().ManagedFields, isBeforeFirstApply) {
			managedFields, err := upgradeManagedFields(current.GetObjectMeta().ManagedFields)
			if err != nil {
				return zero, err
			}
			current.GetObjectMeta().ManagedFields = managedFields
			if _, err := update(ctx, current, metav1.UpdateOptions{}); err != nil {
				return zero, xerrors.WithStack(err)
			}
		}
	}

	applied, err := apply(ctx, obj, applyOptions)
	if err != nil {
		return zero, xerrors.WithStack(err)
	}
	return applied, nil
}

func isBeforeFirstApply(e metav1.ManagedFieldsEntry) bool {
	return e.Manager == beforeFirstApplyManager && e.Operation == metav1.ManagedFieldsOperationTypeUpdate
}

func upgradeManagedFields(in []metav1.ManagedFieldsEntry) ([]metav1.ManagedFieldsEntry, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, xerrors.WithStack(err)
	}
	obj := &k8smetav1.PartialObjectMetadata{}
	if err := json.Unmarshal(b, &obj.ManagedFields); err != nil {
		return nil, xerrors.WithStack(err)
	}
	if err := csaupgrade.UpgradeManagedFields(obj, sets.New(beforeFirstApplyManager), FieldManager); err != nil {
		return nil, xerrors.WithStack(err)
	}
	b, err = json.Marshal(obj.ManagedFields)
	if err != nil {
		return nil, xerrors.WithStack(err)
	}
	var out []metav1.ManagedFieldsEntry
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, xerrors.WithStack(err)
	}
	return out, nil
}

func resetPod(in *corev1.Pod) *corev1.Pod {
	out := in.DeepCopy()
	out.DeletionTimestamp = nil
	out.CreationTimestamp = &metav1.Time{}
	out.Status = &corev1.PodStatus{}
	return out
}
