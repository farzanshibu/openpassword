// Package controller writes Kubernetes Secrets from OpenPasswordSecret resources.
//
// Nothing here logs a value, puts one in a status or returns one in an error.
package controller

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	opw "github.com/farzanshibu/openpassword/integrations/go"
	"github.com/farzanshibu/openpassword/integrations/kubernetes/api/v1alpha1"
)

const (
	managedByLabel = "app.kubernetes.io/managed-by"
	managedBy      = "openpassword-operator"
	reservedPrefix = "openpassword.local/"
	// ownerAnnotation names the resource a Secret belongs to, for Secrets kept after their resource is deleted.
	ownerAnnotation = reservedPrefix + "owner"

	ready           = "Ready"
	defaultInterval = time.Minute
	minInterval     = 10 * time.Second
	retryAfter      = 30 * time.Second
)

// Types of Secret the operator writes. Notably not kubernetes.io/service-account-token, which would make the
// cluster mint a token into the Secret.
var allowedTypes = []corev1.SecretType{
	corev1.SecretTypeOpaque, corev1.SecretTypeTLS, corev1.SecretTypeDockerConfigJson, corev1.SecretTypeBasicAuth, corev1.SecretTypeSSHAuth,
}

// Reconciler keeps Secrets in step with OpenPassword.
type Reconciler struct {
	// Client must not cache Secrets: the operator isn't allowed to list them.
	Client client.Client
	// ConnectURL is the operator's setting, never the resource's: otherwise whoever can create a resource could
	// have the operator send a Secret of the namespace (as the "token") to a server of their choice.
	ConnectURL string
	// HTTPClient reaches Connect; nil for the default.
	HTTPClient *http.Client
	// PlainHTTP allows an unencrypted ConnectURL that isn't on loopback.
	PlainHTTP bool
}

// SetupWithManager registers the reconciler. Secrets aren't watched (that needs list and watch on all of
// them); a changed or deleted one is put right at the next refresh.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.OpenPasswordSecret{}, builder.WithPredicates(predicate.Or[client.Object](predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}))).
		Complete(r)
}

func interval(o *v1alpha1.OpenPasswordSecret) time.Duration {
	if o.Spec.RefreshInterval == nil {
		return defaultInterval
	}
	return max(o.Spec.RefreshInterval.Duration, minInterval)
}

// Reconcile brings one resource's Secret up to date.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	o := &v1alpha1.OpenPasswordSecret{}
	if err := r.Client.Get(ctx, req.NamespacedName, o); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// deleting the resource deletes its Secret through the owner reference; nothing to do here
	if !o.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	why, err := r.sync(ctx, o)
	if err != nil {
		// the last Secret that was written stays: an outage mustn't take applications down
		log.FromContext(ctx).Info("not synced", "reason", why, "error", err.Error())
		meta.SetStatusCondition(&o.Status.Conditions, metav1.Condition{Type: ready, Status: metav1.ConditionFalse, Reason: why, Message: truncate(err.Error()), ObservedGeneration: o.Generation})
	} else {
		now := metav1.Now()
		o.Status.LastSyncTime = &now
		meta.SetStatusCondition(&o.Status.Conditions, metav1.Condition{Type: ready, Status: metav1.ConditionTrue, Reason: "Synced", Message: "The Secret is up to date", ObservedGeneration: o.Generation})
	}
	o.Status.ObservedGeneration = o.Generation
	if uerr := r.Client.Status().Update(ctx, o); uerr != nil {
		if apierrors.IsNotFound(uerr) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, uerr
	}
	after := interval(o)
	if why == "ConnectUnavailable" {
		after = min(after, retryAfter)
	}
	return ctrl.Result{RequeueAfter: after}, nil
}

func truncate(s string) string {
	if len(s) > 1000 {
		return strings.ToValidUTF8(s[:1000], "") + "…"
	}
	return s
}

// sync returns a condition reason with its error.
func (r *Reconciler) sync(ctx context.Context, o *v1alpha1.OpenPasswordSecret) (string, error) {
	name := o.Spec.Target.Name
	if name == "" {
		name = o.Name
	}
	typ := o.Spec.Target.Type
	if typ == "" {
		typ = corev1.SecretTypeOpaque
	}
	if !slices.Contains(allowedTypes, typ) {
		return "InvalidSpec", fmt.Errorf("the Secret type %q isn't supported", typ)
	}

	ref := o.Spec.TokenSecretRef
	key := ref.Key
	if key == "" {
		key = "token"
	}
	if ref.Name == name {
		return "InvalidSpec", fmt.Errorf("the target Secret can't be the token Secret")
	}
	var tokenSecret corev1.Secret
	if err := r.Client.Get(ctx, types.NamespacedName{Namespace: o.Namespace, Name: ref.Name}, &tokenSecret); err != nil {
		return "TokenUnavailable", fmt.Errorf("can't read the token Secret %q: %s", ref.Name, apierrors.ReasonForError(err))
	}
	opts := []opw.Option{opw.WithUserAgent(managedBy)}
	if r.HTTPClient != nil {
		opts = append(opts, opw.WithHTTPClient(r.HTTPClient))
	}
	// Only stored access tokens: the client would also send an ID token, and any service account token Secret of
	// the namespace looks like one. Nothing else in a Secret is ever sent anywhere.
	token := strings.TrimSpace(string(tokenSecret.Data[key]))
	if !strings.HasPrefix(token, "opwc_") {
		return "TokenUnavailable", fmt.Errorf("key %q of Secret %q isn't a Connect access token (opwc_…)", key, ref.Name)
	}
	if r.PlainHTTP {
		opts = append(opts, opw.WithPlainHTTP())
	}
	connect, err := opw.New(r.ConnectURL, token, opts...)
	if err != nil {
		return "TokenUnavailable", fmt.Errorf("key %q of Secret %q: %w", key, ref.Name, err)
	}
	data, err := fetch(ctx, connect, &o.Spec)
	if err != nil {
		return reason(err), err
	}
	if why, err := r.write(ctx, o, name, typ, data); err != nil {
		return why, err
	}
	if old := o.Status.SecretName; old != "" && old != name {
		if err := r.remove(ctx, o, old); err != nil {
			return "WriteFailed", err
		}
	}
	o.Status.SecretName = name
	return "", nil
}

// ownedBy: the resource is the controller, or the Secret was kept (Retain) for a resource of this name.
func ownedBy(s *corev1.Secret, o *v1alpha1.OpenPasswordSecret) bool {
	if c := metav1.GetControllerOf(s); c != nil {
		return c.UID == o.UID
	}
	return s.Labels[managedByLabel] == managedBy && s.Annotations[ownerAnnotation] == o.Name
}

func userKeys(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		if k != managedByLabel && !strings.HasPrefix(k, reservedPrefix) {
			out[k] = v
		}
	}
	return out
}

func merged(have map[string]string, more ...map[string]string) map[string]string {
	out := map[string]string{}
	maps.Copy(out, have)
	for _, m := range more {
		maps.Copy(out, m)
	}
	return out
}

func (r *Reconciler) write(ctx context.Context, o *v1alpha1.OpenPasswordSecret, name string, typ corev1.SecretType, data map[string][]byte) (string, error) {
	// apiserver messages about a Secret could quote it: only the reason is reported
	fail := func(verb string, err error) (string, error) {
		return "WriteFailed", fmt.Errorf("can't %s Secret %q: %s", verb, name, apierrors.ReasonForError(err))
	}
	var have corev1.Secret
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: o.Namespace, Name: name}, &have)
	exists := err == nil
	if err != nil && !apierrors.IsNotFound(err) {
		return fail("read", err)
	}
	if exists && !ownedBy(&have, o) {
		return "Conflict", fmt.Errorf("Secret %q exists and isn't managed by this resource; it was left alone", name)
	}

	want := have.DeepCopy()
	if !exists {
		want = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: o.Namespace}}
	}
	want.Type, want.Data, want.StringData = typ, data, nil
	want.Labels = merged(want.Labels, userKeys(o.Spec.Target.Labels), map[string]string{managedByLabel: managedBy})
	want.Annotations = merged(want.Annotations, userKeys(o.Spec.Target.Annotations), map[string]string{ownerAnnotation: o.Name})
	want.OwnerReferences = slices.DeleteFunc(want.OwnerReferences, func(x metav1.OwnerReference) bool { return x.UID == o.UID })
	if o.Spec.Target.DeletionPolicy != v1alpha1.DeletionRetain {
		yes := true
		// no blockOwnerDeletion: that would need update on the resource's finalizers
		want.OwnerReferences = append(want.OwnerReferences, metav1.OwnerReference{
			APIVersion: v1alpha1.GroupVersion.String(), Kind: "OpenPasswordSecret", Name: o.Name, UID: o.UID, Controller: &yes,
		})
	}

	if !exists {
		if err := r.Client.Create(ctx, want); err != nil {
			return fail("create", err)
		}
		return "", nil
	}
	if same(&have, want) {
		return "", nil
	}
	// the type of a Secret can't change
	if have.Type != want.Type {
		if err := r.Client.Delete(ctx, &have, client.Preconditions{UID: &have.UID}); err != nil {
			return fail("replace", err)
		}
		want.ResourceVersion, want.UID = "", ""
		if err := r.Client.Create(ctx, want); err != nil {
			return fail("replace", err)
		}
		return "", nil
	}
	if err := r.Client.Update(ctx, want); err != nil {
		return fail("update", err)
	}
	return "", nil
}

func same(a, b *corev1.Secret) bool {
	return a.Type == b.Type && maps.EqualFunc(a.Data, b.Data, slices.Equal[[]byte]) && maps.Equal(a.Labels, b.Labels) && maps.Equal(a.Annotations, b.Annotations) &&
		slices.EqualFunc(a.OwnerReferences, b.OwnerReferences, func(x, y metav1.OwnerReference) bool { return x.UID == y.UID })
}

// remove deletes the Secret of an earlier target name, unless it is to be kept.
func (r *Reconciler) remove(ctx context.Context, o *v1alpha1.OpenPasswordSecret, name string) error {
	var s corev1.Secret
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: o.Namespace, Name: name}, &s)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("can't read the earlier Secret %q: %s", name, apierrors.ReasonForError(err))
	}
	// only one with our owner reference: a kept Secret has none
	if c := metav1.GetControllerOf(&s); c == nil || c.UID != o.UID {
		return nil
	}
	if err := r.Client.Delete(ctx, &s, client.Preconditions{UID: &s.UID}); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("can't delete the earlier Secret %q: %s", name, apierrors.ReasonForError(err))
	}
	return nil
}
