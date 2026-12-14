package controller

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/farzanshibu/openpassword/integrations/kubernetes/api/v1alpha1"
)

const value = "very-secret-value-123"

type fixture struct {
	t      *testing.T
	r      *Reconciler
	c      client.Client
	logs   *bytes.Buffer
	answer func(w http.ResponseWriter, r *http.Request)
}

func setup(t *testing.T, objects ...client.Object) *fixture {
	t.Helper()
	f := &fixture{t: t, logs: &bytes.Buffer{}}
	f.answer = func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"values":{"API_KEY":"`+value+`"},"variables":[]}`)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.answer(w, r) }))
	t.Cleanup(s.Close)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	objects = append(objects, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "ns"}, Data: map[string][]byte{"token": []byte("opwc_tok")}})
	f.c = fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.OpenPasswordSecret{}).WithObjects(objects...).Build()
	f.r = &Reconciler{Client: f.c, ConnectURL: s.URL}
	return f
}

func resource(change ...func(*v1alpha1.OpenPasswordSecret)) *v1alpha1.OpenPasswordSecret {
	o := &v1alpha1.OpenPasswordSecret{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "ns", UID: "uid-1", Generation: 1},
		Spec: v1alpha1.Spec{
			TokenSecretRef: v1alpha1.TokenSecretRef{Name: "token"},
			Environment:    &v1alpha1.Source{Name: "Production"},
		},
	}
	for _, c := range change {
		c(o)
	}
	return o
}

// reconcile returns the Ready condition's reason.
func (f *fixture) reconcile() string {
	f.t.Helper()
	ctx := log.IntoContext(context.Background(), funcr.New(func(p, a string) { f.logs.WriteString(p + a + "\n") }, funcr.Options{Verbosity: 10}))
	if _, err := f.r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: "app"}}); err != nil {
		f.t.Fatal(err)
	}
	var o v1alpha1.OpenPasswordSecret
	if err := f.c.Get(ctx, types.NamespacedName{Namespace: "ns", Name: "app"}, &o); err != nil {
		f.t.Fatal(err)
	}
	for _, c := range o.Status.Conditions {
		if strings.Contains(c.Message, value) {
			f.t.Error("a value in the status")
		}
	}
	if strings.Contains(f.logs.String(), value) {
		f.t.Error("a value in the log")
	}
	return o.Status.Conditions[0].Reason
}

func (f *fixture) secret(name string) *corev1.Secret {
	f.t.Helper()
	var s corev1.Secret
	if err := f.c.Get(context.Background(), types.NamespacedName{Namespace: "ns", Name: name}, &s); err != nil {
		return nil
	}
	return &s
}

func (f *fixture) edit(change func(*v1alpha1.OpenPasswordSecret)) {
	f.t.Helper()
	var o v1alpha1.OpenPasswordSecret
	if err := f.c.Get(context.Background(), types.NamespacedName{Namespace: "ns", Name: "app"}, &o); err != nil {
		f.t.Fatal(err)
	}
	change(&o)
	if err := f.c.Update(context.Background(), &o); err != nil {
		f.t.Fatal(err)
	}
}

func TestCreatesOwnedSecretAndLeavesItWhenUnchanged(t *testing.T) {
	f := setup(t, resource())
	if r := f.reconcile(); r != "Synced" {
		t.Fatal(r)
	}
	s := f.secret("app")
	if string(s.Data["API_KEY"]) != value || metav1.GetControllerOf(s).UID != "uid-1" || s.Type != corev1.SecretTypeOpaque {
		t.Fatalf("secret %+v", s.ObjectMeta)
	}
	f.reconcile()
	if f.secret("app").ResourceVersion != s.ResourceVersion {
		t.Error("an unchanged Secret was written again")
	}
}

func TestLeavesForeignSecretsAlone(t *testing.T) {
	yes := true
	for name, meta := range map[string]metav1.ObjectMeta{
		"unmanaged":                 {},
		"same annotation, no label": {Annotations: map[string]string{ownerAnnotation: "app"}},
		"another controller":        {Labels: map[string]string{managedByLabel: managedBy}, Annotations: map[string]string{ownerAnnotation: "app"}, OwnerReferences: []metav1.OwnerReference{{UID: "other", Controller: &yes, Kind: "X", Name: "x", APIVersion: "v1"}}},
	} {
		meta.Name, meta.Namespace = "app", "ns"
		f := setup(t, resource(), &corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{"mine": []byte("x")}})
		if r := f.reconcile(); r != "Conflict" {
			t.Errorf("%s: %s", name, r)
		}
		if s := f.secret("app"); string(s.Data["mine"]) != "x" || len(s.Data) != 1 {
			t.Errorf("%s: overwritten", name)
		}
	}
}

func TestRetainAndRename(t *testing.T) {
	f := setup(t, resource(func(o *v1alpha1.OpenPasswordSecret) { o.Spec.Target.DeletionPolicy = v1alpha1.DeletionRetain }))
	f.reconcile()
	if len(f.secret("app").OwnerReferences) != 0 {
		t.Fatal("a kept Secret has an owner")
	}
	f.edit(func(o *v1alpha1.OpenPasswordSecret) { o.Spec.Target.Name = "second" })
	f.reconcile()
	if f.secret("app") == nil || f.secret("second") == nil {
		t.Fatal("Retain: the earlier Secret stays")
	}
	f.edit(func(o *v1alpha1.OpenPasswordSecret) { o.Spec.Target.DeletionPolicy = v1alpha1.DeletionDelete })
	f.reconcile()
	if metav1.GetControllerOf(f.secret("second")) == nil {
		t.Fatal("Delete: no owner reference")
	}
	f.edit(func(o *v1alpha1.OpenPasswordSecret) { o.Spec.Target.Name = "third" })
	f.reconcile()
	if f.secret("second") != nil || f.secret("third") == nil {
		t.Fatal("Delete: the earlier Secret goes")
	}
}

func TestRefusals(t *testing.T) {
	for want, change := range map[string]func(*v1alpha1.OpenPasswordSecret){
		"InvalidSpec":      func(o *v1alpha1.OpenPasswordSecret) { o.Spec.Target.Type = corev1.SecretTypeServiceAccountToken },
		"TokenUnavailable": func(o *v1alpha1.OpenPasswordSecret) { o.Spec.TokenSecretRef.Name = "nope" },
	} {
		f := setup(t, resource(change))
		if r := f.reconcile(); r != want {
			t.Errorf("%s: got %s", want, r)
		}
		if f.secret("app") != nil {
			t.Errorf("%s: a Secret was written", want)
		}
	}
	// a Secret that isn't a Connect access token is never sent anywhere, not even one that looks like an ID token
	for _, stored := range []string{value, "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"} {
		f := setup(t, resource(func(o *v1alpha1.OpenPasswordSecret) {
			o.Spec.TokenSecretRef = v1alpha1.TokenSecretRef{Name: "db", Key: "password"}
		}),
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "ns"}, Data: map[string][]byte{"password": []byte(stored)}})
		f.answer = func(http.ResponseWriter, *http.Request) { t.Error("a request was made") }
		if r := f.reconcile(); r != "TokenUnavailable" {
			t.Error(r)
		}
	}
}

func TestFailuresKeepTheSecret(t *testing.T) {
	f := setup(t, resource())
	f.reconcile()
	for want, status := range map[string]struct {
		code int
		body string
	}{
		"Unauthorized":       {401, `{"error":{"code":"unauthorized","message":"revoked"}}`},
		"SourceNotFound":     {404, `{"error":{"code":"not_found","message":"gone"}}`},
		"Forbidden":          {403, `{"error":{"code":"forbidden","message":"no"}}`},
		"ConnectUnavailable": {503, `{"error":{"code":"offline","message":"down"}}`},
	} {
		f.answer = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status.code)
			io.WriteString(w, status.body)
		}
		if r := f.reconcile(); r != want {
			t.Errorf("%s: got %s", want, r)
		}
		if string(f.secret("app").Data["API_KEY"]) != value {
			t.Errorf("%s: the Secret changed", want)
		}
	}
}

func TestItemKeys(t *testing.T) {
	f := setup(t, resource(func(o *v1alpha1.OpenPasswordSecret) {
		o.Spec.Environment, o.Spec.Item = nil, &v1alpha1.Source{Name: "db"}
	}))
	f.answer = func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"state":"active","notes":"n","fields":[{"label":"user name","value":"u","section":{}},{"label":"port","value":"5","section":{"label":"My server"}},{"label":"empty","value":"","section":{}}]}`)
	}
	f.reconcile()
	s := f.secret("app")
	if len(s.Data) != 3 || string(s.Data["user_name"]) != "u" || string(s.Data["My_server.port"]) != "5" || string(s.Data["notesPlain"]) != "n" {
		t.Errorf("keys %v", s.Data)
	}
	f.answer = func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"state":"active","fields":[{"label":"a b","value":"`+value+`","section":{}},{"label":"a_b","value":"2","section":{}}]}`)
	}
	if r := f.reconcile(); r != "InvalidSpec" {
		t.Error("colliding keys:", r)
	}
}
