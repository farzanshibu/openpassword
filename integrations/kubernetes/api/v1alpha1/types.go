// Package v1alpha1 is the OpenPasswordSecret custom resource (chart/openpassword/crds).
package v1alpha1

import (
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupVersion of the custom resource.
var GroupVersion = schema.GroupVersion{Group: "openpassword.local", Version: "v1alpha1"}

// AddToScheme registers the types.
func AddToScheme(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &OpenPasswordSecret{}, &OpenPasswordSecretList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}

// Deletion policies of the target Secret.
const (
	DeletionDelete = "Delete"
	DeletionRetain = "Retain"
)

// Source names an environment or an item.
type Source struct {
	Name  string `json:"name"`
	Vault string `json:"vault,omitempty"`
}

// DataRef puts one secret reference under one key.
type DataRef struct {
	Key string `json:"key"`
	Ref string `json:"ref"`
}

// TokenSecretRef is where the Connect access token is, in the resource's own namespace.
type TokenSecretRef struct {
	Name string `json:"name"`
	Key  string `json:"key,omitempty"`
}

// Target describes the Secret to write.
type Target struct {
	// Name defaults to the resource's name.
	Name           string            `json:"name,omitempty"`
	Type           corev1.SecretType `json:"type,omitempty"`
	DeletionPolicy string            `json:"deletionPolicy,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	Annotations    map[string]string `json:"annotations,omitempty"`
}

// Spec has exactly one of Environment, Item and Data.
type Spec struct {
	TokenSecretRef  TokenSecretRef   `json:"tokenSecretRef"`
	Environment     *Source          `json:"environment,omitempty"`
	Item            *Source          `json:"item,omitempty"`
	Data            []DataRef        `json:"data,omitempty"`
	RefreshInterval *metav1.Duration `json:"refreshInterval,omitempty"`
	Target          Target           `json:"target,omitempty"`
}

// Status never holds values, nor anything derived from them.
type Status struct {
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
	SecretName         string             `json:"secretName,omitempty"`
	LastSyncTime       *metav1.Time       `json:"lastSyncTime,omitempty"`
	ObservedGeneration int64              `json:"observedGeneration,omitempty"`
}

// OpenPasswordSecret keeps a Secret in step with OpenPassword.
type OpenPasswordSecret struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              Spec   `json:"spec"`
	Status            Status `json:"status,omitempty"`
}

// OpenPasswordSecretList is a list of them.
type OpenPasswordSecretList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OpenPasswordSecret `json:"items"`
}

// DeepCopy returns a copy that shares nothing with the original.
func (in *OpenPasswordSecret) DeepCopy() *OpenPasswordSecret {
	if in == nil {
		return nil
	}
	out := *in
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	s := in.Spec
	if s.Environment != nil {
		e := *s.Environment
		s.Environment = &e
	}
	if s.Item != nil {
		i := *s.Item
		s.Item = &i
	}
	s.Data = slices.Clone(s.Data)
	if s.RefreshInterval != nil {
		d := *s.RefreshInterval
		s.RefreshInterval = &d
	}
	s.Target.Labels = cloneMap(s.Target.Labels)
	s.Target.Annotations = cloneMap(s.Target.Annotations)
	out.Spec = s
	out.Status.Conditions = nil
	for _, c := range in.Status.Conditions {
		out.Status.Conditions = append(out.Status.Conditions, *c.DeepCopy())
	}
	out.Status.LastSyncTime = in.Status.LastSyncTime.DeepCopy()
	return &out
}

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// DeepCopyObject implements runtime.Object.
func (in *OpenPasswordSecret) DeepCopyObject() runtime.Object { return in.DeepCopy() }

// DeepCopyObject implements runtime.Object.
func (in *OpenPasswordSecretList) DeepCopyObject() runtime.Object {
	out := *in
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	out.Items = nil
	for i := range in.Items {
		out.Items = append(out.Items, *in.Items[i].DeepCopy())
	}
	return &out
}
