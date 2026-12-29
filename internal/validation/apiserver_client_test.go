package validation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	_ "go.amzn.com/eks/eks-pod-identity-agent/internal/test"
)

// newTestApiserverClient creates an apiserverClient backed by the given test server.
func newTestApiserverClient(srv *httptest.Server) *apiserverClient {
	clientset, err := kubernetes.NewForConfig(&rest.Config{
		Host:            srv.URL,
		TLSClientConfig: rest.TLSClientConfig{Insecure: true},
		QPS:             apiserverQPS,
		Burst:           apiserverQPS,
	})
	if err != nil {
		panic(err)
	}
	return &apiserverClient{clientset: clientset}
}

// versionedHandler wraps a JWKS handler with a /version endpoint that returns k8s 1.34.
func versionedHandler(jwksHandler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			json.NewEncoder(w).Encode(version.Info{Major: "1", Minor: "34"})
			return
		}
		jwksHandler(w, r)
	}
}

func TestFetchPublicKeys(t *testing.T) {
	tests := []struct {
		name     string
		handler  http.HandlerFunc
		wantKeys int
		wantErr  bool
	}{
		{
			name: "0 keys",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(JWKSet{})
			},
			wantKeys: 0,
		},
		{
			name: "1 key",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(JWKSet{Keys: []JWK{{Kid: "k1"}}})
			},
			wantKeys: 1,
		},
		{
			name: "2 keys",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(JWKSet{Keys: []JWK{{Kid: "k1"}, {Kid: "k2"}}})
			},
			wantKeys: 2,
		},
		{
			name: "malformed json",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte("not json"))
			},
			wantErr: true,
		},
		{
			name: "server error",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			srv := httptest.NewServer(versionedHandler(tc.handler))
			defer srv.Close()

			ac := newTestApiserverClient(srv)

			jwks, err := ac.fetchPublicKeys(context.Background())
			if tc.wantErr {
				g.Expect(err).To(HaveOccurred())
			} else {
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(jwks.Keys).To(HaveLen(tc.wantKeys))
			}
		})
	}
}

func TestCheckK8sVersion(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr bool
	}{
		{
			name: "1.34 passes",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(version.Info{Major: "1", Minor: "34"})
			},
		},
		{
			name: "1.35 passes",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(version.Info{Major: "1", Minor: "35"})
			},
		},
		{
			name: "2.0 passes",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(version.Info{Major: "2", Minor: "0"})
			},
		},
		{
			name: "1.33 fails",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(version.Info{Major: "1", Minor: "33"})
			},
			wantErr: true,
		},
		{
			name: "1.0 fails",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(version.Info{Major: "1", Minor: "0"})
			},
			wantErr: true,
		},
		{
			name: "server error",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantErr: true,
		},
		{
			name: "1.34+ minor with plus suffix",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(version.Info{Major: "1", Minor: "34+"})
			},
		},
		{
			name: "1+.34 major with plus suffix",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(version.Info{Major: "1+", Minor: "34"})
			},
			wantErr: true,
		},
		{
			name: "empty major and minor",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(version.Info{Major: "", Minor: ""})
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			ac := newTestApiserverClient(srv)

			err := ac.checkK8sVersion(context.Background())
			if tc.wantErr {
				g.Expect(err).To(HaveOccurred())
			} else {
				g.Expect(err).ToNot(HaveOccurred())
			}
		})
	}
}

func TestFetchPublicKeysWithFallback(t *testing.T) {
	tests := []struct {
		name        string
		handler     http.HandlerFunc
		preSeedDisk bool
		wantKeys    int
		wantErr     bool
	}{
		{
			name: "apiserver up, returns keys and persists to disk",
			handler: versionedHandler(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(JWKSet{Keys: []JWK{{Kid: "k1"}}})
			}),
			wantKeys: 1,
		},
		{
			name: "apiserver down, falls back to disk",
			handler: func(w http.ResponseWriter, r *http.Request) {
				// version endpoint succeeds but JWKS fails
				if r.URL.Path == "/version" {
					json.NewEncoder(w).Encode(version.Info{Major: "1", Minor: "34"})
					return
				}
				w.WriteHeader(http.StatusInternalServerError)
			},
			preSeedDisk: true,
			wantKeys:    1,
		},
		{
			name: "version too old, does NOT fall back to disk",
			handler: func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(version.Info{Major: "1", Minor: "33"})
			},
			preSeedDisk: true,
			wantErr:     true,
		},
		{
			name: "apiserver down, no disk cache, returns error",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/version" {
					json.NewEncoder(w).Encode(version.Info{Major: "1", Minor: "34"})
					return
				}
				w.WriteHeader(http.StatusInternalServerError)
			},
			preSeedDisk: false,
			wantErr:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			ac := newTestApiserverClient(srv)
			cachePath := t.TempDir() + "/jwks-cache.json"

			if tc.preSeedDisk {
				g.Expect(writeJWKCache(cachePath, &JWKSet{Keys: []JWK{{Kid: "disk-key"}}})).To(Succeed())
			}

			jwks, err := ac.fetchPublicKeysWithFallback(context.Background(), cachePath)
			if tc.wantErr {
				g.Expect(err).To(HaveOccurred())
			} else {
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(jwks.Keys).To(HaveLen(tc.wantKeys))
			}
		})
	}
}

// TestNewApiserverClient verifies the validator keeps the agent's ServiceAccount
// in a pod and uses the node client only outside one, such as on EKS Auto Mode.
func TestNewApiserverClient(t *testing.T) {
	const inClusterHost, nodeHost = "10.100.0.1:443", "node-kubeconfig.example:443"
	inClusterErr := errors.New("token file missing")
	var built *rest.Config // the config the client was last built from
	nodeConfig := func() (*rest.Config, error) {
		built = &rest.Config{Host: "https://" + nodeHost}
		return built, nil
	}

	tests := []struct {
		name         string
		inPod        bool
		inClusterErr error
		nodeConfig   func() (*rest.Config, error)
		wantErr      bool
		wantHost     string
	}{
		{
			name:  "in a pod uses the in-cluster config",
			inPod: true,
			nodeConfig: func() (*rest.Config, error) {
				return nil, errors.New("node config must not be built in a pod")
			},
			wantHost: inClusterHost,
		},
		{
			name:         "in a pod with a broken in-cluster config fails without the node config",
			inPod:        true,
			inClusterErr: inClusterErr,
			nodeConfig:   nodeConfig,
			wantErr:      true,
		},
		{
			name:       "outside a pod uses the node config",
			nodeConfig: nodeConfig,
			wantHost:   nodeHost,
		},
		{
			name: "outside a pod fails when the node config can't be built",
			nodeConfig: func() (*rest.Config, error) {
				return nil, errors.New("bad kubeconfig")
			},
			wantErr: true,
		},
		{
			name:    "outside a pod without a node config fails",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			if tc.inPod {
				t.Setenv("KUBERNETES_SERVICE_HOST", "10.100.0.1")
				t.Setenv("KUBERNETES_SERVICE_PORT", "443")
			} else {
				t.Setenv("KUBERNETES_SERVICE_HOST", "")
				t.Setenv("KUBERNETES_SERVICE_PORT", "")
			}
			original := inClusterConfig
			t.Cleanup(func() { inClusterConfig = original })
			inClusterConfig = func() (*rest.Config, error) {
				if tc.inClusterErr != nil {
					return nil, tc.inClusterErr
				}
				built = &rest.Config{Host: "https://" + inClusterHost}
				return built, nil
			}

			built = nil
			ac, err := newApiserverClient(tc.nodeConfig)
			if tc.wantErr {
				g.Expect(err).To(HaveOccurred())
				return
			}
			g.Expect(err).NotTo(HaveOccurred())
			restClient := ac.clientset.Discovery().RESTClient().(*rest.RESTClient)
			g.Expect(restClient.Get().URL().Host).To(Equal(tc.wantHost))
			// Both paths get the same rate limits.
			g.Expect(built.QPS).To(BeNumerically("==", apiserverQPS))
			g.Expect(built.Burst).To(Equal(apiserverQPS))
		})
	}
}
