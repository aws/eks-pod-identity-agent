package cmd

import (
	"errors"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"k8s.io/client-go/kubernetes"

	"go.amzn.com/eks/eks-pod-identity-agent/internal/kube"
	"go.amzn.com/eks/eks-pod-identity-agent/internal/podstore"
	"go.amzn.com/eks/eks-pod-identity-agent/pkg/handlers"
)

// podLivenessCredentialOpts are credential options with pod liveness on, over
// the caching it needs.
func podLivenessCredentialOpts() handlers.EksCredentialHandlerOpts {
	return handlers.EksCredentialHandlerOpts{
		ClusterName: "test-cluster", CredentialRenewal: time.Hour, MaxCacheSize: 100,
		EnablePodLiveness: true,
	}
}

// TestBuildSharedCredentialManager_PodLivenessOn_SyncsItsOwnStoreInTheBackground
// proves pod liveness with workload identity off builds one node client and a
// store the cache gets unsynced, so building blocks on no API call, and the
// returned loop is what syncs it to the node.
func TestBuildSharedCredentialManager_PodLivenessOn_SyncsItsOwnStoreInTheBackground(t *testing.T) {
	g := NewWithT(t)
	builds := countNodeClientBuilds(t, newWINodeClientset("system:node:"+wiTestNode))
	built := captureCredentialManagerOpts(t)
	credentialOpts := podLivenessCredentialOpts()
	workloadIdentityOpts := wiOpts
	workloadIdentityOpts.Enabled = false

	clients, sync, err := buildSharedCredentialManager(t.Context(), &credentialOpts, &workloadIdentityOpts)

	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(clients).To(BeNil())
	g.Expect(builds.Load()).To(Equal(int32(1)))
	g.Expect(*built).To(HaveLen(1))
	store, ok := (*built)[0].PodStore.(*podstore.Store)
	g.Expect(ok).To(BeTrue(), "the cache gets the pod liveness store")
	g.Expect(store.Synced()).To(BeFalse(), "the store syncs beside the servers, not while the cache is built")
	g.Expect(sync).ToNot(BeNil())
	g.Expect(sync.Addr()).To(Equal("pod-liveness-sync"))

	sync.ListenUntilContextCancelled(t.Context())

	g.Expect(store.Synced()).To(BeTrue())
	g.Expect(store.NodeName()).To(Equal(wiTestNode))
}

// TestBuildSharedCredentialManager_PodLivenessOn_ReusesTheWorkloadIdentityStore
// proves pod liveness with workload identity on hands the cache the workload
// identity pod store, so the node runs one pod watch, synced by that loop.
func TestBuildSharedCredentialManager_PodLivenessOn_ReusesTheWorkloadIdentityStore(t *testing.T) {
	g := NewWithT(t)
	builds := countNodeClientBuilds(t, newWINodeClientset("system:node:"+wiTestNode))
	built := captureCredentialManagerOpts(t)
	credentialOpts := podLivenessCredentialOpts()
	workloadIdentityOpts := wiOpts

	clients, sync, err := buildSharedCredentialManager(t.Context(), &credentialOpts, &workloadIdentityOpts)

	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(builds.Load()).To(Equal(int32(1)), "no second node client")
	g.Expect(sync).To(BeNil(), "the workload identity pod-store-sync loop starts the shared store")
	g.Expect(*built).To(HaveLen(1))
	g.Expect((*built)[0].PodStore).To(BeIdenticalTo(clients.podStore))
}

// TestBuildSharedCredentialManager_PodLivenessOn_CachingOff_BuildsNothing
// proves pod liveness with caching off builds no store or node client, since
// there is nothing to renew.
func TestBuildSharedCredentialManager_PodLivenessOn_CachingOff_BuildsNothing(t *testing.T) {
	g := NewWithT(t)
	builds := countNodeClientBuilds(t, newWINodeClientset("system:node:"+wiTestNode))
	built := captureCredentialManagerOpts(t)
	credentialOpts := podLivenessCredentialOpts()
	credentialOpts.MaxCacheSize = 0
	workloadIdentityOpts := wiOpts
	workloadIdentityOpts.Enabled = false

	_, sync, err := buildSharedCredentialManager(t.Context(), &credentialOpts, &workloadIdentityOpts)

	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(sync).To(BeNil())
	g.Expect(builds.Load()).To(BeZero())
	g.Expect((*built)[0].PodStore).To(BeNil())
}

// TestBuildSharedCredentialManager_PodLivenessOn_NodeClientFails_FailsOpen
// proves a node client that cannot be built leaves the agent booting, with the
// cache renewing as without pod liveness.
func TestBuildSharedCredentialManager_PodLivenessOn_NodeClientFails_FailsOpen(t *testing.T) {
	g := NewWithT(t)
	original := newNodeClient
	newNodeClient = func(kube.NodeClientOpts) (kubernetes.Interface, error) {
		return nil, errors.New("no kubeconfig")
	}
	t.Cleanup(func() { newNodeClient = original })
	built := captureCredentialManagerOpts(t)
	credentialOpts := podLivenessCredentialOpts()
	workloadIdentityOpts := wiOpts
	workloadIdentityOpts.Enabled = false

	_, sync, err := buildSharedCredentialManager(t.Context(), &credentialOpts, &workloadIdentityOpts)

	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(sync).To(BeNil())
	g.Expect((*built)[0].PodStore).To(BeNil())
}

// TestBuildSharedCredentialManager_PodLivenessOff_BuildsNoStore proves the
// flag off leaves the cache without a store and builds no node client.
func TestBuildSharedCredentialManager_PodLivenessOff_BuildsNoStore(t *testing.T) {
	g := NewWithT(t)
	builds := countNodeClientBuilds(t, newWINodeClientset("system:node:"+wiTestNode))
	built := captureCredentialManagerOpts(t)
	credentialOpts := podLivenessCredentialOpts()
	credentialOpts.EnablePodLiveness = false
	workloadIdentityOpts := wiOpts
	workloadIdentityOpts.Enabled = false

	_, sync, err := buildSharedCredentialManager(t.Context(), &credentialOpts, &workloadIdentityOpts)

	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(sync).To(BeNil())
	g.Expect(builds.Load()).To(BeZero())
	g.Expect((*built)[0].PodStore).To(BeNil())
}

// TestServerCmd_EnablePodLiveness_IsOffByDefault pins the flag off by default,
// so an agent upgraded with no new flags renews as before.
func TestServerCmd_EnablePodLiveness_IsOffByDefault(t *testing.T) {
	flag := serverCmd.Flags().Lookup(flagEnablePodLiveness)

	NewWithT(t).Expect(flag).ToNot(BeNil())
	NewWithT(t).Expect(flag.DefValue).To(Equal("false"))
}
