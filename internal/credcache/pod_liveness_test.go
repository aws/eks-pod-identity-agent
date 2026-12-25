package credcache

import (
	"context"
	"errors"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"go.amzn.com/eks/eks-pod-identity-agent/internal/podstore/podstoretest"
)

// *podstore.Store and the fake are what cmd hands the cache.
var _ podPresenceChecker = (*podstoretest.Store)(nil)

// TestCache_Refresh_PodGone_EvictsInsteadOfRenewing proves a refresh for a pod a
// synced store no longer holds calls no source and drops the entry, while still
// allowing a later Store, so a store behind on its watch costs one fetch rather
// than leaving a live pod uncached for good.
func TestCache_Refresh_PodGone_EvictsInsteadOfRenewing(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	pods := &podstoretest.Store{}
	delegate := serving(creds(5*time.Hour), authMetadata)
	c := newTestCacheWith(Opts{Delegate: delegate, PodChecker: pods})
	old := entryExpiringIn(2*time.Hour, authMetadata)
	g.Expect(c.Store(ctx, "pod", old)).To(Succeed())
	pods.Remove("pod")
	notFoundBefore := testutil.ToFloat64(promCacheState.WithLabelValues("pod_not_found"))

	c.onRefresh("pod", old)

	g.Expect(delegate.requests()).To(BeEmpty(), "a pod gone from the node is not renewed")
	_, _, found := c.items.GetStale("pod")
	g.Expect(found).To(BeFalse())
	g.Expect(c.Store(ctx, "pod", entryExpiringIn(2*time.Hour, authMetadata))).To(Succeed(),
		"the pod caches again on its next request, since absence is an inference")
	g.Expect(testutil.ToFloat64(promCacheState.WithLabelValues("pod_not_found"))).To(Equal(notFoundBefore + 1))
}

// TestCache_Refresh_StoreNotSynced_Renews proves a refresh before the store has
// synced renews as without a store, since HasPod is false for every pod until
// then and a miss means only that the pod is not yet seen.
func TestCache_Refresh_StoreNotSynced_Renews(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	pods := &podstoretest.Store{NotSynced: true}
	fresh := creds(5 * time.Hour)
	delegate := serving(fresh, authMetadata)
	c := newTestCacheWith(Opts{Delegate: delegate, PodChecker: pods})
	old := entryExpiringIn(2*time.Hour, authMetadata)
	g.Expect(c.Store(ctx, "pod", old)).To(Succeed())
	pods.Remove("pod")

	c.onRefresh("pod", old)

	g.Expect(delegate.requests()).To(HaveLen(1))
	got, found := c.Get("pod")
	g.Expect(found).To(BeTrue())
	g.Expect(got.Credentials).To(Equal(fresh))
}

// TestCache_Refresh_PodPresent_Renews proves a refresh for a pod the synced
// store holds renews as without a store.
func TestCache_Refresh_PodPresent_Renews(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	fresh := creds(5 * time.Hour)
	delegate := serving(fresh, authMetadata)
	c := newTestCacheWith(Opts{Delegate: delegate, PodChecker: &podstoretest.Store{}})
	old := entryExpiringIn(2*time.Hour, authMetadata)
	g.Expect(c.Store(ctx, "pod", old)).To(Succeed())

	c.onRefresh("pod", old)

	g.Expect(delegate.requests()).To(HaveLen(1))
	got, found := c.Get("pod")
	g.Expect(found).To(BeTrue())
	g.Expect(got.Credentials).To(Equal(fresh))
}

// TestCache_PodDeleted_EvictsAndRefusesLaterStores proves the cache registers
// for deletions, and a deleted pod's entry leaves at once, a later Store for it
// is refused, other pods stay, and pod_deleted counts only removed entries.
func TestCache_PodDeleted_EvictsAndRefusesLaterStores(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	pods := &podstoretest.Store{}
	c := newTestCacheWith(Opts{PodChecker: pods})
	g.Expect(pods.Registered()).To(Equal(1))
	other := entryExpiringIn(time.Hour, authMetadata)
	g.Expect(c.Store(ctx, "pod", entryExpiringIn(time.Hour, authMetadata))).To(Succeed())
	g.Expect(c.Store(ctx, "other-pod", other)).To(Succeed())
	deletedBefore := testutil.ToFloat64(promCacheState.WithLabelValues("pod_deleted"))

	pods.Delete("pod")
	pods.Delete("never-cached-pod")

	_, _, found := c.items.GetStale("pod")
	g.Expect(found).To(BeFalse())
	for _, deleted := range []string{"pod", "never-cached-pod"} {
		g.Expect(c.Store(ctx, deleted, entryExpiringIn(2*time.Hour, authMetadata))).To(MatchError(ErrForgotten),
			"pod %s", deleted)
	}
	got, found := c.Get("other-pod")
	g.Expect(found).To(BeTrue())
	g.Expect(got).To(BeIdenticalTo(other))
	g.Expect(testutil.ToFloat64(promCacheState.WithLabelValues("pod_deleted"))).To(Equal(deletedBefore+1),
		"only a deletion that removed an entry counts")
}

// TestCache_PodCheckerRegisterFails_StillSkipsGonePods proves a failed
// deletion registration does not stop the cache: the refresh check still
// drops a pod the synced store no longer holds.
func TestCache_PodCheckerRegisterFails_StillSkipsGonePods(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	pods := &podstoretest.Store{RegisterErr: errors.New("no informer")}
	delegate := serving(creds(5*time.Hour), authMetadata)
	c := newTestCacheWith(Opts{Delegate: delegate, PodChecker: pods})
	old := entryExpiringIn(2*time.Hour, authMetadata)
	g.Expect(c.Store(ctx, "pod", old)).To(Succeed())
	pods.Remove("pod")

	c.onRefresh("pod", old)

	g.Expect(delegate.requests()).To(BeEmpty())
	_, _, found := c.items.GetStale("pod")
	g.Expect(found).To(BeFalse())
}
