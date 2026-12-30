package sds

import (
	"crypto/x509"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/stretchr/testify/require"

	pkgerrors "go.amzn.com/eks/eks-pod-identity-agent/pkg/errors"
	"go.amzn.com/eks/eks-pod-identity-agent/pkg/workloadidentity"
	"go.amzn.com/eks/eks-pod-identity-agent/pkg/workloadidentity/fake"
)

type scheduledCerts struct {
	*fake.CertSource
	at   time.Time
	warm atomic.Bool
}

func (c *scheduledCerts) CachedRenewal(*workloadidentity.Workload) (*x509.Certificate, time.Time, error) {
	if !c.warm.Load() {
		return nil, time.Time{}, nil
	}
	return c.Result[0].Certificates[0], c.at, nil
}

func reconnect(t *testing.T, h *harness, version string) *testStream {
	t.Helper()
	ts := h.open(t)
	require.NoError(t, ts.stream.Send(&discoveryv3.DiscoveryRequest{
		ResourceNames: []string{ResourceNameTLSCertificate},
		TypeUrl:       SecretTypeURL,
		VersionInfo:   version,
	}))
	return ts
}

func TestStreamSecretsResumeUntilRenewal(t *testing.T) {
	// An Envoy that retained the last response reconnects to a fresh agent.
	first := newHarness(t)
	at := time.Now().Add(2 * time.Second)
	warm := &scheduledCerts{CertSource: first.certs, at: at}
	warm.warm.Store(true)
	first.handler.opts.Certs = warm
	original := reconnect(t, first, "")
	resp := original.nextResponse(t)
	original.cancel()
	require.NotEqual(t, resp.GetNonce(), resp.GetVersionInfo())

	next := newHarness(t)
	next.handler.opts.Certs = &scheduledCerts{CertSource: next.certs}
	successes := func() float64 {
		return rpcTotal(t, workloadidentity.RPCStreamSecrets, workloadidentity.OutcomeSuccess, pkgerrors.MetricLabelNone)
	}
	before := successes()
	ts := reconnect(t, next, resp.GetVersionInfo())
	ts.expectNoResponse(t)
	// An unrelated bundle update must not defeat the deferral.
	next.subs.NotifyCertBundleChange(testProviderArn)
	ts.expectNoResponse(t)
	require.Zero(t, next.certs.Calls())
	require.Equal(t, before+1, successes())
	refreshed := ts.nextResponse(t)
	require.False(t, time.Now().Before(at))
	require.Equal(t, ResourceNameTLSCertificate, secretIn(t, refreshed).GetName())
	require.Equal(t, 1, next.certs.Calls())
	require.Equal(t, before+1, successes())
}

func TestStreamSecretsResumeCachePopulated(t *testing.T) {
	h := newHarness(t)
	src := &scheduledCerts{CertSource: h.certs, at: time.Now().Add(time.Minute)}
	h.handler.opts.Certs = src
	ts := reconnect(t, h, fmt.Sprintf("svid-v1:pod-one:%d:1", src.at.UnixNano()))
	ts.expectNoResponse(t)
	src.warm.Store(true)
	h.subs.NotifyWorkload("pod-one")
	require.Equal(t, ResourceNameTLSCertificate, secretIn(t, ts.nextResponse(t)).GetName())
}

func TestStreamSecretsResumeChangeOfInterest(t *testing.T) {
	h := newHarness(t)
	h.handler.opts.Certs = &scheduledCerts{CertSource: h.certs}
	ts := reconnect(t, h, fmt.Sprintf("svid-v1:pod-one:%d:1", time.Now().Add(time.Minute).UnixNano()))
	ts.expectNoResponse(t)
	ts.request(t, []string{ResourceNameOwnValidationContext}, "")
	require.Equal(t, ResourceNameOwnValidationContext, secretIn(t, ts.nextResponse(t)).GetName())
	require.Zero(t, h.certs.Calls())
}

func TestStreamSecretsResumeFallback(t *testing.T) {
	at := time.Now().Add(time.Hour).UnixNano()
	v := fmt.Sprintf("svid-v1:pod-one:%d:1", at)
	for _, tc := range []struct {
		name, version, nonce string
		names                []string
	}{
		{name: "empty"},
		{name: "legacy", version: "1"},
		{name: "malformed", version: "svid-v1:pod-one:broken:1"},
		{name: "wrong pod", version: fmt.Sprintf("svid-v1:pod-two:%d:1", at)},
		{name: "due", version: "svid-v1:pod-one:1:1"},
		{name: "unbounded", version: fmt.Sprintf("svid-v1:pod-one:%d:1", time.Now().Add(24*time.Hour).UnixNano())},
		{name: "ack", version: v, nonce: "1"},
		{name: "mixed", version: v, names: []string{ResourceNameTLSCertificate, ResourceNameOwnValidationContext}},
		{name: "anchors", version: v, names: []string{ResourceNameOwnValidationContext}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names := tc.names
			if names == nil {
				names = []string{ResourceNameTLSCertificate}
			}
			h := newHarness(t)
			h.handler.opts.Certs = &scheduledCerts{CertSource: h.certs}
			ts := h.open(t)
			require.NoError(t, ts.stream.Send(&discoveryv3.DiscoveryRequest{
				ResourceNames: names, TypeUrl: SecretTypeURL, VersionInfo: tc.version, ResponseNonce: tc.nonce,
			}))
			for _, name := range names {
				require.Equal(t, name, secretIn(t, ts.nextResponse(t)).GetName())
			}
		})
	}
}
