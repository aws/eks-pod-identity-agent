package sds

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
	"time"

	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"

	"go.amzn.com/eks/eks-pod-identity-agent/pkg/workloadidentity"
)

// Sources without a renewal schedule retain the ordinary counter versions.
type renewalSource interface {
	CachedRenewal(*workloadidentity.Workload) (*x509.Certificate, time.Time, error)
}

// A version is an opaque hint for one Envoy watch. The nonce still identifies
// each response on this stream. Never send a deadline for a different leaf if
// the cache rotated while the handler was building the response.
func (s *streamState) version(secret *tlsv3.Secret, nonce string) string {
	source, ok := s.handler.opts.Certs.(renewalSource)
	if !ok || secret.GetTlsCertificate() == nil {
		return nonce
	}
	leaf, at, err := source.CachedRenewal(s.caller)
	if err != nil || leaf == nil || !at.After(time.Now()) || !at.Before(leaf.NotAfter) {
		return nonce
	}
	block, _ := pem.Decode(secret.GetTlsCertificate().GetCertificateChain().GetInlineBytes())
	if block == nil || !bytes.Equal(block.Bytes, leaf.Raw) {
		return nonce
	}
	return fmt.Sprintf("svid-v1:%s:%d:%s", s.caller.PodUID, at.UnixNano(), nonce)
}

// Only the initial, nonce-free subscription to the certificate alone can
// unambiguously identify what Envoy retained. A later request replaces the
// subscription and must not be able to extend the timer.
func (s *streamState) resume(req *discoveryv3.DiscoveryRequest) {
	if s.requested {
		s.renew = nil
		return
	}
	s.requested = true
	if req.GetResponseNonce() != "" || len(s.named) != 1 || s.named[0].kind != kindTLSCertificate {
		return
	}
	v := req.GetVersionInfo()
	if len(v) > 128 {
		return
	}
	fields := strings.Split(v, ":")
	if len(fields) != 4 || fields[0] != "svid-v1" || fields[1] != s.caller.PodUID {
		return
	}
	seq, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil || seq == 0 {
		return
	}
	ns, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		return
	}
	// The hint is client-supplied. Bound its effect to this stream and to
	// less than the maximum certificate lifetime. No identity or material
	// is taken from it, and attestation and enrollment have already run.
	if delay := time.Until(time.Unix(0, ns)); delay > 0 && delay < 12*time.Hour {
		s.renew = time.After(delay)
	}
}

// A primed subscription and unrelated bundle changes can wake a cold
// stream. A newly cached certificate or a deleted pod must win immediately.
func (s *streamState) waitingForRenewal() bool {
	if s.renew == nil {
		return false
	}
	if source, ok := s.handler.opts.Certs.(renewalSource); ok {
		if leaf, _, err := source.CachedRenewal(s.caller); err == nil && leaf == nil {
			return true
		}
	}
	s.renew = nil
	return false
}
