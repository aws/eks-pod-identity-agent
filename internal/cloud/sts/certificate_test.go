package sts

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/aws/smithy-go"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testLeafPEM  = "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n"
	testInterPEM = "-----BEGIN CERTIFICATE-----\nintermediate\n-----END CERTIFICATE-----\n"
	testRootPEM  = "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n"
)

// certificateResponse is a GetCertificate response; empty fields are left out.
func certificateResponse(leaf, chain, notBefore, notAfter, subject string) string {
	element := func(name, value string) string {
		if value == "" {
			return ""
		}
		return "<" + name + ">" + value + "</" + name + ">"
	}
	return "<GetCertificateResponse><GetCertificateResult>" +
		element("Certificate", leaf) + element("CertificateChain", chain) +
		element("NotBefore", notBefore) + element("NotAfter", notAfter) + element("Subject", subject) +
		"</GetCertificateResult></GetCertificateResponse>"
}

func getCertificate(t *testing.T, body string, req CertificateRequest) (*IssuedCertificate, *fakeSTS, error) {
	t.Helper()
	fake := newFakeSTS(t, http.StatusOK, body)
	issued, err := newTestService(fake).GetCertificate(context.Background(), sessionCreds, req)
	return issued, fake, err
}

func TestGetCertificate_SendsTheCSRSignedWithTheGivenCredentials(t *testing.T) {
	_, fake, err := getCertificate(t,
		certificateResponse(testLeafPEM, "", "2026-09-29T12:00:00Z", "2026-09-29T18:00:00Z", ""),
		CertificateRequest{CertificateSigningRequestPEM: "csr", MaxDuration: 6 * time.Hour})
	require.NoError(t, err)
	expectSignedQuery(NewWithT(t), fake.only(t), "GetCertificate",
		url.Values{"CertificateSigningRequest": {"csr"}, "MaxDurationSeconds": {"21600"}})
}

func TestGetCertificate_OmitsUnconfiguredDuration(t *testing.T) {
	_, fake, err := getCertificate(t,
		certificateResponse(testLeafPEM, "", "2026-09-29T12:00:00Z", "2026-09-29T18:00:00Z", ""),
		CertificateRequest{CertificateSigningRequestPEM: "csr"})
	require.NoError(t, err)
	expectSignedQuery(NewWithT(t), fake.only(t), "GetCertificate", url.Values{"CertificateSigningRequest": {"csr"}})
}

// TestGetCertificate_DecodesTheChain covers the chain as one PEM block that may
// hold several certificates.
func TestGetCertificate_DecodesTheChain(t *testing.T) {
	for name, chain := range map[string]string{
		"one certificate": testInterPEM,
		"several":         testInterPEM + testRootPEM,
		"absent":          "",
	} {
		t.Run(name, func(t *testing.T) {
			issued, _, err := getCertificate(t,
				certificateResponse(testLeafPEM, chain, "2026-09-29T12:00:00Z", "2026-09-29T18:00:00Z", "spiffe://example.aws/w"),
				CertificateRequest{CertificateSigningRequestPEM: "csr"})
			require.NoError(t, err)
			assert.Equal(t, testLeafPEM, issued.CertificatePEM)
			assert.Equal(t, chain, issued.CertificateChainPEM)
		})
	}
}

func TestGetCertificate_DecodesTheIssuedWindow(t *testing.T) {
	issued, _, err := getCertificate(t,
		certificateResponse(testLeafPEM, "", "2026-09-29T11:55:00.123Z", "2026-09-29T15:55:00Z", "spiffe://example.aws/w"),
		CertificateRequest{CertificateSigningRequestPEM: "csr"})
	require.NoError(t, err)
	assert.Equal(t, time.Date(2026, 9, 29, 11, 55, 0, int(123*time.Millisecond), time.UTC), issued.NotBefore)
	assert.Equal(t, time.Date(2026, 9, 29, 15, 55, 0, 0, time.UTC), issued.NotAfter)
	assert.Equal(t, "spiffe://example.aws/w", issued.Subject)
}

// TestGetCertificate_RejectsWhatCannotBeScheduledFrom: renewal is scheduled from
// the window, so a missing or inverted one is an error, not a zero value.
func TestGetCertificate_RejectsWhatCannotBeScheduledFrom(t *testing.T) {
	for _, tc := range []struct {
		name, leaf, notBefore, notAfter, wantError string
	}{
		{"no certificate", "", "2026-09-29T12:00:00Z", "2026-09-29T18:00:00Z", "no certificate"},
		{"no NotBefore", testLeafPEM, "", "2026-09-29T18:00:00Z", "no NotBefore"},
		{"no NotAfter", testLeafPEM, "2026-09-29T12:00:00Z", "", "no NotAfter"},
		{"unparseable timestamp", testLeafPEM, "not a timestamp", "2026-09-29T18:00:00Z", ""},
		{"inverted window", testLeafPEM, "2026-09-29T18:00:00Z", "2026-09-29T12:00:00Z", "ends at or before it starts"},
		{"empty window", testLeafPEM, "2026-09-29T12:00:00Z", "2026-09-29T12:00:00Z", "ends at or before it starts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issued, _, err := getCertificate(t, certificateResponse(tc.leaf, "", tc.notBefore, tc.notAfter, ""),
				CertificateRequest{CertificateSigningRequestPEM: "csr"})
			assert.Nil(t, issued)
			var operationErr *smithy.OperationError
			require.True(t, errors.As(err, &operationErr), "%v", err)
			assert.Equal(t, "GetCertificate", operationErr.Operation())
			if tc.wantError != "" {
				var deserializationErr *smithy.DeserializationError
				require.True(t, errors.As(err, &deserializationErr), "%v", err)
				assert.ErrorContains(t, err, tc.wantError)
			}
		})
	}
}
