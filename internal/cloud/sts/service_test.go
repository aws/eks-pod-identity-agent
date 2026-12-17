package sts

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	. "github.com/onsi/gomega"
)

// testOperationOK is a successful response to an operation the client doesn't call.
const testOperationOK = `<TestOperationResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <TestOperationResult><Value>ok</Value></TestOperationResult>
  <ResponseMetadata><RequestId>req-200</RequestId></ResponseMetadata>
</TestOperationResponse>`

func getTrustBundles(svc *service, creds aws.Credentials) error {
	_, err := svc.GetTrustBundles(context.Background(), creds, testProviderArn)
	return err
}

// TestOperations_OnlyTheCertificateCallClosesItsConnection checks GetCertificate
// opens a new connection per call and the other operations share one.
func TestOperations_OnlyTheCertificateCallClosesItsConnection(t *testing.T) {
	g := NewWithT(t)
	fake := newFakeSTS(t, http.StatusInternalServerError, "")
	svc := newTestService(fake)
	ctx := context.Background()

	for range 2 {
		_, _ = svc.GetCertificate(ctx, sessionCreds, CertificateRequest{CertificateSigningRequestPEM: "csr"})
	}
	for range 2 {
		_, _ = svc.GetTrustBundles(ctx, sessionCreds, testProviderArn)
		_, _ = svc.GetWebIdentityToken(ctx, sessionCreds, WebIdentityTokenRequest{Audiences: []string{"aud"}, TokenType: TokenTypeJWTSVID})
	}

	requests := fake.all()
	g.Expect(requests).To(HaveLen(6))
	certConns, otherConns := map[string]bool{}, map[string]bool{}
	for _, req := range requests {
		if req.form.Get("Action") == "GetCertificate" {
			g.Expect(req.close).To(BeTrue())
			certConns[req.remoteAddr] = true
		} else {
			g.Expect(req.close).To(BeFalse(), req.form.Get("Action"))
			otherConns[req.remoteAddr] = true
		}
	}
	g.Expect(certConns).To(HaveLen(2), "every certificate call opens its own connection")
	g.Expect(otherConns).To(HaveLen(1), "other calls reuse one connection")
}

func TestOperations_SendTheAgentUserAgent(t *testing.T) {
	g := NewWithT(t)
	fake := newFakeSTS(t, http.StatusOK, twoBundlesResponse)

	g.Expect(getTrustBundles(newTestService(fake), sessionCreds)).To(Succeed())
	g.Expect(fake.only(t).header.Get("User-Agent")).To(ContainSubstring("eks-pod-identity-agent"))
}

func TestOperations_IgnoreTheConfigsCredentials(t *testing.T) {
	g := NewWithT(t)
	fake := newFakeSTS(t, http.StatusOK, twoBundlesResponse)
	cfg := agentConfig(fake.server.URL)
	cfg.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "AKIDNODE", SecretAccessKey: "node-secret"}, nil
	})

	g.Expect(getTrustBundles(NewService(cfg).(*service), sessionCreds)).To(Succeed())
	g.Expect(fake.only(t).header.Get("Authorization")).To(ContainSubstring("Credential=" + sessionAccessKeyID + "/"))
}

func TestOperations_ErrorResponse_DecodesToTheSDKErrorChain(t *testing.T) {
	g := NewWithT(t)
	fake := newFakeSTS(t, http.StatusNotFound, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>ResourceNotFoundException</Code>
    <Message>provider not found</Message>
  </Error>
  <RequestId>req-404</RequestId>
</ErrorResponse>`)

	err := getTrustBundles(newTestService(fake), sessionCreds)

	var operationErr *smithy.OperationError
	g.Expect(errors.As(err, &operationErr)).To(BeTrue())
	g.Expect(operationErr.Service()).To(Equal("STS"))
	g.Expect(operationErr.Operation()).To(Equal("GetTrustBundles"))
	var apiErr smithy.APIError
	g.Expect(errors.As(err, &apiErr)).To(BeTrue())
	g.Expect(apiErr.ErrorCode()).To(Equal("ResourceNotFoundException"))
	g.Expect(apiErr.ErrorMessage()).To(Equal("provider not found"))
	g.Expect(apiErr.ErrorFault()).To(Equal(smithy.FaultClient))
	var responseErr *awshttp.ResponseError
	g.Expect(errors.As(err, &responseErr)).To(BeTrue())
	g.Expect(responseErr.HTTPStatusCode()).To(Equal(http.StatusNotFound))
	g.Expect(responseErr.ServiceRequestID()).To(Equal("req-404"))
}

func TestOperations_Throttled_MakeOneAttempt(t *testing.T) {
	g := NewWithT(t)
	fake := newFakeSTS(t, http.StatusTooManyRequests, `<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded</Message></Error><RequestId>req-429</RequestId></ErrorResponse>`)
	cfg := agentConfig(fake.server.URL)
	cfg.RetryMaxAttempts = 5

	err := getTrustBundles(NewService(cfg).(*service), sessionCreds)

	var apiErr smithy.APIError
	g.Expect(errors.As(err, &apiErr)).To(BeTrue())
	g.Expect(apiErr.ErrorCode()).To(Equal("Throttling"))
	g.Expect(fake.requestCount()).To(Equal(1), "the calling tier owns retries")
}

func TestOperations_ErrorWithoutARequestIDInTheBody_TakesItFromTheHeader(t *testing.T) {
	g := NewWithT(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Amzn-RequestId", "req-from-header")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>`)
	}))
	defer server.Close()

	err := getTrustBundles(NewService(agentConfig(server.URL)).(*service), sessionCreds)

	var responseErr *awshttp.ResponseError
	g.Expect(errors.As(err, &responseErr)).To(BeTrue())
	g.Expect(responseErr.ServiceRequestID()).To(Equal("req-from-header"))
}

func TestOperations_UndecodableSuccessBody_IsADeserializationError(t *testing.T) {
	for name, body := range map[string]string{
		"malformed XML": "<GetTrustBundlesResponse><unterminated>",
		"wrong root":    "<GetCallerIdentityResponse/>",
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			fake := newFakeSTS(t, http.StatusOK, body)

			err := getTrustBundles(newTestService(fake), sessionCreds)

			var deserializationErr *smithy.DeserializationError
			g.Expect(errors.As(err, &deserializationErr)).To(BeTrue(), "%v", err)
		})
	}
}

func TestOperations_NoCredentials_SendNothing(t *testing.T) {
	g := NewWithT(t)
	fake := newFakeSTS(t, http.StatusOK, twoBundlesResponse)
	svc := newTestService(fake)
	ctx := context.Background()

	_, certErr := svc.GetCertificate(ctx, aws.Credentials{}, CertificateRequest{CertificateSigningRequestPEM: "csr"})
	_, tokenErr := svc.GetWebIdentityToken(ctx, aws.Credentials{}, WebIdentityTokenRequest{Audiences: []string{"aud"}, TokenType: TokenTypeJWTSVID})
	for _, err := range []error{getTrustBundles(svc, aws.Credentials{}), certErr, tokenErr} {
		g.Expect(err).To(MatchError(ContainSubstring("no AWS credentials")))
	}
	g.Expect(fake.requestCount()).To(BeZero())
}

func TestOperations_UnreachableEndpoint_IsARequestSendErrorNamingTheOperation(t *testing.T) {
	g := NewWithT(t)
	fake := newFakeSTS(t, http.StatusOK, twoBundlesResponse)
	fake.server.Close()

	err := getTrustBundles(newTestService(fake), sessionCreds)

	var sendErr *smithyhttp.RequestSendError
	g.Expect(errors.As(err, &sendErr)).To(BeTrue())
	g.Expect(strings.Contains(err.Error(), "GetTrustBundles")).To(BeTrue())
}
