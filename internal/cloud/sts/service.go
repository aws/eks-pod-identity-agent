// Package sts wraps the STS workload identity operations the agent calls.
package sts

import (
	"context"
	"errors"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"

	"go.amzn.com/eks/eks-pod-identity-agent/configuration"
)

//go:generate mockgen.sh mocksts $GOFILE mocksts

// Iface is the set of STS workload identity operations the agent calls.
type Iface interface {
	// GetTrustBundles returns the trust bundles for the named workload
	// identity provider, signing the request with creds.
	GetTrustBundles(ctx context.Context, creds aws.Credentials, providerArn string) ([]TrustBundle, error)

	// GetCertificate mints an X.509-SVID for the workload identity creds
	// carries, so creds must be the workload's own.
	GetCertificate(ctx context.Context, creds aws.Credentials, req CertificateRequest) (*IssuedCertificate, error)

	GetWebIdentityToken(ctx context.Context, creds aws.Credentials, req WebIdentityTokenRequest) (*IssuedWebIdentityToken, error)
}

type service struct {
	client *awssts.Client
}

// NewService builds the client from cfg. Each call is signed with the
// credentials it is given, not cfg's.
func NewService(cfg aws.Config) Iface {
	return &service{client: awssts.NewFromConfig(cfg)}
}

var errNoCredentials = errors.New("no AWS credentials to sign the request with")

// callOptions signs with creds and makes a single attempt; the caller owns retries.
func callOptions(creds aws.Credentials) func(*awssts.Options) {
	return func(o *awssts.Options) {
		o.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return creds, nil
		})
		o.Retryer = aws.NopRetryer{}
		o.RetryMaxAttempts = 0
		o.APIOptions = append(o.APIOptions,
			awsmiddleware.AddUserAgentKeyValue("eks-pod-identity-agent", configuration.AgentVersion))
	}
}

// closeConnection makes the call use a new connection and close it afterwards.
func closeConnection(o *awssts.Options) {
	o.HTTPClient = closingClient{o.HTTPClient}
}

type closingClient struct{ next awssts.HTTPClient }

func (c closingClient) Do(req *http.Request) (*http.Response, error) {
	req.Close = true
	return c.next.Do(req)
}
