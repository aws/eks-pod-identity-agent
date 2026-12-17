package sts

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"
)

// TrustBundle is one entry of a GetTrustBundles response.
type TrustBundle struct {
	// TrustDomain is the SPIFFE trust domain the entry is for.
	TrustDomain string
	// Bundle is the domain's SPIFFE bundle, a JWK Set, left unparsed.
	Bundle string
}

func (s *service) GetTrustBundles(ctx context.Context, creds aws.Credentials, providerArn string) ([]TrustBundle, error) {
	if !creds.HasKeys() {
		return nil, errNoCredentials
	}
	out, err := s.client.GetTrustBundles(ctx, &awssts.GetTrustBundlesInput{ProviderArn: aws.String(providerArn)},
		callOptions(creds))
	if err != nil {
		return nil, err
	}
	entries := make([]TrustBundle, 0, len(out.TrustBundles))
	for _, entry := range out.TrustBundles {
		entries = append(entries, TrustBundle{TrustDomain: aws.ToString(entry.TrustDomain), Bundle: aws.ToString(entry.Bundle)})
	}
	return entries, nil
}
