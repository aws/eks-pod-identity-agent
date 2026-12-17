package sts

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

const operationGetCertificate = "GetCertificate"

// CertificateRequest is what we send.
type CertificateRequest struct {
	// CertificateSigningRequestPEM is the CSR as PEM. STS uses only its public
	// key. Required.
	CertificateSigningRequestPEM string

	// MaxDuration is the requested lifetime ceiling. Zero leaves it to STS.
	MaxDuration time.Duration
}

// IssuedCertificate is the certificate STS issued.
type IssuedCertificate struct {
	// CertificatePEM is the workload's certificate.
	CertificatePEM string

	// CertificateChainPEM is the intermediates as one PEM block, without the root.
	CertificateChainPEM string

	// NotBefore and NotAfter are the validity window STS reports.
	NotBefore time.Time
	NotAfter  time.Time

	// Subject is the identity STS says it issued to.
	Subject string
}

func (s *service) GetCertificate(ctx context.Context, creds aws.Credentials, req CertificateRequest) (*IssuedCertificate, error) {
	if !creds.HasKeys() {
		return nil, errNoCredentials
	}
	input := &awssts.GetCertificateInput{CertificateSigningRequest: aws.String(req.CertificateSigningRequestPEM)}
	if req.MaxDuration > 0 {
		input.MaxDurationSeconds = aws.Int32(int32(req.MaxDuration.Seconds()))
	}
	// Each call uses a new connection.
	out, err := s.client.GetCertificate(ctx, input, callOptions(creds), closeConnection)
	if err != nil {
		return nil, err
	}

	issued, err := toIssuedCertificate(out)
	if err != nil {
		return nil, &smithy.OperationError{
			ServiceID:     awssts.ServiceID,
			OperationName: operationGetCertificate,
			Err:           &smithy.DeserializationError{Err: err},
		}
	}
	return issued, nil
}

// toIssuedCertificate rejects a response renewal can't be scheduled from,
// since a zero NotAfter reads as expired and would re-issue in a loop.
func toIssuedCertificate(out *awssts.GetCertificateOutput) (*IssuedCertificate, error) {
	switch {
	case aws.ToString(out.Certificate) == "":
		return nil, errors.New("the response carries no certificate")
	case out.NotBefore == nil:
		return nil, errors.New("the response carries no NotBefore")
	case out.NotAfter == nil:
		return nil, errors.New("the response carries no NotAfter")
	}
	notBefore, notAfter := out.NotBefore.UTC(), out.NotAfter.UTC()
	if !notAfter.After(notBefore) {
		return nil, fmt.Errorf("the response's validity window ends at or before it starts: NotBefore %s, NotAfter %s", notBefore, notAfter)
	}
	return &IssuedCertificate{
		CertificatePEM:      aws.ToString(out.Certificate),
		CertificateChainPEM: aws.ToString(out.CertificateChain),
		NotBefore:           notBefore,
		NotAfter:            notAfter,
		Subject:             aws.ToString(out.Subject),
	}, nil
}
