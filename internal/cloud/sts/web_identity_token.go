package sts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
)

const (
	operationGetWebIdentityToken      = "GetWebIdentityToken"
	minWebIdentityTokenDuration       = time.Minute
	maxWebIdentityTokenDuration       = time.Hour
	MaxWebIdentityTokenAudiences      = 10
	MaxWebIdentityTokenAudienceLength = 1000
	// signingAlgorithm is RS256, which has the broadest verifier support.
	signingAlgorithm = "RS256"
)

type WebIdentityTokenType string

const TokenTypeJWTSVID WebIdentityTokenType = "JWT_SVID"

type WebIdentityTokenRequest struct {
	Audiences []string
	Duration  time.Duration
	TokenType WebIdentityTokenType
}

type IssuedWebIdentityToken struct {
	Token      string
	Expiration time.Time
}

func (s *service) GetWebIdentityToken(ctx context.Context, creds aws.Credentials, req WebIdentityTokenRequest) (*IssuedWebIdentityToken, error) {
	if err := ValidateWebIdentityTokenAudiences(req.Audiences); err != nil {
		return nil, err
	}
	if req.TokenType != TokenTypeJWTSVID {
		return nil, fmt.Errorf("STS GetWebIdentityToken requires token type JWT_SVID")
	}
	if req.Duration < 0 || req.Duration > 0 && (req.Duration%time.Second != 0 ||
		req.Duration < minWebIdentityTokenDuration || req.Duration > maxWebIdentityTokenDuration) {
		return nil, fmt.Errorf("STS GetWebIdentityToken duration %s must be whole seconds between %s and %s",
			req.Duration, minWebIdentityTokenDuration, maxWebIdentityTokenDuration)
	}
	if !creds.HasKeys() {
		return nil, errNoCredentials
	}

	input := &awssts.GetWebIdentityTokenInput{
		Audience:         req.Audiences,
		TokenType:        types.WebIdentityTokenTypeType(req.TokenType),
		SigningAlgorithm: aws.String(signingAlgorithm),
	}
	if req.Duration > 0 {
		input.DurationSeconds = aws.Int32(int32(req.Duration.Seconds()))
	}
	out, err := s.client.GetWebIdentityToken(ctx, input, callOptions(creds))
	if err != nil {
		return nil, err
	}

	switch {
	case aws.ToString(out.WebIdentityToken) == "":
		err = errors.New("the response carries no web identity token")
	case out.Expiration == nil:
		err = errors.New("the response carries no Expiration")
	}
	if err != nil {
		return nil, &smithy.OperationError{
			ServiceID: awssts.ServiceID, OperationName: operationGetWebIdentityToken,
			Err: &smithy.DeserializationError{Err: err},
		}
	}
	return &IssuedWebIdentityToken{Token: aws.ToString(out.WebIdentityToken), Expiration: out.Expiration.UTC()}, nil
}

// ValidateWebIdentityTokenAudiences checks the GetWebIdentityToken audience limits.
func ValidateWebIdentityTokenAudiences(audiences []string) error {
	if len(audiences) == 0 || len(audiences) > MaxWebIdentityTokenAudiences {
		return fmt.Errorf("STS GetWebIdentityToken requires between 1 and %d audiences", MaxWebIdentityTokenAudiences)
	}
	for _, audience := range audiences {
		if !utf8.ValidString(audience) || strings.TrimSpace(audience) == "" ||
			utf8.RuneCountInString(audience) > MaxWebIdentityTokenAudienceLength {
			return fmt.Errorf("STS GetWebIdentityToken audiences must be nonblank UTF-8 strings of at most %d characters",
				MaxWebIdentityTokenAudienceLength)
		}
	}
	return nil
}
