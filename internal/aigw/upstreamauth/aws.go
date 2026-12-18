package upstreamauth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/pablocaminog/agentgw/internal/config"
)

type awsAuth struct {
	region, roleARN string
	signer          *v4.Signer
	credentials     aws.CredentialsProvider
	webIdentity     *sts.Client
	cache           cloudCache[aws.Credentials]
}

func newAWS(p config.Provider) (*awsAuth, error) {
	exchange := p.Mode() == "oidc_exchange"
	opts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(cmp.Or(p.Auth.Region, p.Region)),
		awsconfig.WithHTTPClient(cloudHTTP),
	}
	if exchange {
		if p.Auth.RoleARN == "" {
			return nil, errors.New("AWS web identity exchange requires role_arn")
		}
		// AssumeRoleWithWebIdentity is unsigned and must not require local keys.
		opts = append(opts, awsconfig.WithCredentialsProvider(aws.AnonymousCredentials{}))
	}
	cfg, err := awsconfig.LoadDefaultConfig(context.Background(), opts...)
	if err != nil {
		return nil, errors.New("cannot load AWS configuration")
	}
	if cfg.Region == "" {
		return nil, errors.New("AWS signing requires a region")
	}
	a := &awsAuth{region: cfg.Region, roleARN: p.Auth.RoleARN, signer: v4.NewSigner()}
	switch {
	case exchange:
		a.webIdentity = sts.NewFromConfig(cfg)
		a.cache.fromHeader = p.Auth.SubjectTokenHeader != ""
	case a.roleARN != "":
		role := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), a.roleARN)
		a.credentials = aws.NewCredentialsCache(role, func(o *aws.CredentialsCacheOptions) { o.ExpiryWindow = time.Minute })
	default:
		a.credentials = cfg.Credentials // The SDK already caches default-chain credentials.
	}
	return a, nil
}

type awsAssertion string

func (a awsAssertion) GetIdentityToken() ([]byte, error) { return []byte(a), nil }

func (a *awsAuth) exchange(ctx context.Context, assertion string) (aws.Credentials, time.Time, error) {
	provider := stscreds.NewWebIdentityRoleProvider(a.webIdentity, a.roleARN, awsAssertion(assertion))
	creds, err := provider.Retrieve(ctx)
	if err != nil || !creds.HasKeys() || creds.SessionToken == "" || creds.Expired() {
		return aws.Credentials{}, time.Time{}, errCredential
	}
	return creds, creds.Expires, nil
}

func (a *awsAuth) apply(req *http.Request, data []byte, assertion string) error {
	var creds aws.Credentials
	var err error
	if a.webIdentity != nil {
		if assertion == "" {
			return errors.New("missing AWS web identity token")
		}
		creds, err = a.cache.get(req.Context(), assertion, a.exchange)
		if err != nil {
			return err
		}
	} else {
		creds, err = a.credentials.Retrieve(req.Context())
		if err != nil || !creds.HasKeys() || creds.Expired() {
			return errCredential
		}
	}
	digest := sha256.Sum256(data)
	hash := hex.EncodeToString(digest[:])
	req.Header.Set("X-Amz-Content-Sha256", hash)
	return a.signer.SignHTTP(req.Context(), creds, req, hash, "bedrock", a.region, time.Now())
}
