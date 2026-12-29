package credsretriever

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"go.amzn.com/eks/eks-pod-identity-agent/internal/cache/expiring"
	"go.amzn.com/eks/eks-pod-identity-agent/internal/credcache"
	"go.amzn.com/eks/eks-pod-identity-agent/internal/middleware/logger"
	"go.amzn.com/eks/eks-pod-identity-agent/internal/validation"
	"go.amzn.com/eks/eks-pod-identity-agent/pkg/credentials"
)

// tokenValidator performs local JWT validation when available.
type tokenValidator interface {
	ValidateToken(ctx context.Context, req *credentials.EksCredentialsRequest) error
}

type cachedCredentialRetriever struct {
	// cache is where credentials are stored. It refreshes and evicts them, and
	// is keyed by pod UID.
	cache *credcache.Cache
	// internalActiveRequestCache tracks the active ongoing requests. Key in the cache is the service
	// token, values are errors returned from the active requests. When a service token is in the
	// internalActiveRequestCache, but not cache, it means an active request is ongoing,
	// other requests to the same service token should wait for this active request.
	internalActiveRequestCache *expiring.Cache[string, error]
	// delegate classifies errors for IsIrrecoverable. The cache refreshes
	// through its own Opts.Delegate.
	delegate credentials.CredentialRetriever
	// authoritativeDelegate is the credential source that can validate untrusted tokens
	authoritativeDelegate credentials.CredentialRetriever
	// tokenValidator performs local JWT validation when available
	tokenValidator atomic.Value // stores tokenValidator interface
	tvInitInFlight atomic.Bool
	// tokenValidatorOpts configures the validator tryInitTokenValidator builds
	tokenValidatorOpts validation.TokenValidatorOpts
}

// type assertion
var _ credentials.CredentialRetriever = &cachedCredentialRetriever{}

var (
	promLocalValidation = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pod_identity_local_validation",
		Help: "Outcome of local token validation: success, failure, or skipped",
	}, []string{"result"},
	)
)

const (
	defaultActiveRequestRetries  = 9
	defaultActiveRequestWaitTime = 200 * time.Millisecond
)

type CachedCredentialRetrieverOpts struct {
	// Cache is where the retriever stores and serves credentials.
	Cache *credcache.Cache
	// Delegate classifies errors for IsIrrecoverable, as the general delegate
	// did before the cache moved out. The cache refreshes through its own
	// Opts.Delegate.
	Delegate credentials.CredentialRetriever
	// AuthoritativeDelegate fetches credentials on a miss: EKS Auth.
	AuthoritativeDelegate credentials.CredentialRetriever
	TokenValidator        tokenValidator
	// TokenValidatorOpts configures the validator the retriever builds in the
	// background when TokenValidator is nil or failed to initialize.
	TokenValidatorOpts validation.TokenValidatorOpts
}

// NewCachedCredentialRetriever creates a credential retriever that serves and
// stores credentials in opts.Cache, which refreshes them until the association
// is removed and no longer needed.
func NewCachedCredentialRetriever(opts CachedCredentialRetrieverOpts) credentials.CredentialRetriever {
	if opts.Cache == nil || opts.Delegate == nil || opts.AuthoritativeDelegate == nil {
		panic("Cache, Delegate and AuthoritativeDelegate must be non-nil")
	}
	return newCachedCredentialRetriever(opts)
}

func newCachedCredentialRetriever(opts CachedCredentialRetrieverOpts) *cachedCredentialRetriever {
	retriever := &cachedCredentialRetriever{
		cache:                      opts.Cache,
		delegate:                   opts.Delegate,
		authoritativeDelegate:      opts.AuthoritativeDelegate,
		internalActiveRequestCache: expiring.NewLru[string, error](opts.Cache.MaxSize(), 0, 0),
		tokenValidatorOpts:         opts.TokenValidatorOpts,
	}
	if opts.TokenValidator != nil {
		retriever.tokenValidator.Store(opts.TokenValidator)
	}
	return retriever
}

func (r *cachedCredentialRetriever) String() string { return "cached-retriever" }

// IsIrrecoverable delegates error classification to the underlying delegate.
func (r *cachedCredentialRetriever) IsIrrecoverable(err error) (string, bool) {
	return r.delegate.IsIrrecoverable(err)
}

// GetIamCredentials fetches credentials from the cache if available
func (r *cachedCredentialRetriever) GetIamCredentials(ctx context.Context,
	request *credentials.EksCredentialsRequest) (*credentials.EksCredentialsResponse, credentials.ResponseMetadata, error) {
	log := logger.FromContext(ctx)
	if request == nil {
		return nil, nil, fmt.Errorf("request to fetch credentials is empty, this is most likely a bug")
	}

	if request.ServiceAccountToken == "" {
		return nil, nil, fmt.Errorf("service account is empty, cannot fetch credentials without a valid one")
	}

	podUID, err := credentials.GetPodUIDFromToken(request.ServiceAccountToken)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get pod uid from service account token: %w", err)
	}

	// Bind podUID into the logger context so all downstream logs for this
	// request are attributable to a specific pod.
	ctx = logger.ContextWithField(ctx, "podUID", podUID)
	log = logger.FromContext(ctx)

	for i := 0; ; i++ {
		if resp, done := r.tryServingFromCache(ctx, podUID, request); done {
			return resp, nil, nil
		}

		// Add is atomic: only one caller per token claims the request.
		if r.internalActiveRequestCache.Add(request.ServiceAccountToken, nil) == nil {
			defer r.internalActiveRequestCache.Delete(request.ServiceAccountToken)
			// The previous owner may have stored creds before releasing.
			if resp, ok := r.cachedForToken(podUID, request.ServiceAccountToken); ok {
				return resp, nil, nil
			}
			break
		}

		if i >= defaultActiveRequestRetries {
			log.Warnf("Failed to complete active request in %v tries", defaultActiveRequestRetries)
			break
		}
		r.waitForActiveRequest(ctx, i)
	}

	log.WithField("cache-hit", 0).Tracef("Could not find entry in cache, requesting creds from delegate")
	r.cache.RecordMiss()

	// The token is not trusted by the cache, so admit it via the authoritative
	// delegate (EKS Auth).
	cacheEntry, metadata, err := r.callDelegateAndCache(ctx, r.authoritativeDelegate, request)
	if err != nil {
		return nil, nil, err
	}
	return cacheEntry.Credentials, metadata, nil
}

// tryServingFromCache checks the cache for valid credentials matching the request.
// Returns the credentials and true if a cache hit was found, or nil and false otherwise.
func (r *cachedCredentialRetriever) tryServingFromCache(ctx context.Context,
	podUID string, request *credentials.EksCredentialsRequest) (*credentials.EksCredentialsResponse, bool) {
	log := logger.FromContext(ctx)

	val, ok := r.cache.Get(podUID)
	if !ok {
		return nil, false
	}

	if _, withinTtl := r.cache.CredentialsWithinValidTtl(val); !withinTtl {
		log.WithField("podUID", podUID).Info("Identified that entry in cache contains credentials with small ttl or invalid ttl, will be deleted")
		r.cache.Delete(podUID)
		return nil, false
	}

	// If the cached credentials' token matches the incoming requests' token, return the credentials
	if val.Request != nil && val.Request.ServiceAccountToken == request.ServiceAccountToken {
		log.WithField("podUID", podUID).WithField("cache-hit", 1).Tracef("Token match, using cached credentials")
		return val.Credentials, true
	}

	// Otherwise, attempt to validate the token locally
	tv, ok := r.tokenValidator.Load().(tokenValidator)
	if !ok {
		r.tryInitTokenValidator(context.Background())
		promLocalValidation.WithLabelValues("skipped").Inc()
		return nil, false
	}

	// Validate the token
	if err := tv.ValidateToken(ctx, request); err != nil {
		log.WithField("podUID", podUID).Infof("Local token validation failed: %v, falling back to delegate", err)
		promLocalValidation.WithLabelValues("failure").Inc()
		return nil, false
	}

	r.cache.Modify(podUID, func(e *credcache.Entry) {
		e.Request = request
	})
	log.WithField("podUID", podUID).WithField("cache-hit", 1).Infof("Local validation succeeded, using cached credentials")
	promLocalValidation.WithLabelValues("success").Inc()
	return val.Credentials, true
}

// cachedForToken returns cached credentials stored for exactly this token.
func (r *cachedCredentialRetriever) cachedForToken(podUID, token string) (*credentials.EksCredentialsResponse, bool) {
	val, ok := r.cache.Get(podUID)
	if !ok || val.Request == nil || val.Request.ServiceAccountToken != token {
		return nil, false
	}
	if _, withinTtl := r.cache.CredentialsWithinValidTtl(val); !withinTtl {
		return nil, false
	}
	return val.Credentials, true
}

// tryInitTokenValidator kicks off a background token validator initialization
// if no other goroutine is already doing so. Uses an atomic CAS so that
// callers never block — they just skip if init is already in progress.
func (r *cachedCredentialRetriever) tryInitTokenValidator(ctx context.Context) {
	if !r.tvInitInFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer r.tvInitInFlight.Store(false)
		log := logger.FromContext(ctx)
		newTv, err := validation.NewTokenValidator(ctx, r.tokenValidatorOpts)
		if err != nil {
			log.Infof("Token validator init failed: %v", err)
			return
		}
		r.tokenValidator.Store(newTv)
	}()
}

// waitForActiveRequest waits once for another caller's in-flight request for
// the same token.
func (r *cachedCredentialRetriever) waitForActiveRequest(ctx context.Context, attempt int) {
	if attempt > 0 {
		logger.FromContext(ctx).Infof("Waiting for active request with %v tries", attempt)
	}
	time.Sleep(defaultActiveRequestWaitTime)
}

func (r *cachedCredentialRetriever) callDelegateAndCache(ctx context.Context,
	delegate credentials.CredentialRetriever,
	request *credentials.EksCredentialsRequest) (*credcache.Entry, credentials.ResponseMetadata, error) {
	podUID, err := credentials.GetPodUIDFromToken(request.ServiceAccountToken)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get pod uid from service account token: %w", err)
	}

	newCacheEntry, err := r.fetchCredentialsFromDelegate(ctx, delegate, request)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch credentials from delegate for pod %s: %w", podUID, err)
	}

	if newCacheEntry.Credentials == nil {
		return nil, nil, fmt.Errorf("delegate returned nil credentials")
	}

	// Store credentials in cache if they are valid. It might be that
	// the credentials might have been either removed or inserted by another
	// thread, but it won't matter, we'll just upsert as the cache is thread safe.
	// A pod deleted since is still served what EKS Auth just vended, uncached.
	if err := r.cache.Store(ctx, podUID, newCacheEntry); err != nil {
		if !errors.Is(err, credcache.ErrForgotten) {
			return nil, nil, err
		}
		logger.FromContext(ctx).Infof("Pod %s was deleted, so its credentials aren't cached", podUID)
	}
	return newCacheEntry, newCacheEntry.Metadata, nil
}

func (r *cachedCredentialRetriever) fetchCredentialsFromDelegate(ctx context.Context,
	delegate credentials.CredentialRetriever,
	request *credentials.EksCredentialsRequest) (*credcache.Entry, error) {
	iamCredentials, metadata, err := delegate.GetIamCredentials(ctx, request)
	if err != nil {
		return nil, err
	}
	requestLogCtx := logger.ContextWithField(logger.CloneToNewIfPresent(ctx, context.Background()),
		"association-id", metadata.AssociationId())
	if podUID, uidErr := credentials.GetPodUIDFromToken(request.ServiceAccountToken); uidErr == nil {
		requestLogCtx = logger.ContextWithField(requestLogCtx, "podUID", podUID)
	}
	return &credcache.Entry{
		Request:     request,
		LogCtx:      requestLogCtx,
		Credentials: iamCredentials,
		Metadata:    metadata,
	}, nil
}
