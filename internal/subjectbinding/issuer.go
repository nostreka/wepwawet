package subjectbinding

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/forge"
)

// ErrValueUnavailable marks providers that return plaintext only in the create
// response. An existing uncommitted provider token can then be revoked and
// replaced, but never guessed or copied into central state.
var ErrValueUnavailable = errors.New("subject credential value is not retrievable")

// Provider is one external credential authority behind a closed binding.
type Provider interface {
	Find(context.Context, string) (int64, error)
	Create(context.Context, string) (int64, string, error)
	Value(context.Context, int64) (string, error)
	Revoke(context.Context, int64) error
}

// CredentialAuthority is the OpenBao seam needed while issuing a credential.
type CredentialAuthority interface {
	EnsureSubjectCredential(context.Context, string, int64, string, int) (int, error)
	GetKVVersion(context.Context, string) (map[string]string, int, error)
}

// Providers opens the credential authority of one binding as one account. It is
// asked per use, so an account whose issuer is broken affects only itself.
type Providers func(ctx context.Context, binding, account string) (Provider, error)

// Issuer routes each closed binding to its account's provider and commits the plaintext
// to OpenBao before central state records the provider identity.
type Issuer struct {
	authority CredentialAuthority
	providers Providers
}

func NewIssuer(authority CredentialAuthority, providers Providers) *Issuer {
	return &Issuer{authority: authority, providers: providers}
}

// Ensure returns an authority generation for one planned provider identity.
// A generation already written after an interrupted attempt wins immediately.
// If a provider cannot return an uncommitted token's value, that orphan is
// revoked before a later reconciliation creates its replacement.
func (i *Issuer) Ensure(ctx context.Context, binding, account, name, path string, fromVersion int) (int64, int, error) {
	provider, err := i.provider(ctx, binding, account)
	if err != nil {
		return 0, 0, err
	}
	if tokenID, version, found, err := i.committed(ctx, path, fromVersion); err != nil {
		return 0, 0, err
	} else if found {
		return tokenID, version, nil
	}

	tokenID, err := provider.Find(ctx, name)
	var value string
	switch {
	case err == nil:
		value, err = provider.Value(ctx, tokenID)
		if errors.Is(err, ErrValueUnavailable) {
			if revokeErr := provider.Revoke(ctx, tokenID); revokeErr != nil {
				return 0, 0, revokeErr
			}
			tokenID = 0
			value = ""
			err = forge.ErrNotFound
		}
	case errors.Is(err, forge.ErrNotFound):
	default:
		return 0, 0, err
	}
	if errors.Is(err, forge.ErrNotFound) {
		tokenID, value, err = provider.Create(ctx, name)
		if err != nil {
			// A failed response may still have created the deterministic identity.
			// A retrievable provider can resume it. Leave no one-time token whose
			// value was lost; the next reconcile then starts cleanly.
			if orphanID, findErr := provider.Find(ctx, name); findErr == nil {
				if orphanValue, valueErr := provider.Value(ctx, orphanID); valueErr == nil {
					tokenID, value, err = orphanID, orphanValue, nil
				} else if errors.Is(valueErr, ErrValueUnavailable) {
					if revokeErr := provider.Revoke(ctx, orphanID); revokeErr != nil {
						return 0, 0, revokeErr
					}
				}
			}
			if err != nil {
				return 0, 0, err
			}
		}
	}
	if err != nil {
		return 0, 0, err
	}
	version, err := i.authority.EnsureSubjectCredential(ctx, path, tokenID, value, fromVersion)
	value = ""
	if err != nil {
		return 0, 0, err
	}
	return tokenID, version, nil
}

func (i *Issuer) Find(ctx context.Context, binding, account, name string) (int64, error) {
	provider, err := i.provider(ctx, binding, account)
	if err != nil {
		return 0, err
	}
	return provider.Find(ctx, name)
}

func (i *Issuer) Revoke(ctx context.Context, binding, account string, tokenID int64) error {
	provider, err := i.provider(ctx, binding, account)
	if err != nil {
		return err
	}
	return provider.Revoke(ctx, tokenID)
}

func (i *Issuer) provider(ctx context.Context, binding, account string) (Provider, error) {
	if account == "" {
		return nil, fmt.Errorf("no account for subject binding %q", binding)
	}
	return i.providers(ctx, binding, account)
}

func (i *Issuer) committed(ctx context.Context, path string, fromVersion int) (int64, int, bool, error) {
	data, version, err := i.authority.GetKVVersion(ctx, path)
	if errors.Is(err, authority.ErrPathNotFound) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	if version <= fromVersion {
		return 0, 0, false, nil
	}
	tokenID, err := strconv.ParseInt(data["token_id"], 10, 64)
	if err != nil || tokenID <= 0 {
		return 0, 0, false, fmt.Errorf("authority: subject credential %s generation %d has invalid token metadata", path, version)
	}
	return tokenID, version, true, nil
}

type oneDevProvider struct {
	client *forge.Client
	owner  string
}

func NewOneDevProvider(client *forge.Client, owner string) Provider {
	return &oneDevProvider{client: client, owner: owner}
}

// ownerID proves that the credential really belongs to the expected account
// before it issues anything, so exchanged issuer credentials are refused.
func (p *oneDevProvider) ownerID(ctx context.Context) (int64, error) {
	id, login, err := p.client.CurrentUser(ctx)
	if err != nil {
		return 0, err
	}
	if login != p.owner {
		return 0, fmt.Errorf("the issuer credential of %q authenticates as %q", p.owner, login)
	}
	return id, nil
}

func (p *oneDevProvider) Find(ctx context.Context, name string) (int64, error) {
	ownerID, err := p.ownerID(ctx)
	if err != nil {
		return 0, err
	}
	return p.client.AccessTokenID(ctx, ownerID, name)
}

func (p *oneDevProvider) Create(ctx context.Context, name string) (int64, string, error) {
	ownerID, err := p.ownerID(ctx)
	if err != nil {
		return 0, "", err
	}
	return p.client.CreateOwnerAccessToken(ctx, ownerID, name)
}

func (p *oneDevProvider) Value(context.Context, int64) (string, error) {
	return "", ErrValueUnavailable
}

func (p *oneDevProvider) Revoke(ctx context.Context, tokenID int64) error {
	if _, err := p.ownerID(ctx); err != nil {
		return err
	}
	return p.client.DeleteAccessToken(ctx, tokenID)
}
