package subjectbinding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/store"
)

// errNoAccount refuses issuance instead of falling back to an operator account.
var errNoAccount = errors.New("the executor has no approved OneDev account")

// Authority is the generated-value store behind subject credentials.
type Authority interface {
	DestroyKVVersion(context.Context, string, int) error
	DestroyGenerated(context.Context, string) error
}

// Controller reconciles declared consumers into one credential per enrolled
// target/executor subject.
type Controller struct {
	store     *store.Store
	issuer    *Issuer
	authority Authority
	// legacyIssuer issued every credential before executors had their own
	// approved accounts. It only identifies those rows, never a new one.
	legacyIssuer string
}

// Store exposes the shared store so sibling executor-credential controllers
// can be composed from one opened connection.
func (c *Controller) Store() *store.Store { return c.store }

func NewController(database *store.Store, issuer *Issuer, authority Authority, legacyIssuer string) *Controller {
	return &Controller{store: database, issuer: issuer, authority: authority, legacyIssuer: legacyIssuer}
}

// Reconcile issues missing credentials, queues exact-generation delivery,
// completes post-readback revocation, and retires credentials without waiting
// for an offline executor to remove its already revoked local copy. One
// binding's failure is reported without holding up the others.
func (c *Controller) Reconcile(ctx context.Context, force bool) error {
	release, err := c.store.AcquireSubjectBindingController()
	if err != nil {
		return err
	}
	defer release()
	desired, err := c.store.DesiredSubjectBindings()
	if err != nil {
		return err
	}
	wanted := map[string]store.SubjectBindingRef{}
	for _, binding := range desired {
		if binding.Binding == contract.BindingSSHInfraAdmin {
			continue
		}
		wanted[bindingKey(binding.TargetID, binding.ExecutorID, binding.Binding)] = binding
	}
	existing, err := c.store.SubjectBindings()
	if err != nil {
		return err
	}
	var failures []error
	failed := func(targetID, executorID, name string, err error) {
		if err != nil {
			failures = append(failures, fmt.Errorf("%s/%s/%s: %w", targetID, executorID, name, err))
		}
	}
	seen := map[string]bool{}
	for _, binding := range existing {
		key := bindingKey(binding.TargetID, binding.ExecutorID, binding.Binding)
		seen[key] = true
		desired, active := wanted[key]
		failed(binding.TargetID, binding.ExecutorID, binding.Binding,
			c.reconcile(ctx, binding, desired.Account, active, force))
	}
	for key, binding := range wanted {
		if seen[key] {
			continue
		}
		created, err := c.issue(ctx, binding)
		if err == nil {
			_, _, err = c.store.QueueSubjectBindingOperation(created, false, force)
		}
		failed(binding.TargetID, binding.ExecutorID, binding.Binding, err)
	}
	return errors.Join(failures...)
}

// reconcile advances one recorded credential towards its declaration and the
// account approved for its executor.
func (c *Controller) reconcile(ctx context.Context, binding store.SubjectBinding,
	account string, active, force bool) error {
	if binding.Issuer == "" && !binding.RevokedAt.Valid {
		var err error
		binding, account, err = c.identifyIssuers(ctx, binding, account, active)
		if err != nil {
			return err
		}
	}
	if !active || account == "" || binding.Phase == "retiring" {
		return c.retire(ctx, binding, force)
	}
	var err error
	switch binding.Phase {
	case "issuing":
		binding, err = c.finishIssue(ctx, binding)
	case "rotating":
		binding, err = c.finishRotation(ctx, binding)
	case "":
	default:
		return fmt.Errorf("subject binding has unknown phase %q", binding.Phase)
	}
	if err != nil {
		return err
	}
	if binding.LiveVersion == binding.AuthorityVersion {
		if binding.PreviousTokenID.Valid {
			if err := c.revokePrevious(ctx, binding); err != nil {
				return err
			}
		}
		if binding.Issuer == account {
			return nil
		}
		// The approved account changed. Its credential replaces the old one,
		// which its own issuer revokes after the executor confirms the switch.
		binding, err = c.beginRotation(ctx, binding, account)
		if err != nil {
			return err
		}
	}
	_, _, err = c.store.QueueSubjectBindingOperation(binding, false, force)
	return err
}

// identifyIssuers records who issued a credential that predates per-executor
// accounts. A working credential must be found at the previous global issuer;
// its executor then keeps that account. Nothing else ever receives it.
func (c *Controller) identifyIssuers(ctx context.Context, binding store.SubjectBinding,
	account string, active bool) (store.SubjectBinding, string, error) {
	held := func(name string, id int64) (bool, error) {
		found, err := c.issuer.Find(ctx, binding.Binding, c.legacyIssuer, name)
		if errors.Is(err, forge.ErrNotFound) {
			return false, nil
		}
		if err == nil && id > 0 && found != id {
			err = fmt.Errorf("%s holds %s as token %d, recorded as %d", c.legacyIssuer, name, found, id)
		}
		return err == nil, err
	}
	retiring := !active || binding.Phase == "retiring"
	found, err := held(binding.TokenName, binding.TokenID)
	if err != nil {
		return binding, "", err
	}
	binding.Issuer = c.legacyIssuer
	if !found && !retiring {
		if binding.Phase != "issuing" {
			return binding, "", fmt.Errorf("token %s was not found at %s; its issuer is unknown",
				binding.TokenName, c.legacyIssuer)
		}
		// The interrupted attempt created nothing. Without an approved account
		// the empty record is retired, which allows a first assignment.
	}
	if binding.PendingTokenName != "" {
		if _, err := held(binding.PendingTokenName, binding.PendingTokenID.Int64); err != nil {
			return binding, "", err
		}
		binding.PendingIssuer = c.legacyIssuer
	}
	if binding.PreviousTokenID.Valid {
		// An interrupted revocation may already have deleted it.
		if _, err := held(tokenName(binding.TargetID, binding.ExecutorID, binding.Binding,
			binding.Sequence-1), binding.PreviousTokenID.Int64); err != nil {
			return binding, "", err
		}
		binding.PreviousIssuer = c.legacyIssuer
	}
	if err := c.store.RecordSubjectBindingIssuers(binding, found && !retiring); err != nil {
		return binding, "", err
	}
	if found && !retiring {
		account = binding.Issuer
	}
	return binding, account, nil
}

// Rotate mints a replacement and queues it. The prior provider identity and
// authority generation remain valid until a later reconciliation observes the
// exact executor readback.
func (c *Controller) Rotate(ctx context.Context, targetID, executorID, name string) error {
	release, err := c.store.AcquireSubjectBindingController()
	if err != nil {
		return err
	}
	defer release()
	binding, err := c.store.SubjectBinding(targetID, executorID, name)
	if err != nil {
		return err
	}
	if binding.RevokedAt.Valid || binding.PreviousTokenID.Valid || binding.Phase == "retiring" {
		return errors.New("subject binding is retiring or already rotating")
	}
	executor, err := c.store.ExecutorByID(targetID, executorID)
	if err != nil {
		return err
	}
	account := executor.OneDevAccount
	if binding.Issuer == "" {
		if binding, account, err = c.identifyIssuers(ctx, binding, account, true); err != nil {
			return err
		}
	}
	if account == "" {
		return errNoAccount
	}
	switch binding.Phase {
	case "":
		binding, err = c.beginRotation(ctx, binding, account)
	case "rotating":
		binding, err = c.finishRotation(ctx, binding)
	default:
		return fmt.Errorf("subject binding is in %s phase", binding.Phase)
	}
	if err != nil {
		return err
	}
	_, _, err = c.store.QueueSubjectBindingOperation(binding, false, true)
	return err
}

func (c *Controller) beginRotation(ctx context.Context, binding store.SubjectBinding,
	account string) (store.SubjectBinding, error) {
	name := tokenName(binding.TargetID, binding.ExecutorID, binding.Binding, binding.Sequence+1)
	// Prove that the issuer works before recording the rotation. A mistaken
	// account then leaves the working credential alone and can be corrected.
	if _, err := c.issuer.Find(ctx, binding.Binding, account, name); err != nil && !errors.Is(err, forge.ErrNotFound) {
		return store.SubjectBinding{}, err
	}
	binding, err := c.store.BeginSubjectBindingRotation(binding.TargetID, binding.ExecutorID, binding.Binding,
		name, account)
	if err != nil {
		return store.SubjectBinding{}, err
	}
	return c.finishRotation(ctx, binding)
}

func (c *Controller) issue(ctx context.Context, desired store.SubjectBindingRef) (store.SubjectBinding, error) {
	if desired.Account == "" {
		return store.SubjectBinding{}, errNoAccount
	}
	path := authorityPath(desired.TargetID, desired.ExecutorID, desired.Binding)
	name := tokenName(desired.TargetID, desired.ExecutorID, desired.Binding, 1)
	if _, err := c.issuer.Find(ctx, desired.Binding, desired.Account, name); err == nil {
		return store.SubjectBinding{}, fmt.Errorf("provider already holds unowned subject token %s", name)
	} else if !errors.Is(err, forge.ErrNotFound) {
		return store.SubjectBinding{}, err
	}
	binding := store.SubjectBinding{TargetID: desired.TargetID, ExecutorID: desired.ExecutorID,
		Binding: desired.Binding, AuthorityPath: path, TokenName: name, Sequence: 1, Phase: "issuing",
		Issuer: desired.Account}
	if err := c.store.CreateSubjectBinding(binding); err != nil {
		current, getErr := c.store.SubjectBinding(desired.TargetID, desired.ExecutorID, desired.Binding)
		if getErr != nil {
			return store.SubjectBinding{}, err
		}
		binding = current
	}
	return c.finishIssue(ctx, binding)
}

func (c *Controller) finishIssue(ctx context.Context, binding store.SubjectBinding) (store.SubjectBinding, error) {
	tokenID, version, err := c.issuer.Ensure(ctx, binding.Binding, binding.Issuer, binding.TokenName,
		binding.AuthorityPath, 0)
	if err != nil {
		return store.SubjectBinding{}, err
	}
	if err := c.store.CompleteSubjectBindingIssue(binding.TargetID, binding.ExecutorID,
		binding.Binding, tokenID, version); err != nil {
		current, getErr := c.store.SubjectBinding(binding.TargetID, binding.ExecutorID, binding.Binding)
		if getErr != nil || current.Phase != "" || current.TokenID != tokenID ||
			current.AuthorityVersion != version {
			return store.SubjectBinding{}, err
		}
	}
	return c.store.SubjectBinding(binding.TargetID, binding.ExecutorID, binding.Binding)
}

func (c *Controller) finishRotation(ctx context.Context, binding store.SubjectBinding) (store.SubjectBinding, error) {
	tokenID, version, err := c.issuer.Ensure(ctx, binding.Binding, binding.PendingIssuer, binding.PendingTokenName,
		binding.AuthorityPath, binding.AuthorityVersion)
	if err != nil {
		return store.SubjectBinding{}, err
	}
	if err := c.store.CompleteSubjectBindingRotation(binding.TargetID, binding.ExecutorID,
		binding.Binding, tokenID, version); err != nil {
		current, getErr := c.store.SubjectBinding(binding.TargetID, binding.ExecutorID, binding.Binding)
		if getErr != nil || current.Phase != "" || current.TokenID != tokenID ||
			current.AuthorityVersion != version {
			return store.SubjectBinding{}, err
		}
	}
	return c.store.SubjectBinding(binding.TargetID, binding.ExecutorID, binding.Binding)
}

func tokenName(targetID, executorID, binding string, sequence int) string {
	sum := sha256.Sum256([]byte(targetID + "\x00" + executorID + "\x00" + binding))
	return fmt.Sprintf("wepwawet-subject-%s-%s-%d", binding, hex.EncodeToString(sum[:8]), sequence)
}

func (c *Controller) revokePrevious(ctx context.Context, binding store.SubjectBinding) error {
	if err := c.issuer.Revoke(ctx, binding.Binding, binding.PreviousIssuer, binding.PreviousTokenID.Int64); err != nil {
		return err
	}
	if err := c.authority.DestroyKVVersion(ctx, binding.AuthorityPath,
		int(binding.PreviousAuthorityVersion.Int64)); err != nil {
		return err
	}
	return c.store.ClearPreviousSubjectBinding(binding.TargetID, binding.ExecutorID, binding.Binding)
}

func (c *Controller) retire(ctx context.Context, binding store.SubjectBinding, force bool) error {
	var err error
	if binding.Phase != "retiring" {
		binding, err = c.store.BeginSubjectBindingRetirement(binding.TargetID,
			binding.ExecutorID, binding.Binding)
		if err != nil {
			return err
		}
	}
	if !binding.RevokedAt.Valid {
		if err := c.revokeAll(ctx, binding); err != nil {
			return err
		}
		if err := c.store.MarkSubjectBindingRevoked(binding.TargetID, binding.ExecutorID, binding.Binding); err != nil {
			return err
		}
		binding.RevokedAt.Valid = true
	}
	active, err := c.store.ActiveSubjectBindingMaterialization(binding.TargetID, binding.ExecutorID, binding.Binding)
	if err != nil {
		return err
	}
	if active {
		return nil
	}
	if err := c.authority.DestroyGenerated(ctx, binding.AuthorityPath); err != nil {
		return err
	}
	if binding.AuthorityVersion == 0 && binding.LiveVersion == 0 {
		if err := c.store.MarkSubjectBindingRemoved(binding.TargetID, binding.ExecutorID,
			binding.Binding); err != nil {
			return err
		}
		return c.store.DeleteSubjectBinding(binding.TargetID, binding.ExecutorID, binding.Binding)
	}
	if binding.RemovedAt.Valid {
		return c.store.DeleteSubjectBinding(binding.TargetID, binding.ExecutorID, binding.Binding)
	}
	_, _, err = c.store.QueueSubjectBindingOperation(binding, true, force)
	return err
}

// revokeAll revokes every generation through the account that issued it. One
// unavailable issuer does not keep another's token alive.
func (c *Controller) revokeAll(ctx context.Context, binding store.SubjectBinding) error {
	var failures []error
	for _, generation := range []struct {
		issuer, name string
		id           int64
	}{
		{binding.Issuer, binding.TokenName, binding.TokenID},
		{binding.PendingIssuer, binding.PendingTokenName, binding.PendingTokenID.Int64},
		{binding.PreviousIssuer, "", binding.PreviousTokenID.Int64},
	} {
		ids := map[int64]bool{}
		if generation.id > 0 {
			ids[generation.id] = true
		}
		if generation.name != "" {
			id, err := c.issuer.Find(ctx, binding.Binding, generation.issuer, generation.name)
			if err == nil {
				ids[id] = true
			} else if !errors.Is(err, forge.ErrNotFound) {
				failures = append(failures, err)
			}
		}
		for id := range ids {
			if err := c.issuer.Revoke(ctx, binding.Binding, generation.issuer, id); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

func authorityPath(targetID, executorID, binding string) string {
	return "wepwawet/subject-bindings/" + targetID + "/" + executorID + "/" + binding
}

func bindingKey(targetID, executorID, binding string) string {
	return targetID + "\x00" + executorID + "\x00" + binding
}
