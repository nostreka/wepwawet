// Package sshbinding reconciles typed SSH declarations into
// executor-local certificate work. It owns no private key or certificate body.
package sshbinding

import (
	"context"
	"errors"

	"github.com/nostreka/wepwawet/internal/store"
)

type Controller struct{ store *store.Store }

func NewController(database *store.Store) *Controller { return &Controller{store: database} }

func (c *Controller) Reconcile(_ context.Context, force bool) error {
	desired, err := c.store.DesiredSSHSubjectBindings()
	if err != nil {
		return err
	}
	existing, err := c.store.SSHSubjectBindings()
	if err != nil {
		return err
	}
	wanted := make(map[string]store.SubjectBindingRef, len(desired))
	for _, binding := range desired {
		wanted[binding.TargetID+"\x00"+binding.ExecutorID+"\x00"+binding.Binding] = binding
	}
	policy, policyErr := c.store.SSHPolicyCatalog()
	if len(wanted) > 0 && policyErr != nil {
		return policyErr
	}
	digest := ""
	if policyErr == nil {
		digest = policy.ContentDigest
	}
	seen := map[string]bool{}
	for _, binding := range existing {
		key := binding.TargetID + "\x00" + binding.ExecutorID + "\x00" + binding.Binding
		seen[key] = true
		if _, ok := wanted[key]; !ok {
			if binding.Phase == "removed" {
				continue
			}
			if binding.Phase != "retiring" {
				binding, err = c.store.BeginSSHSubjectBindingRetirement(binding.TargetID, binding.ExecutorID, binding.Binding)
				if err != nil {
					return err
				}
			}
			_, _, err = c.store.QueueSSHCredentialOperation(binding, true, force)
			if err != nil && !errors.Is(err, store.ErrConflict) {
				return err
			}
			continue
		}
		binding, err = c.store.EnsureSSHSubjectBinding(binding.TargetID, binding.ExecutorID, binding.Binding, wanted[key].Owner, digest)
		if err != nil {
			return err
		}
		if binding.Phase == "desired" {
			if _, _, err := c.store.QueueSSHCredentialOperation(binding, false, force); err != nil {
				return err
			}
		}
	}
	for key, desired := range wanted {
		if seen[key] {
			continue
		}
		binding, err := c.store.EnsureSSHSubjectBinding(desired.TargetID, desired.ExecutorID, desired.Binding, desired.Owner, digest)
		if err != nil {
			return err
		}
		if _, _, err := c.store.QueueSSHCredentialOperation(binding, false, force); err != nil {
			return err
		}
	}
	return nil
}
