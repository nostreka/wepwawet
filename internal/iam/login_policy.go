package iam

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"time"
)

const (
	loginPolicyPath  = "/admin/v1/policies/login"
	restrictionsPath = "/admin/v1/restrictions"
)

// ReconcileLoginPolicy makes the declared fields of the instance login policy
// match. A matching policy is not written. Otherwise the write is the policy
// exactly as read with only those fields changed, so no other setting is
// reset, and the readback must show that same policy.
func (c *Client) ReconcileLoginPolicy(declared map[string]any) error {
	current, err := c.loginPolicy()
	if err != nil {
		return err
	}
	want := maps.Clone(current)
	maps.Copy(want, declared)
	dropFalse(want)
	if reflect.DeepEqual(current, want) {
		return nil
	}
	body, err := json.Marshal(want)
	if err != nil {
		return err
	}
	status, _, err := c.do(http.MethodPut, loginPolicyPath, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("update login policy: HTTP %d", status)
	}
	return readback("login policy", func() (bool, error) {
		got, err := c.loginPolicy()
		return reflect.DeepEqual(got, want), err
	})
}

// ReconcilePublicOrgRegistration opens or closes the public form that creates
// an organization and makes the visitor its owner. ZITADEL keeps it apart from
// the login policy, among the instance restrictions; the write names only this
// one, so the allowed languages stay as they are.
func (c *Client) ReconcilePublicOrgRegistration(allowed bool) error {
	matches := func() (bool, error) {
		status, resp, err := c.do(http.MethodGet, restrictionsPath, nil)
		if err != nil {
			return false, err
		}
		if status != http.StatusOK {
			return false, fmt.Errorf("read instance restrictions: HTTP %d", status)
		}
		var out struct {
			Disallowed bool `json:"disallowPublicOrgRegistration"`
		}
		if err := json.Unmarshal(resp, &out); err != nil {
			return false, err
		}
		return out.Disallowed == !allowed, nil
	}
	if ok, err := matches(); err != nil || ok {
		return err
	}
	body, err := json.Marshal(map[string]bool{"disallowPublicOrgRegistration": !allowed})
	if err != nil {
		return err
	}
	status, _, err := c.do(http.MethodPut, restrictionsPath, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("update instance restrictions: HTTP %d", status)
	}
	return readback("instance restrictions", matches)
}

// readback repeats a check for a few seconds; the read model can trail the
// write by a moment.
func readback(what string, matches func() (bool, error)) error {
	for attempt := 0; ; attempt++ {
		ok, err := matches()
		if err != nil || ok {
			return err
		}
		if attempt == 4 {
			return fmt.Errorf("%s readback differs from the written settings", what)
		}
		time.Sleep(time.Second)
	}
}

// dropFalse removes false fields: the API may omit them or spell them out, and
// both mean the same.
func dropFalse(policy map[string]any) {
	maps.DeleteFunc(policy, func(_ string, value any) bool { return value == false })
}

// loginPolicy reads the instance login policy as the API returns it, without
// its change details.
func (c *Client) loginPolicy() (map[string]any, error) {
	status, resp, err := c.do(http.MethodGet, loginPolicyPath, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("read login policy: HTTP %d", status)
	}
	var out struct {
		Policy map[string]any `json:"policy"`
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		return nil, err
	}
	if out.Policy == nil {
		return nil, fmt.Errorf("read login policy: empty")
	}
	delete(out.Policy, "details")
	dropFalse(out.Policy)
	return out.Policy, nil
}
