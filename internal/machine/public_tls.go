package machine

import (
	"encoding/json"
	"errors"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// The queued payload alone defines recovery scope. A reported host, IP or
// withdrawal can never expand the instruction's route authority.
func publicTLSResult(op store.Operation, request resultRequest, executorID string) ([]string, *target.PublicTLSReceipt, error) {
	if op.Type != target.OpActivate && op.Type != target.OpHostRouteActivate {
		return nil, nil, nil
	}
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(op.Step.Payload), &bundle); err != nil {
		return nil, nil, err
	}
	hosts := target.PublicRouteHosts(bundle)
	var reported target.ActivationResult
	if err := json.Unmarshal([]byte(request.Result), &reported); err != nil {
		return nil, nil, err
	}
	receipt := reported.PublicTLS
	if receipt == nil {
		return hosts, nil, nil
	}
	if executorID != "" || len(hosts) == 0 || receipt.Deadline.IsZero() {
		return nil, nil, errors.New("public TLS receipt is outside this activation")
	}
	switch receipt.Outcome {
	case "", store.StatusSucceeded:
		if request.Status != store.StatusSucceeded {
			return nil, nil, errors.New("public TLS outcome does not match result status")
		}
	case store.StatusFailed:
		if request.Status != store.StatusFailed {
			return nil, nil, errors.New("public TLS outcome does not match result status")
		}
	default:
		return nil, nil, errors.New("invalid public TLS outcome")
	}
	return hosts, receipt, nil
}
