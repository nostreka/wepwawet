package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"golang.org/x/crypto/ssh"
)

type OneDevAdapter struct {
	Version   func(context.Context) (string, error)
	Dial      func(context.Context, string) (net.Conn, error)
	Store     *store.Store
	Authority *authority.Client
	Operator  *forge.Client
	Now       func() time.Time
}

func (a OneDevAdapter) Inspect(ctx context.Context, resource Resource) (Snapshot, error) {
	snapshot := Snapshot{Owned: map[string]string{}, Observed: map[string]string{},
		Immutable: map[string]string{"endpoint": resource.Endpoint}}
	fingerprint, err := a.hostKey(ctx, resource.Endpoint+":22")
	if err != nil {
		snapshot.Prerequisites = []string{"OneDev SSH endpoint must answer: " + err.Error()}
		return snapshot, nil
	}
	snapshot.ProviderIdentity = fingerprint
	version, err := a.Version(ctx)
	if err != nil {
		snapshot.Prerequisites = []string{"OneDev API must answer: " + err.Error()}
		return snapshot, nil
	}
	snapshot.Observed["version"] = version
	if a.Store == nil || a.Operator == nil {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"OneDev worker operator and platform store must be configured")
		return snapshot, nil
	}
	executors, err := a.Operator.JobExecutors(ctx)
	if err != nil {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"OneDev worker operator must read global job executors: "+err.Error())
		return snapshot, nil
	}
	for _, name := range sortedOneDevExecutorNames(resource.Executors) {
		executor, found, err := oneDevDockerExecutor(executors, name)
		if err != nil {
			snapshot.Prerequisites = append(snapshot.Prerequisites, err.Error())
			continue
		}
		if !found {
			// Apply creates it from the linux executor; its owned fields read absent.
			if _, template, err := oneDevDockerExecutor(executors, oneDevExecutorTemplate); err != nil || !template {
				snapshot.Prerequisites = append(snapshot.Prerequisites, "OneDev must have one global RemoteDockerExecutor named "+
					oneDevExecutorTemplate+" to create executor "+name+" from")
			}
			continue
		}
		field := "executor/" + name + "/"
		enabled, specified := executor["enabled"].(bool)
		if !specified {
			enabled = true
		}
		snapshot.Owned[field+"enabled"] = yesNo(enabled)
		if resource.State == StateActive {
			if agents, ok := oneDevExecutorAgents(executor); ok {
				snapshot.Owned[field+"agents"] = strings.Join(agents, ",")
			}
			if concurrency, ok := oneDevExecutorConcurrency(executor); ok {
				snapshot.Owned[field+"concurrency"] = strconv.Itoa(concurrency)
			}
			if runOptions, ok := executor["runOptions"].(string); ok {
				snapshot.Owned[field+"run_options"] = runOptions
			}
			if jobMatch, ok := executor["jobMatch"].(string); ok {
				snapshot.Owned[field+"job_match"] = jobMatch
			}
		}
	}
	if len(snapshot.Prerequisites) != 0 {
		return snapshot, nil
	}
	credentials, err := a.Store.OneDevWorkerCredentials()
	if err != nil {
		return Snapshot{}, err
	}
	byTarget := make(map[string]store.OneDevWorkerCredential, len(credentials))
	for _, credential := range credentials {
		byTarget[credential.TargetID] = credential
		if _, desired := resource.Workers[credential.WorkerName]; !desired || resource.State == StateRetired {
			snapshot.Owned["retire_worker/"+credential.WorkerName] = strconv.FormatInt(credential.ForgeTokenID, 10)
			_, revision, err := a.Store.OneDevWorkerDesired(credential.TargetID)
			if err != nil {
				return Snapshot{}, err
			}
			snapshot.Observed["worker/"+credential.WorkerName+"/retirement"] =
				"pending; Pause, then Remove at " + a.Operator.BaseURL + "/~administration/agents/" + url.PathEscape(credential.WorkerName) +
					" when apply requests each action; retry wepwawet platform apply --revision " + revision
			if resource.State == StateActive && executorSelects(resource.Executors, credential.WorkerName) {
				snapshot.Prerequisites = append(snapshot.Prerequisites, "retiring worker "+credential.WorkerName+" must be omitted from every executor's agents")
			}
		}
	}
	if resource.State == StateRetired {
		return snapshot, nil
	}
	for _, name := range sortedOneDevWorkerNames(resource.Workers) {
		worker := resource.Workers[name]
		if _, err := a.Store.OneDevWorkerRetirementOf(worker.Target); err == nil {
			snapshot.Prerequisites = append(snapshot.Prerequisites, "OneDev worker "+name+" has a durable retirement intent; use a new logical worker identity")
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			return Snapshot{}, err
		}
		targetState, targetErr := a.Store.TargetByID(worker.Target)
		if targetErr != nil {
			snapshot.Observed["worker/"+name+"/runtime"] = "unavailable"
			continue
		}
		if !a.workerTargetFresh(targetState) {
			if resource.IntermittentTargets[worker.Target] && targetState.EnrolledAt.Valid {
				deferOfflineWorker(&snapshot, name, worker, targetState, byTarget[worker.Target])
				continue
			}
			snapshot.Observed["worker/"+name+"/runtime"] = "unavailable"
			continue
		}
		facts := targetState.ProviderFacts.OneDevWorker
		snapshot.Observed["worker/"+name+"/runtime"] = yesNo(facts.Ready)
		credential, found := byTarget[worker.Target]
		if !found || credential.ForgeTokenID == 0 {
			snapshot.Observed["worker/"+name+"/agent"] = "unregistered"
			continue
		}
		agent, present, err := a.Operator.AgentForToken(ctx, credential.ForgeTokenID)
		if err != nil {
			return Snapshot{}, err
		}
		if !present {
			snapshot.Observed["worker/"+name+"/agent"] = "offline"
			continue
		}
		if agent.Name != name {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				fmt.Sprintf("OneDev token %d is bound to agent %s, want %s",
					credential.ForgeTokenID, agent.Name, name))
			continue
		}
		// A registered agent can be reconnecting while its engine is current.
		if agent.Online {
			snapshot.Observed["worker/"+name+"/agent"] = "online"
		} else {
			snapshot.Observed["worker/"+name+"/agent"] = "offline"
		}
		if facts.Ready && oneDevWorkerFactsFingerprint(worker.Target, facts) == oneDevWorkerFingerprint(worker) &&
			credential.State == store.OneDevWorkerActive {
			snapshot.Owned["worker/"+name] = oneDevWorkerFingerprint(worker)
		}
	}
	return snapshot, nil
}

// deferOfflineWorker reads a worker on an offline intermittent host from the
// runtime its target last reported. A worker last seen at the declared runtime
// with an active credential remains converged; any other difference waits for
// the host instead of queuing a target operation nobody can run.
func deferOfflineWorker(snapshot *Snapshot, name string, worker OneDevWorker, targetState store.Target,
	credential store.OneDevWorkerCredential) {
	field := "worker/" + name
	snapshot.Observed[field+"/runtime"] = "offline"
	reported := ""
	if facts := targetState.ProviderFacts.OneDevWorker; facts.Ready {
		reported = oneDevWorkerFactsFingerprint(worker.Target, facts)
	}
	desired := oneDevWorkerFingerprint(worker)
	if reported == desired && credential.State == store.OneDevWorkerActive {
		snapshot.Owned[field] = desired
		return
	}
	snapshot.DeferredOwned = append(snapshot.DeferredOwned, field)
	if reported != desired {
		snapshot.Owned[field] = reported
	}
}

func (a OneDevAdapter) hostKey(ctx context.Context, address string) (string, error) {
	dial := a.Dial
	if dial == nil {
		dialer := net.Dialer{Timeout: 10 * time.Second}
		dial = func(ctx context.Context, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", address)
		}
	}
	connection, err := dial(ctx, address)
	if err != nil {
		return "", err
	}
	defer connection.Close()
	var key ssh.PublicKey
	config := &ssh.ClientConfig{
		User: "git",
		HostKeyCallback: func(_ string, _ net.Addr, observed ssh.PublicKey) error {
			key = observed
			return nil
		},
		Timeout: 10 * time.Second,
	}
	_, _, _, handshakeErr := ssh.NewClientConn(connection, address, config)
	if key == nil {
		return "", fmt.Errorf("read OneDev SSH host key: %w", handshakeErr)
	}
	return ssh.FingerprintSHA256(key), nil
}

func (a OneDevAdapter) Apply(ctx context.Context, resource Resource, changes []Change) error {
	if a.Store == nil || a.Authority == nil || a.Operator == nil {
		return errors.New("OneDev worker operator, authority and platform store must be configured")
	}
	workerChanges := map[string]bool{}
	retiringWorkers := map[string]bool{}
	executorChange := false
	for _, change := range changes {
		if change.Class != "owned" {
			continue
		}
		if strings.HasPrefix(change.Field, "worker/") {
			workerChanges[strings.TrimPrefix(change.Field, "worker/")] = true
		} else if strings.HasPrefix(change.Field, "retire_worker/") {
			retiringWorkers[strings.TrimPrefix(change.Field, "retire_worker/")] = true
		} else if strings.HasPrefix(change.Field, "executor/") {
			executorChange = true
		} else {
			return fmt.Errorf("OneDev adapter cannot correct unsupported field %s", change.Field)
		}
	}
	for _, name := range sortedChangeNames(workerChanges) {
		if !workerChanges[name] {
			continue
		}
		worker, desired := resource.Workers[name]
		if resource.State != StateActive || !desired {
			return fmt.Errorf("OneDev worker %s removal is not supported by the server API", name)
		}
		if err := a.reconcileWorker(ctx, name, worker); err != nil {
			return err
		}
	}
	// Bring a declared successor online and select it before the old worker's
	// human handoff. An executor losing its final agent keeps that selection
	// until the retirement completes, then is disabled.
	emptied := resource.State == StateRetired
	for _, executor := range resource.Executors {
		emptied = emptied || len(executor.Agents) == 0
	}
	if executorChange && resource.State == StateActive {
		if err := a.reconcileExecutors(ctx, resource, false, retiringWorkers); err != nil {
			return err
		}
	}
	for _, name := range sortedChangeNames(retiringWorkers) {
		if err := a.retireWorker(ctx, resource, name); err != nil {
			return err
		}
	}
	if executorChange && emptied {
		if err := a.reconcileExecutors(ctx, resource, true, nil); err != nil {
			return err
		}
	}
	return nil
}

func (a OneDevAdapter) reconcileWorker(ctx context.Context, name string, worker OneDevWorker) error {
	if _, err := a.Store.OneDevWorkerRetirementOf(worker.Target); err == nil {
		return store.ErrOneDevWorkerRetired
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	credential, err := a.Store.OneDevWorkerCredentialOf(worker.Target)
	if errors.Is(err, store.ErrNotFound) {
		tokens, listErr := a.Operator.AgentTokens(ctx)
		if listErr != nil {
			return fmt.Errorf("read OneDev agent token boundary for %s: %w", name, listErr)
		}
		secretID := "onedev-worker-" + name
		if err := a.Store.BeginOneDevWorkerCredential(worker.Target, name, secretID,
			oneDevTokenFloor(tokens)); err != nil {
			return err
		}
		credential, err = a.Store.OneDevWorkerCredentialOf(worker.Target)
	}
	if err != nil {
		return err
	}
	if credential.WorkerName != name {
		return fmt.Errorf("target %s is already registered as OneDev worker %s", worker.Target, credential.WorkerName)
	}
	// Readiness and connection failures do not authorize destroying a runtime.
	// Every path that replaces a registered worker must first stop scheduling
	// and prove the same drain as retirement, including an offline reconnect.
	if credential.ForgeTokenID != 0 {
		agent, present, err := a.Operator.AgentForToken(ctx, credential.ForgeTokenID)
		if err != nil {
			return err
		}
		if present {
			if agent.Name != name || agent.ID <= 0 {
				return errors.New("worker token belongs to a different OneDev worker")
			}
			state, err := a.Store.TargetByID(worker.Target)
			if err != nil {
				return err
			}
			if credential.AuthorityVersion > 0 && a.workerTargetFresh(state) &&
				state.ProviderFacts.OneDevWorker.Ready &&
				oneDevWorkerFactsFingerprint(worker.Target, state.ProviderFacts.OneDevWorker) == oneDevWorkerFingerprint(worker) {
				if credential.State == store.OneDevWorkerActive {
					return nil
				}
				// Only an online agent confirms an interrupted installation.
				if agent.Online {
					return a.Store.ActivateOneDevWorkerCredential(worker.Target)
				}
			}
			// The replacement controller has already proved the old VM absent.
			// Its offline registration is retained for the new, empty machine.
			replacing := false
			if !agent.Online {
				replacement, err := a.Store.HostReplacementOf("host/" + worker.Target)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return err
				}
				replacing = err == nil && replacement.Phase == store.HostReplacementRecreating
				if replacing {
					started, err := a.Store.OneDevWorkerProvisioningStarted(worker.Target)
					if err != nil {
						return err
					}
					replacing = !started
				}
			}
			if !replacing {
				if err := a.requireWorkerDrained(ctx, name, agent, "retry the same accepted wepwawet platform apply revision"); err != nil {
					return err
				}
			}
		}
	}
	if credential.ForgeTokenID == 0 {
		tokenID, err := a.resumeOneDevTokenCreate(ctx, credential)
		if err != nil {
			return err
		}
		if err := a.Store.RecordOneDevWorkerToken(worker.Target, tokenID); err != nil {
			return err
		}
		credential.ForgeTokenID = tokenID
		credential.State = store.OneDevWorkerProvisioning
	}
	if credential.AuthorityVersion == 0 {
		value, err := a.Operator.AgentTokenValue(ctx, credential.ForgeTokenID)
		if err != nil {
			return fmt.Errorf("read OneDev agent token %d: %w", credential.ForgeTokenID, err)
		}
		generation, err := a.Authority.Adopt(ctx, authority.GlobalSecretPath(credential.SecretID), value)
		if err != nil {
			return fmt.Errorf("store OneDev worker %s token in authority: %w", name, err)
		}
		if err := a.Store.RecordOneDevWorkerGeneration(worker.Target, generation.Version); err != nil {
			return err
		}
		credential.AuthorityVersion = generation.Version
	}
	if err := a.Store.RecordPlatformSecret(credential.SecretID, credential.AuthorityVersion); err != nil {
		return err
	}
	body := target.OneDevWorkerStep{
		Name: name, ServerURL: target.OneDevWorkerServerURL(), Secret: credential.SecretID,
		Version: credential.AuthorityVersion, AgentImage: worker.AgentImage,
		EngineImage: worker.EngineImage, CacheMaxAge: worker.CacheMaxAge,
		CacheHighWaterBytes: worker.CacheHighWaterBytes,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	operation, err := a.Store.QueueOperationPayload(worker.Target, target.OpOneDevWorkerReconcile, string(payload))
	if err != nil {
		return fmt.Errorf("queue OneDev worker %s reconciliation: %w", name, err)
	}
	if err := a.waitForWorkerOperation(ctx, operation.ID); err != nil {
		return err
	}
	if err := a.waitForWorker(ctx, name, worker, credential.ForgeTokenID); err != nil {
		return err
	}
	return a.Store.ActivateOneDevWorkerCredential(worker.Target)
}

// RequireWorkerOffline proves the disposable machine has released its durable
// OneDev registration before replacement continues. The successor reuses the
// same token and authority generation under the same logical worker identity.
func (a OneDevAdapter) RequireWorkerOffline(ctx context.Context, targetID string) error {
	if a.Store == nil || a.Operator == nil {
		return errors.New("OneDev worker operator and platform store must be configured")
	}
	credential, err := a.Store.OneDevWorkerCredentialOf(targetID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if credential.ForgeTokenID != 0 {
		agent, present, err := a.Operator.AgentForToken(ctx, credential.ForgeTokenID)
		if err != nil {
			return fmt.Errorf("read OneDev worker %s before replacement: %w", credential.WorkerName, err)
		}
		if present {
			if agent.Online {
				return fmt.Errorf("OneDev worker %s is still online", credential.WorkerName)
			}
			return nil
		}
		// A deleted token also reads as agentless, so prove it from the list.
		exists, err := a.Operator.HasAgentToken(ctx, credential.ForgeTokenID)
		if err != nil {
			return fmt.Errorf("read OneDev worker %s token before replacement: %w", credential.WorkerName, err)
		}
		if !exists {
			// Remove revokes the token before generated-secret cleanup finishes.
			// A checkpoint must prove both recorded ID and worker name absent.
			retirement, err := a.Store.OneDevWorkerRetirementOf(targetID)
			if err == nil {
				_, present, _, err := a.retiringWorkerAgent(ctx, credential, retirement)
				if err != nil {
					return fmt.Errorf("read retiring OneDev worker %s before replacement: %w", credential.WorkerName, err)
				}
				if !present {
					return nil
				}
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			return fmt.Errorf("OneDev worker %s token %d is missing; explicit credential rotation is required",
				credential.WorkerName, credential.ForgeTokenID)
		}
	}
	return nil
}

func (a OneDevAdapter) resumeOneDevTokenCreate(ctx context.Context,
	credential store.OneDevWorkerCredential) (int64, error) {
	candidates, err := a.unboundTokensAfter(ctx, credential.TokenFloorID)
	if err != nil {
		return 0, err
	}
	switch len(candidates) {
	case 0:
		tokenID, err := a.Operator.CreateAgentToken(ctx)
		if err != nil {
			return 0, fmt.Errorf("create OneDev agent token for %s: %w", credential.WorkerName, err)
		}
		return tokenID, nil
	default:
		return 0, fmt.Errorf("OneDev worker %s token creation may have been interrupted: unbound token IDs %v exist after boundary %d; revoke the interrupted token before retrying",
			credential.WorkerName, candidates, credential.TokenFloorID)
	}
}

func (a OneDevAdapter) unboundTokensAfter(ctx context.Context, floor int64) ([]int64, error) {
	tokens, err := a.Operator.AgentTokens(ctx)
	if err != nil {
		return nil, err
	}
	var candidates []int64
	for _, token := range tokens {
		if token.ID <= floor {
			continue
		}
		_, present, err := a.Operator.AgentForToken(ctx, token.ID)
		if err != nil {
			return nil, err
		}
		if !present {
			candidates = append(candidates, token.ID)
		}
	}
	return candidates, nil
}

func oneDevTokenFloor(tokens []forge.AgentToken) int64 {
	var floor int64
	for _, token := range tokens {
		if token.ID > floor {
			floor = token.ID
		}
	}
	return floor
}

func (a OneDevAdapter) waitForWorkerOperation(ctx context.Context, operationID string) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		operation, err := a.Store.OperationByID(operationID)
		if err != nil {
			return err
		}
		switch operation.Status {
		case store.StatusSucceeded:
			return nil
		case store.StatusFailed:
			return fmt.Errorf("OneDev worker operation %s failed: %s", operationID, operation.Step.Result)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for OneDev worker operation %s: %w", operationID, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (a OneDevAdapter) waitForWorker(ctx context.Context, name string, worker OneDevWorker, tokenID int64) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		targetState, err := a.Store.TargetByID(worker.Target)
		if err != nil {
			return err
		}
		agent, present, err := a.Operator.AgentForToken(ctx, tokenID)
		if err != nil {
			return err
		}
		if targetState.ProviderFacts.OneDevWorker.Ready &&
			oneDevWorkerFactsFingerprint(worker.Target, targetState.ProviderFacts.OneDevWorker) == oneDevWorkerFingerprint(worker) &&
			present && agent.Online && agent.Name == name {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for OneDev worker %s readback: %w", name, ctx.Err())
		case <-ticker.C:
		}
	}
}

// A matching engine can stay in place during a reconnect, but it cannot
// take over a retiring worker's queue until its agent is available.
func (a OneDevAdapter) requireExecutorSuccessor(ctx context.Context, executor string, agents []string) error {
	for _, name := range agents {
		credential, err := a.Store.OneDevWorkerCredentialOf(name)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if credential.ForgeTokenID == 0 {
			continue
		}
		agent, present, err := a.Operator.AgentForToken(ctx, credential.ForgeTokenID)
		if err != nil {
			return err
		}
		if present && agent.ID > 0 && agent.Name == name && agent.Online && !agent.Paused {
			return nil
		}
	}
	return fmt.Errorf("OneDev executor %s needs an online, unpaused agent among %v before worker retirement; retry platform apply", executor, agents)
}

// reconcileExecutors writes the declared executors in one settings update and
// leaves every other executor untouched. Unless emptied is set, an active
// executor whose selection is empty keeps its current agents.
func (a OneDevAdapter) reconcileExecutors(ctx context.Context, resource Resource, emptied bool, retiring map[string]bool) error {
	executors, err := a.Operator.JobExecutors(ctx)
	if err != nil {
		return err
	}
	written := 0
	for _, name := range sortedOneDevExecutorNames(resource.Executors) {
		declared := resource.Executors[name]
		if !emptied && resource.State == StateActive && len(declared.Agents) == 0 {
			continue
		}
		executor, found, err := oneDevDockerExecutor(executors, name)
		if err != nil {
			return err
		}
		if found && len(retiring) != 0 && len(declared.Agents) != 0 {
			current, parsed := oneDevExecutorAgents(executor)
			if !parsed || slices.ContainsFunc(current, func(agent string) bool { return retiring[agent] }) {
				if err := a.requireExecutorSuccessor(ctx, name, declared.Agents); err != nil {
					return err
				}
			}
		}
		if !found {
			if executors, executor, err = cloneOneDevExecutor(executors, name); err != nil {
				return err
			}
		}
		executor["agentQuery"] = oneDevAgentQuery(declared.Agents)
		executor["enabled"] = resource.State != StateRetired && len(declared.Agents) > 0
		executor["concurrency"] = declared.Concurrency
		executor["runOptions"] = declared.RunOptions
		if len(declared.Projects) > 0 {
			executor["jobMatch"] = oneDevJobMatch(declared.Projects)
		}
		written++
	}
	if written == 0 {
		return nil
	}
	return a.Operator.SetJobExecutors(ctx, executors)
}

// oneDevExecutorTemplate is the global executor a missing declared executor is
// copied from, so it inherits that executor's container and job settings.
const oneDevExecutorTemplate = "linux"

// cloneOneDevExecutor inserts a copy of the template executor, renamed, right
// after it; every other executor keeps its settings and position.
func cloneOneDevExecutor(executors []map[string]any, name string) ([]map[string]any, map[string]any, error) {
	for index, executor := range executors {
		if executor["name"] != oneDevExecutorTemplate || executor["@type"] != "RemoteDockerExecutor" {
			continue
		}
		raw, err := json.Marshal(executor)
		if err != nil {
			return nil, nil, err
		}
		var clone map[string]any
		if err := json.Unmarshal(raw, &clone); err != nil {
			return nil, nil, err
		}
		clone["name"] = name
		return slices.Insert(executors, index+1, clone), clone, nil
	}
	return nil, nil, fmt.Errorf("OneDev has no global RemoteDockerExecutor named %s to create executor %s from",
		oneDevExecutorTemplate, name)
}

func executorSelects(executors map[string]OneDevExecutor, agent string) bool {
	for _, executor := range executors {
		if containsString(executor.Agents, agent) {
			return true
		}
	}
	return false
}

func sortedOneDevExecutorNames(executors map[string]OneDevExecutor) []string {
	names := make([]string, 0, len(executors))
	for name := range executors {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (a OneDevAdapter) workerTargetFresh(targetState store.Target) bool {
	if !targetState.LastSeenAt.Valid {
		return false
	}
	seen, err := time.Parse(time.RFC3339Nano, targetState.LastSeenAt.String)
	current := time.Now
	if a.Now != nil {
		current = a.Now
	}
	return err == nil && current().Sub(seen) < 5*time.Minute
}

// oneDevDockerExecutor finds the named global executor. A same-named executor
// of another type is never managed or shadowed by a copy.
func oneDevDockerExecutor(executors []map[string]any, name string) (map[string]any, bool, error) {
	for _, executor := range executors {
		if executor["name"] != name {
			continue
		}
		if executor["@type"] != "RemoteDockerExecutor" {
			return nil, false, fmt.Errorf("OneDev executor %s must be a RemoteDockerExecutor", name)
		}
		return executor, true, nil
	}
	return nil, false, nil
}

var oneDevAgentClause = regexp.MustCompile(`"Name"\s+is\s+"([a-z0-9-]+)"`)

func oneDevExecutorAgents(executor map[string]any) ([]string, bool) {
	query, ok := executor["agentQuery"].(string)
	if !ok || query == "" {
		return nil, false
	}
	matches := oneDevAgentClause.FindAllStringSubmatch(query, -1)
	if len(matches) == 0 {
		return nil, false
	}
	remainder := oneDevAgentClause.ReplaceAllString(query, "")
	remainder = strings.NewReplacer("(", "", ")", "", "or", "", " ", "", "\t", "", "\r", "", "\n", "").Replace(remainder)
	if remainder != "" {
		return nil, false
	}
	agents := make([]string, 0, len(matches))
	for _, match := range matches {
		agents = append(agents, match[1])
	}
	sort.Strings(agents)
	return agents, true
}

func oneDevExecutorConcurrency(executor map[string]any) (int, bool) {
	switch value := executor["concurrency"].(type) {
	case float64:
		return int(value), value == float64(int(value))
	case int:
		return value, true
	default:
		return 0, false
	}
}

func oneDevAgentQuery(agents []string) string {
	clauses := make([]string, 0, len(agents))
	for _, agent := range agents {
		clauses = append(clauses, `"Name" is "`+agent+`"`)
	}
	return strings.Join(clauses, " or ")
}

// oneDevJobMatch admits jobs of the named root projects and their descendants.
func oneDevJobMatch(projects []string) string {
	clauses := make([]string, 0, len(projects))
	for _, project := range projects {
		clauses = append(clauses, `"Project" is "`+project+`/**"`)
	}
	return strings.Join(clauses, " or ")
}

func sortedOneDevWorkerNames(workers map[string]OneDevWorker) []string {
	names := make([]string, 0, len(workers))
	for name := range workers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sortedChangeNames(changes map[string]bool) []string {
	names := make([]string, 0, len(changes))
	for name := range changes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func oneDevWorkerFactsFingerprint(targetID string, facts providerfacts.OneDevWorker) string {
	return strings.Join([]string{targetID, facts.ServerURL, facts.AgentImage, facts.EngineImage,
		facts.CacheMaxAge, strconv.FormatInt(facts.CacheHighWaterBytes, 10)}, "|")
}

// Retirement uses the dedicated global operator, never the project-scoped
// forge identity. List responses are decoded value-free and must be arrays;
// denied, unavailable or malformed providers are never an empty drain result.
// A non-empty missing is the exact HTTP 400 body that also means absence.
func (a OneDevAdapter) workerProviderRead(ctx context.Context, path, missing string, out any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, a.Operator.BaseURL+path, nil)
	if err != nil {
		return err
	}
	request.SetBasicAuth(a.Operator.Username, a.Operator.Token)
	request.Header.Set("Accept", "application/json")
	response, err := a.Operator.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", forge.ErrNotFound, path)
	}
	if response.StatusCode == http.StatusBadRequest && missing != "" {
		body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
		if err == nil && strings.TrimSpace(string(body)) == missing {
			return fmt.Errorf("%w: %s", forge.ErrNotFound, path)
		}
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("OneDev worker operator GET %s returned HTTP %d", path, response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(out)
}

func (a OneDevAdapter) workerProviderRows(ctx context.Context, resource, query string) ([]forge.Agent, error) {
	var rows []forge.Agent
	path := "/~api/" + resource + "?" + url.Values{"query": {query}, "offset": {"0"}, "count": {"2"}}.Encode()
	if err := a.workerProviderRead(ctx, path, "", &rows); err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, errors.New("OneDev worker operator returned a null list instead of an authoritative result")
	}
	return rows, nil
}

func (a OneDevAdapter) requireWorkerDrained(ctx context.Context, name string, agent forge.Agent, retry string) error {
	if !agent.Paused {
		page := a.Operator.BaseURL + "/~administration/agents/" + url.PathEscape(name)
		return fmt.Errorf("worker %s replacement: open %s and click Pause; leave its runtime running to drain, then %s", name, page, retry)
	}
	for _, check := range []struct{ resource, query, label string }{
		{"builds", `running and ran on "` + name + `"`, "running builds"},
		{"workspaces", `ran on "` + name + `"`, "workspaces"},
	} {
		rows, err := a.workerProviderRows(ctx, check.resource, check.query)
		if err != nil {
			return err
		}
		if len(rows) > 0 {
			return fmt.Errorf("worker %s still has %s (provider IDs %v); preserve them through the existing OneDev workflow, then %s", name, check.label, oneDevRowIDs(rows), retry)
		}
	}
	return nil
}

func (a OneDevAdapter) retiringWorkerAgent(ctx context.Context, credential store.OneDevWorkerCredential,
	retirement store.OneDevWorkerRetirement) (forge.Agent, bool, bool, error) {
	tokenPresent := false
	if credential.ForgeTokenID > 0 {
		agent, present, err := a.Operator.AgentForToken(ctx, credential.ForgeTokenID)
		if err != nil {
			return forge.Agent{}, false, false, err
		}
		if present {
			if agent.Name != credential.WorkerName || agent.ID <= 0 {
				return forge.Agent{}, false, false, errors.New("retiring token belongs to a different OneDev worker")
			}
			rows, err := a.workerProviderRows(ctx, "agents", `"Name" is "`+credential.WorkerName+`"`)
			if err != nil {
				return forge.Agent{}, false, false, err
			}
			if len(rows) != 1 || rows[0].ID != agent.ID {
				return forge.Agent{}, false, false, errors.New("retiring OneDev worker name is not uniquely bound to its recorded token")
			}
			if err := a.Store.RecordOneDevRetiringAgent(credential.TargetID, agent.ID); err != nil {
				return forge.Agent{}, false, false, err
			}
			return agent, true, true, nil
		}
		// A deleted token also reads as agentless, so prove it from the list.
		if tokenPresent, err = a.Operator.HasAgentToken(ctx, credential.ForgeTokenID); err != nil {
			return forge.Agent{}, false, false, err
		}
	}
	if retirement.ForgeAgentID > 0 {
		// OneDev 17 loads the agent by ID through Hibernate, so a removed
		// registration is HTTP 400 with this exact message rather than 404.
		var agent forge.Agent
		err := a.workerProviderRead(ctx, fmt.Sprintf("/~api/agents/%d", retirement.ForgeAgentID),
			fmt.Sprintf("No row with the given identifier exists for entity [io.onedev.server.model.Agent with id '%d']", retirement.ForgeAgentID), &agent)
		if err == nil {
			return forge.Agent{}, false, false, errors.New("recorded retiring agent still exists without its expected token relation")
		}
		if !errors.Is(err, forge.ErrNotFound) {
			return forge.Agent{}, false, false, err
		}
	}
	rows, err := a.workerProviderRows(ctx, "agents", `"Name" is "`+credential.WorkerName+`"`)
	if err != nil {
		return forge.Agent{}, false, false, err
	}
	if len(rows) > 0 {
		return forge.Agent{}, false, false, errors.New("worker name is registered under another OneDev token; refusing retirement")
	}
	return forge.Agent{}, false, tokenPresent, nil
}

func (a OneDevAdapter) retireWorker(ctx context.Context, resource Resource, name string) error {
	if resource.State != StateRetired {
		if _, desired := resource.Workers[name]; desired {
			return errors.New("a desired-active OneDev worker cannot retire")
		}
		if executorSelects(resource.Executors, name) {
			return fmt.Errorf("retiring worker %s must be omitted from every executor's agents", name)
		}
	}
	credential, err := a.Store.OneDevWorkerCredentialOf(name)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	retirement, err := a.Store.BeginOneDevWorkerRetirement(credential.TargetID)
	if err != nil {
		return err
	}
	_, revision, err := a.Store.OneDevWorkerDesired(credential.TargetID)
	if err != nil {
		return err
	}
	retry := "retry wepwawet platform apply --revision " + revision
	page := a.Operator.BaseURL + "/~administration/agents/" + url.PathEscape(name)
	if credential.ForgeTokenID == 0 {
		candidates, err := a.unboundTokensAfter(ctx, credential.TokenFloorID)
		if err != nil {
			return err
		}
		if len(candidates) > 0 {
			return fmt.Errorf("worker %s has interrupted token creation: explicitly revoke unbound token IDs %v, then %s", name, candidates, retry)
		}
	}
	agent, present, _, err := a.retiringWorkerAgent(ctx, credential, retirement)
	if err != nil {
		return err
	}
	// OneDev's RanOnCriteria rejects an unknown agent name. Registration
	// absence was proved above; after Remove, resume cleanup without those
	// queries instead of treating its HTTP 400 as an empty drain.
	if present {
		if err := a.requireWorkerDrained(ctx, name, agent, retry); err != nil {
			return err
		}
	}
	body := target.OneDevWorkerRetirementStep{Target: credential.TargetID, Name: name,
		TokenID: credential.ForgeTokenID, Secret: credential.SecretID, Version: credential.AuthorityVersion}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	operation, err := a.Store.QueueOneDevWorkerRetirement(credential.TargetID, string(payload))
	if err != nil {
		return fmt.Errorf("queue retiring worker %s: %w; %s", name, err, retry)
	}
	if err := a.waitForWorkerOperation(ctx, operation.ID); err != nil {
		return err
	}
	operation, err = a.Store.OperationByID(operation.ID)
	if err != nil {
		return err
	}
	var receipt struct {
		Retired bool
		Target  string
		Worker  string
		TokenID int64 `json:"token_id"`
	}
	if json.Unmarshal([]byte(operation.Step.Result), &receipt) != nil || !receipt.Retired ||
		receipt.Target != credential.TargetID || receipt.Worker != name || receipt.TokenID != credential.ForgeTokenID {
		return errors.New("worker retirement result does not prove the exact runtime and registration identity")
	}
	retirement, err = a.Store.OneDevWorkerRetirementOf(credential.TargetID)
	if err != nil {
		return err
	}
	agent, present, tokenPresent, err := a.retiringWorkerAgent(ctx, credential, retirement)
	if err != nil {
		return err
	}
	if present {
		if agent.Online {
			return fmt.Errorf("worker %s remains online after runtime retirement; %s", name, retry)
		}
		return fmt.Errorf("worker %s runtime is retired: open %s and click Remove to delete this registration and token, then %s", name, page, retry)
	}
	if tokenPresent {
		// Agentless interrupted registrations have an actual supported token API.
		if err := a.Operator.DeleteAgentToken(ctx, credential.ForgeTokenID); err != nil {
			return err
		}
		if _, _, tokenPresent, err := a.retiringWorkerAgent(ctx, credential, retirement); err != nil {
			return err
		} else if tokenPresent {
			return errors.New("retiring worker token remains after revocation")
		}
	}
	// Adoption may have completed before its version was recorded. Destroy the
	// canonical path even in that interrupted phase; missing is idempotent.
	if err := a.Authority.DestroyGenerated(ctx, authority.GlobalSecretPath(credential.SecretID)); err != nil {
		return err
	}
	return a.Store.CompleteOneDevWorkerRetirement(credential.TargetID)
}

func oneDevRowIDs(rows []forge.Agent) []int64 {
	ids := make([]int64, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return ids
}

func (a OneDevAdapter) Retire(ctx context.Context, resource Resource) error {
	credentials, err := a.Store.OneDevWorkerCredentials()
	if err != nil {
		return err
	}
	for _, credential := range credentials {
		if err := a.retireWorker(ctx, resource, credential.WorkerName); err != nil {
			return err
		}
	}
	return a.reconcileExecutors(ctx, resource, true, nil)
}
func (OneDevAdapter) Activate(context.Context, Resource) error { return nil }
func (a OneDevAdapter) Purge(ctx context.Context, resource Resource) error {
	return a.Retire(ctx, resource)
}

type CaddyAdapter struct {
	Store *store.Store
	Now   func() time.Time
}

func (a CaddyAdapter) Inspect(_ context.Context, resource Resource) (Snapshot, error) {
	snapshot := moduleSnapshot(resource)
	if resource.State == StateRetired {
		return recordedSnapshot(a.Store, resource, snapshot)
	}
	target, prerequisite, err := placedTarget(a.Store, resource.Placement, a.Now)
	if err != nil {
		return Snapshot{}, err
	}
	if prerequisite != "" {
		snapshot.Prerequisites = append(snapshot.Prerequisites, prerequisite)
		return snapshot, nil
	}
	if !hasCapability(target, "caddy") {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"target/"+resource.Placement+" must have the approved caddy capability")
	}
	facts := target.ProviderFacts.Caddy
	snapshot.Observed["ready"] = yesNo(facts.Ready)
	snapshot.Observed["version"] = facts.Version
	if facts.Version == "" || !facts.Ready {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"target/"+resource.Placement+" must report a ready target-local Caddy")
		return snapshot, nil
	}
	snapshot.ProviderIdentity = "target/" + resource.Placement + "/caddy"
	return snapshot, nil
}

func (CaddyAdapter) Apply(_ context.Context, _ Resource, changes []Change) error {
	return rejectOwned("Caddy", changes)
}
func (CaddyAdapter) Retire(context.Context, Resource) error   { return nil }
func (CaddyAdapter) Activate(context.Context, Resource) error { return nil }
func (CaddyAdapter) Purge(context.Context, Resource) error    { return nil }

type TailscaleAdapter struct {
	Store     *store.Store
	PublicKey func(context.Context, string) (string, error)
	Now       func() time.Time
}

func (a TailscaleAdapter) Inspect(ctx context.Context, resource Resource) (Snapshot, error) {
	snapshot := moduleSnapshot(resource)
	if resource.State == StateRetired {
		return recordedSnapshot(a.Store, resource, snapshot)
	}
	target, prerequisite, err := placedTarget(a.Store, resource.Placement, a.Now)
	if err != nil {
		return Snapshot{}, err
	}
	if prerequisite != "" {
		snapshot.Prerequisites = append(snapshot.Prerequisites, prerequisite)
		return snapshot, nil
	}
	facts := target.ProviderFacts.Mesh
	snapshot.Observed["connected"] = yesNo(facts.Ready)
	snapshot.Observed["control_url"] = facts.ControlURL
	snapshot.Observed["node_id"] = facts.NodeID
	if facts.NodeID == "" || !facts.Ready {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"target/"+resource.Placement+" must report a connected mesh node identity")
		return snapshot, nil
	}
	control, err := url.Parse(facts.ControlURL)
	if err != nil || control.Scheme != "https" || control.Host != resource.Endpoint || control.User != nil ||
		(control.Path != "" && control.Path != "/") || control.RawQuery != "" || control.Fragment != "" {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"target/"+resource.Placement+" must use https://"+resource.Endpoint+" as its mesh control URL")
		return snapshot, nil
	}
	key, err := publicKey(ctx, resource.Endpoint, a.PublicKey)
	if err != nil {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"Headscale public endpoint must expose its provider identity: "+err.Error())
		return snapshot, nil
	}
	snapshot.ProviderIdentity = "headscale/" + key + "/node/" + facts.NodeID
	return snapshot, nil
}

func (TailscaleAdapter) Apply(_ context.Context, _ Resource, changes []Change) error {
	return rejectOwned("Tailscale", changes)
}
func (TailscaleAdapter) Retire(context.Context, Resource) error   { return nil }
func (TailscaleAdapter) Activate(context.Context, Resource) error { return nil }
func (TailscaleAdapter) Purge(context.Context, Resource) error    { return nil }

type HeadscaleAdapter struct {
	Store     *store.Store
	PublicKey func(context.Context, string) (string, error)
	Now       func() time.Time
}

func (a HeadscaleAdapter) Inspect(ctx context.Context, resource Resource) (Snapshot, error) {
	snapshot := moduleSnapshot(resource)
	target, prerequisite, err := placedTarget(a.Store, resource.Placement, a.Now)
	if err != nil {
		return Snapshot{}, err
	}
	if prerequisite != "" {
		snapshot.Prerequisites = append(snapshot.Prerequisites, prerequisite)
		return snapshot, nil
	}
	for _, capability := range []string{"caddy", "compose"} {
		if !hasCapability(target, capability) {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				"target/"+resource.Placement+" must have the approved "+capability+" capability")
		}
	}
	local := target.ProviderFacts.Headscale
	snapshot.Observed["ready"] = yesNo(local.Ready)
	snapshot.Observed["public_key"] = local.PublicKey
	if local.PublicKey == "" || !local.Ready {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"target/"+resource.Placement+" must report a ready local Headscale identity")
		return snapshot, nil
	}
	remote, err := publicKey(ctx, resource.Endpoint, a.PublicKey)
	if err != nil {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"Headscale public endpoint must expose its provider identity: "+err.Error())
		return snapshot, nil
	}
	if remote != local.PublicKey {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"public and target-local Headscale identities must match")
		return snapshot, nil
	}
	snapshot.ProviderIdentity = "headscale/" + local.PublicKey
	return snapshot, nil
}

func (HeadscaleAdapter) Apply(_ context.Context, _ Resource, changes []Change) error {
	return rejectOwned("Headscale", changes)
}
func (HeadscaleAdapter) Retire(context.Context, Resource) error   { return nil }
func (HeadscaleAdapter) Activate(context.Context, Resource) error { return nil }
func (HeadscaleAdapter) Purge(context.Context, Resource) error    { return nil }

type TerraformState struct {
	Version          int                 `json:"version"`
	TerraformVersion string              `json:"terraform_version"`
	Serial           int64               `json:"serial"`
	Lineage          string              `json:"lineage"`
	Resources        []TerraformResource `json:"resources"`
}

type TerraformResource struct {
	Mode     string `json:"mode"`
	Provider string `json:"provider"`
}

type DeploymentDNSAdapter struct {
	Dir       string
	Terraform string
	State     func(context.Context) (TerraformState, error)
	Hostname  func() (string, error)
}

func (a DeploymentDNSAdapter) Inspect(ctx context.Context, resource Resource) (Snapshot, error) {
	snapshot := moduleSnapshot(resource)
	hostname := a.Hostname
	if hostname == nil {
		hostname = os.Hostname
	}
	host, err := hostname()
	if err != nil || strings.TrimSpace(strings.ToLower(host)) != resource.Placement {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"deployment DNS state must be inspected on "+resource.Placement)
		return snapshot, nil
	}
	stateReader := a.State
	if stateReader == nil {
		if a.Dir == "" {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				"deployment DNS Terraform root must be configured")
			return snapshot, nil
		}
		stateReader = func(ctx context.Context) (TerraformState, error) {
			return readTerraformState(ctx, a.Dir, a.Terraform)
		}
	}
	state, err := stateReader(ctx)
	if err != nil {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"deployment DNS Terraform state must be readable: "+err.Error())
		return snapshot, nil
	}
	if state.Version != 4 || state.Lineage == "" {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"deployment DNS Terraform state must expose a version 4 lineage")
		return snapshot, nil
	}
	managed := 0
	for _, candidate := range state.Resources {
		if candidate.Mode == "managed" && strings.Contains(candidate.Provider, "cloudflare/cloudflare") {
			managed++
		}
	}
	if managed == 0 {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"deployment DNS Terraform state must contain managed Cloudflare provider resources")
		return snapshot, nil
	}
	snapshot.ProviderIdentity = "terraform-state/" + state.Lineage
	snapshot.Observed["managed_resources"] = strconv.Itoa(managed)
	snapshot.Observed["serial"] = strconv.FormatInt(state.Serial, 10)
	snapshot.Observed["terraform_version"] = state.TerraformVersion
	return snapshot, nil
}

func (DeploymentDNSAdapter) Apply(_ context.Context, _ Resource, changes []Change) error {
	return rejectOwned("Cloudflare deployment DNS", changes)
}
func (DeploymentDNSAdapter) Retire(context.Context, Resource) error   { return nil }
func (DeploymentDNSAdapter) Activate(context.Context, Resource) error { return nil }
func (DeploymentDNSAdapter) Purge(context.Context, Resource) error    { return nil }

func moduleSnapshot(resource Resource) Snapshot {
	immutable := map[string]string{"placement": resource.Placement}
	if resource.Endpoint != "" {
		immutable["endpoint"] = resource.Endpoint
	}
	return Snapshot{Observed: map[string]string{}, Immutable: immutable}
}

// recordedSnapshot reads a retired module from its durable binding. Retirement
// changes nothing on the target, so it must not need the target to answer.
func recordedSnapshot(database *store.Store, resource Resource, snapshot Snapshot) (Snapshot, error) {
	bindings, err := database.PlatformBindings()
	if err != nil {
		return Snapshot{}, err
	}
	if binding, ok := bindings[resource.Key]; ok && binding.ProviderIdentity.Valid {
		snapshot.ProviderIdentity = binding.ProviderIdentity.String
	}
	return snapshot, nil
}

func placedTarget(database *store.Store, placement string, now func() time.Time) (store.Target, string, error) {
	if database == nil {
		return store.Target{}, "", errors.New("target store is not configured")
	}
	target, err := database.TargetByID(placement)
	if errors.Is(err, store.ErrNotFound) {
		return store.Target{}, "target/" + placement + " must be enrolled", nil
	}
	if err != nil {
		return store.Target{}, "", err
	}
	current := time.Now
	if now != nil {
		current = now
	}
	if !target.LastSeenAt.Valid {
		return target, "target/" + placement + " must have a current authenticated heartbeat", nil
	}
	seen, err := time.Parse(time.RFC3339Nano, target.LastSeenAt.String)
	if err != nil || current().Sub(seen) >= 5*time.Minute {
		return target, "target/" + placement + " must have a current authenticated heartbeat", nil
	}
	return target, "", nil
}

func hasCapability(target store.Target, capability string) bool {
	for _, candidate := range target.Capabilities {
		if candidate == capability {
			return true
		}
	}
	return false
}

func publicKey(ctx context.Context, endpoint string, fetch func(context.Context, string) (string, error)) (string, error) {
	if fetch != nil {
		return fetch(ctx, endpoint)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+endpoint+providerfacts.HeadscaleKeyPath, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, providerfacts.HeadscaleKeyResponseLimit))
	if err != nil {
		return "", err
	}
	return providerfacts.DecodeHeadscalePublicKey(raw)
}

func readTerraformState(ctx context.Context, dir, binary string) (TerraformState, error) {
	if binary == "" {
		binary = "terraform"
	}
	command := exec.CommandContext(ctx, binary, "-chdir="+dir, "state", "pull")
	raw, err := command.Output()
	if err != nil {
		return TerraformState{}, fmt.Errorf("terraform state pull: %w", err)
	}
	var state TerraformState
	if err := json.Unmarshal(raw, &state); err != nil {
		return TerraformState{}, fmt.Errorf("decode Terraform state metadata: %w", err)
	}
	return state, nil
}

func rejectOwned(provider string, changes []Change) error {
	for _, change := range changes {
		if change.Class == "owned" {
			return fmt.Errorf("%s adapter cannot correct unsupported field %s", provider, change.Field)
		}
	}
	return nil
}

func splitCapabilities(value string) []string {
	if value == "" {
		return nil
	}
	return strings.Split(value, ",")
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}
