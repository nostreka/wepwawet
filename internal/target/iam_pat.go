package target

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/iam"
)

// ownIssuerServices names the services that consume material the unit's own
// issuer issues — a Login PAT or a client of that issuer — so they start only
// after the rest of the unit is ready and the material exists.
func ownIssuerServices(bundle Bundle) map[string]bool {
	out := map[string]bool{}
	for _, binding := range bundle.Secrets {
		if binding.IsIssuedPAT() || binding.IsOwnIssuerClient(bundle.Deployment) {
			out[binding.Service] = true
		}
	}
	return out
}

func hasIssuedPAT(bundle Bundle) bool {
	for _, binding := range bundle.Secrets {
		if binding.IsIssuedPAT() {
			return true
		}
	}
	return false
}

func servicesExcept(bundle Bundle, skip map[string]bool) []string {
	var names []string
	for _, service := range bundle.Services {
		if !skip[service.Name] {
			names = append(names, service.Name)
		}
	}
	return names
}

func bundleWithoutServices(bundle Bundle, skip map[string]bool) Bundle {
	filtered := bundle
	filtered.Services = nil
	for _, service := range bundle.Services {
		if !skip[service.Name] {
			filtered.Services = append(filtered.Services, service)
		}
	}
	return filtered
}

func upServices(rt Runtime, dir, project string, services []string) error {
	if len(services) == 0 {
		return nil
	}
	if starter, ok := rt.(interface {
		UpServices(string, string, []string) error
	}); ok {
		return starter.UpServices(dir, project, services)
	}
	return rt.Up(dir, project)
}

func waitReady(rt HealthRuntime, project string, bundle Bundle) ([]UnitState, error) {
	deadline := time.Now().Add(readyTimeout)
	for {
		after, err := inspectGraph(rt, project, bundle)
		if err != nil {
			return nil, err
		}
		blocking, done := readiness(bundle, after)
		switch {
		case done && blocking == "":
			return after, nil
		case done:
			return after, fmt.Errorf("%s", blocking)
		case time.Now().After(deadline):
			return after, fmt.Errorf("timed out waiting for readiness: %s", blocking)
		default:
			time.Sleep(readyPoll)
		}
	}
}

func issueLoginPATs(dir string, bundle Bundle, bindIP string) error {
	if bundle.IAM == nil || bundle.IAM.SystemJWT == "" {
		return fmt.Errorf("login PAT issuance needs a System JWT")
	}
	if managementIP(bundle.IAM, bindIP) == "" || bundle.IAM.Port <= 0 {
		return fmt.Errorf("login PAT issuance needs the management listener")
	}
	userID := bundle.IAM.PATUserID
	if userID == "" {
		userID = "login"
	}
	generation := issuedPATGeneration(bundle)
	catalog := filePATCatalog{path: filepath.Join(dir, "iam-pat.json")}
	if err := catalog.adoptLegacySecret(generation); err != nil {
		return err
	}
	client := iamClient(bundle, bindIP)
	if err := client.EnsureMachineUser(userID, "login"); err != nil {
		return fmt.Errorf("login PAT user: %w", err)
	}
	if err := client.EnsureInstanceMember(userID, "IAM_LOGIN_CLIENT"); err != nil {
		return fmt.Errorf("login PAT membership: %w", err)
	}
	token, _, _, err := iam.ReconcilePAT(client, catalog, userID, generation)
	if err != nil {
		return fmt.Errorf("login PAT: %w", err)
	}
	if token == "" {
		token = catalog.secret(generation)
	}
	if token == "" {
		if err := catalog.forget(generation); err != nil {
			return err
		}
		token, _, _, err = iam.ReconcilePAT(client, catalog, userID, generation)
		if err != nil {
			return fmt.Errorf("login PAT: %w", err)
		}
	}
	if token == "" {
		return fmt.Errorf("login PAT: no token after reconcile")
	}
	if err := catalog.rememberSecret(generation, token); err != nil {
		return err
	}
	if bundle.Values == nil {
		bundle.Values = map[string]string{}
	}
	alias := bundle.IAM.PATAlias
	for _, binding := range bundle.Secrets {
		if !binding.IsIssuedPAT() {
			continue
		}
		if alias == "" || binding.Secret == alias {
			bundle.Values[binding.Secret] = token
		}
	}
	return nil
}

func issuedPATGeneration(bundle Bundle) string {
	for _, binding := range bundle.Secrets {
		if binding.IsIssuedPAT() && binding.Version > 0 {
			return strconv.Itoa(binding.Version)
		}
	}
	return "1"
}

func revokeRetiredPATs(dir string, bundle Bundle, bindIP string) error {
	if bundle.IAM == nil || bundle.IAM.SystemJWT == "" {
		return nil
	}
	userID := bundle.IAM.PATUserID
	if userID == "" {
		userID = "login"
	}
	keep := issuedPATGeneration(bundle)
	catalog := filePATCatalog{path: filepath.Join(dir, "iam-pat.json")}
	attributed, err := catalog.Attributed(userID)
	if err != nil {
		return err
	}
	client := iamClient(bundle, bindIP)
	for generation, tokenID := range attributed {
		if generation == keep || tokenID == "" {
			continue
		}
		if err := client.RemovePAT(userID, tokenID); err != nil {
			return err
		}
		if err := catalog.forget(generation); err != nil {
			return err
		}
	}
	return nil
}

type filePATCatalog struct {
	path string
}

type patFile struct {
	UserID string            `json:"user_id"`
	Tokens map[string]string `json:"tokens"`
	Secret string            `json:"-"`
}

func (c filePATCatalog) load() (patFile, error) {
	raw, err := os.ReadFile(c.path)
	if err != nil {
		if os.IsNotExist(err) {
			return patFile{Tokens: map[string]string{}}, nil
		}
		return patFile{}, err
	}
	var file patFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return patFile{}, err
	}
	if file.Tokens == nil {
		file.Tokens = map[string]string{}
	}
	return file, nil
}

func (c filePATCatalog) save(file patFile) error {
	if err := os.MkdirAll(filepath.Dir(c.path), 0o750); err != nil {
		return err
	}
	raw, err := json.Marshal(file)
	if err != nil {
		return err
	}
	return os.WriteFile(c.path, raw, 0o600)
}

func (c filePATCatalog) JournalPAT(userID, generation string) error {
	file, err := c.load()
	if err != nil {
		return err
	}
	file.UserID = userID
	if _, ok := file.Tokens[generation]; !ok {
		file.Tokens[generation] = ""
	}
	return c.save(file)
}

func (c filePATCatalog) RecordPAT(userID, generation, tokenID string) error {
	file, err := c.load()
	if err != nil {
		return err
	}
	file.UserID = userID
	file.Tokens[generation] = tokenID
	return c.save(file)
}

func (c filePATCatalog) secretPath(generation string) string {
	return c.path + ".secret." + generation
}

func (c filePATCatalog) secret(generation string) string {
	raw, err := os.ReadFile(c.secretPath(generation))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (c filePATCatalog) rememberSecret(generation, token string) error {
	if err := os.MkdirAll(filepath.Dir(c.path), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(c.secretPath(generation), []byte(token+"\n"), 0o600); err != nil {
		return err
	}
	_ = os.Remove(c.path + ".secret")
	return nil
}

func (c filePATCatalog) adoptLegacySecret(generation string) error {
	if generation == "" || c.secret(generation) != "" {
		return nil
	}
	raw, err := os.ReadFile(c.path + ".secret")
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return nil
	}
	return c.rememberSecret(generation, token)
}

func (c filePATCatalog) forget(generation string) error {
	file, err := c.load()
	if err != nil {
		return err
	}
	delete(file.Tokens, generation)
	_ = os.Remove(c.secretPath(generation))
	return c.save(file)
}

func (c filePATCatalog) Attributed(userID string) (map[string]string, error) {
	file, err := c.load()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for generation, tokenID := range file.Tokens {
		if tokenID != "" {
			out[generation] = tokenID
		}
	}
	return out, nil
}
