package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Config drives the hook runtime. Values resolve as env > user file > managed
// file > default — except in managed mode (see loadConfig), where the developer
// can only set report_notice and consumer_id.
type Config struct {
	// DataURL is the TrustGuard data-plane base URL (serves /v1/evaluate).
	DataURL string `json:"data_url"`
	// APIKey is a collector API key (tgk_…); with it no routing key is needed.
	// In enterprise deployments this is the org-wide key of the host's own
	// integration (Gemini CLI or Google Antigravity), provisioned by MDM —
	// employees do not need a NeuralTrust account.
	APIKey string `json:"api_key"`
	// FailMode decides the verdict when TrustGuard is unreachable or errors:
	// "open" allows, "closed" denies.
	FailMode string `json:"fail_mode"`
	// TransformAction maps a `transform` verdict (DLP found PII/secrets; hooks
	// cannot rewrite a prompt or a tool call): "deny", "ask" or "allow". The
	// default is "deny" for Gemini CLI. For Antigravity it is "ask", which there
	// blocks the prompt, confirms the tool call and masks the result.
	TransformAction string `json:"transform_action"`
	// ReportNotice attaches a user-visible warning when findings are report-only.
	ReportNotice *bool `json:"report_notice"`
	// TimeoutMS bounds each /v1/evaluate call.
	TimeoutMS int `json:"timeout_ms"`
	// MaxContentBytes is the most tool output sent to the guard in one request.
	// Larger outputs go in chunks.
	MaxContentBytes int `json:"max_content_bytes"`
	// ConsumerID is set only by MDM / TRUSTGUARD_CONSUMER_ID. When empty the
	// evaluate request omits consumer_id; the account email still travels in
	// attributes.user.email.
	ConsumerID string `json:"consumer_id"`
	// Events disables individual hook events, e.g. {"AfterTool": false}.
	Events map[string]bool `json:"events"`
	// PromptEnforcement is what Antigravity does with a prompt a TrustGuard rule
	// blocks. "block" (default) stops the turn before the model is called.
	// "inject" only tells the model the request was blocked, "inject_terminate"
	// also ends the turn when the reply is blocked, "off" records only.
	PromptEnforcement string `json:"prompt_enforcement"`
	// Broker is "auto" (default): when the TrustSensor endpoint agent serves
	// this hook on the device, evaluate through its local broker, which
	// authenticates the device and the person and needs no api_key. "off"
	// always evaluates with api_key.
	Broker string `json:"broker"`
	// BrokerEndpoint replaces the broker's socket (or pipe) path; for tests.
	BrokerEndpoint string `json:"broker_endpoint"`

	// managed is set when the MDM system file shipped an org API key or a
	// broker setting. Locked fields then refuse user-file and env overrides so
	// a developer cannot disable or redirect the org firewall.
	managed bool
	// budget is the time a hook run has for all its evaluations.
	budget time.Duration
	// ci is sent as the ci attribute: the CI variable is a true boolean.
	ci bool
}

const (
	defaultDataURL         = "http://localhost:8081"
	defaultFailMode        = "open"
	defaultTimeoutMS       = 5000
	defaultMaxContentBytes = 256 * 1024
	// defaultBudget leaves the hook 5 s of the host's 30 to start and answer.
	defaultBudget = 25 * time.Second
	// promptReserve is the part of the budget tool output leaves for the prompt.
	promptReserve = 5

	promptEnforcementBlock           = "block"
	promptEnforcementOff             = "off"
	promptEnforcementInject          = "inject"
	promptEnforcementInjectTerminate = "inject_terminate"
)

// configFiles are dir's config files for host, the later ones winning.
// Antigravity's own file can carry its own collector key and only what differs
// from gemini-cli.json.
func configFiles(dir, host string) []string {
	files := []string{filepath.Join(dir, "gemini-cli.json")}
	if host == hostAntigravity {
		files = append(files, filepath.Join(dir, "antigravity.json"))
	}
	return files
}

// readConfigFiles layers the files of one folder. A key belongs to the data
// plane it was written with: a file that names another data_url does not
// inherit the key.
func readConfigFiles(paths []string) Config {
	var cfg Config
	managed := false
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var file Config
		_ = json.Unmarshal(raw, &file)
		managed = managed || strings.TrimSpace(file.APIKey) != "" || strings.TrimSpace(file.Broker) != ""
		if file.DataURL != "" && file.DataURL != cfg.DataURL {
			cfg.APIKey = ""
		}
		applyOverlay(&cfg, file)
	}
	cfg.managed = managed
	return cfg
}

func userConfigPaths(host string) []string {
	if p := os.Getenv("TRUSTGUARD_GEMINI_CLI_CONFIG"); p != "" {
		return []string{p}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return configFiles(filepath.Join(home, ".trustguard"), host)
}

// systemConfigPaths is where the managed config is read from. The environment
// names another file only on a machine without a managed one.
func systemConfigPaths(host string) []string {
	paths := managedConfigPaths(host)
	p := os.Getenv("TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG")
	if p == "" || slices.ContainsFunc(paths, fileExists) {
		return paths
	}
	return []string{p}
}

// fileExists also reports a file that cannot be looked at.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// managedConfigPaths is the managed (MDM-deployed) config location.
func managedConfigPaths(host string) []string {
	switch runtime.GOOS {
	case "darwin":
		return configFiles("/Library/Application Support/TrustGuard", host)
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return configFiles(filepath.Join(programData, "TrustGuard"), host)
	default:
		return configFiles("/etc/trustguard", host)
	}
}

// loadConfig layers configuration for two deployment modes:
//
//   - Managed (enterprise): the MDM system file carries an api_key or a
//     broker setting. Everything that decides how a rule is applied comes from
//     that file; the user file and env only set report_notice and consumer_id.
//     ci is not a setting: it always comes from the CI variable.
//   - Local / BYO: no managed key. User file then env win, as before.
func loadConfig(host string) Config {
	cfg := readConfigFiles(systemConfigPaths(host))
	managed := cfg
	applyOverlay(&cfg, readConfigFiles(userConfigPaths(host)))
	applyEnv(&cfg)
	if cfg.managed {
		managed.ReportNotice, managed.ConsumerID, managed.ci = cfg.ReportNotice, cfg.ConsumerID, cfg.ci
		cfg = managed
	}
	cfg.applyDefaults(host)
	return cfg
}

func defaultTransformAction(host string) string {
	if host == hostAntigravity {
		return "ask"
	}
	return "deny"
}

func applyOverlay(cfg *Config, overlay Config) {
	if overlay.DataURL != "" && !cfg.managed {
		cfg.DataURL = overlay.DataURL
	}
	if overlay.APIKey != "" && !cfg.managed {
		cfg.APIKey = overlay.APIKey
	}
	if overlay.FailMode != "" && !cfg.managed {
		cfg.FailMode = overlay.FailMode
	}
	if overlay.Broker != "" && !cfg.managed {
		cfg.Broker = overlay.Broker
	}
	if overlay.BrokerEndpoint != "" && !cfg.managed {
		cfg.BrokerEndpoint = overlay.BrokerEndpoint
	}
	if overlay.TransformAction != "" {
		cfg.TransformAction = overlay.TransformAction
	}
	if overlay.ReportNotice != nil {
		cfg.ReportNotice = overlay.ReportNotice
	}
	if overlay.TimeoutMS > 0 {
		cfg.TimeoutMS = overlay.TimeoutMS
	}
	if overlay.MaxContentBytes > 0 {
		cfg.MaxContentBytes = overlay.MaxContentBytes
	}
	if overlay.ConsumerID != "" {
		cfg.ConsumerID = overlay.ConsumerID
	}
	if overlay.Events != nil {
		cfg.Events = overlay.Events
	}
	if overlay.PromptEnforcement != "" {
		cfg.PromptEnforcement = overlay.PromptEnforcement
	}
}

func applyEnv(cfg *Config) {
	// A CI value that is not a boolean leaves ci false.
	cfg.ci, _ = strconv.ParseBool(strings.TrimSpace(os.Getenv("CI")))
	if v := os.Getenv("TRUSTGUARD_DATA_URL"); v != "" && !cfg.managed {
		cfg.DataURL = v
	}
	if v := os.Getenv("TRUSTGUARD_API_KEY"); v != "" && !cfg.managed {
		cfg.APIKey = v
	}
	if v := os.Getenv("TRUSTGUARD_FAIL_MODE"); v != "" && !cfg.managed {
		cfg.FailMode = v
	}
	if v := os.Getenv("TRUSTGUARD_BROKER"); v != "" && !cfg.managed {
		cfg.Broker = v
	}
	if v := os.Getenv("TRUSTGUARD_BROKER_ENDPOINT"); v != "" && !cfg.managed {
		cfg.BrokerEndpoint = v
	}
	if v := os.Getenv("TRUSTGUARD_TRANSFORM_ACTION"); v != "" {
		cfg.TransformAction = v
	}
	if v := os.Getenv("TRUSTGUARD_TIMEOUT_MS"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil {
			cfg.TimeoutMS = ms
		}
	}
	if v := os.Getenv("TRUSTGUARD_CONSUMER_ID"); v != "" {
		cfg.ConsumerID = v
	}
	if v := os.Getenv("TRUSTGUARD_PROMPT_ENFORCEMENT"); v != "" {
		cfg.PromptEnforcement = v
	}
}

func (c *Config) applyDefaults(host string) {
	if c.DataURL == "" {
		c.DataURL = defaultDataURL
	}
	if c.FailMode != "closed" {
		c.FailMode = defaultFailMode
	}
	if c.Broker != "off" {
		c.Broker = "auto"
	}
	switch c.TransformAction {
	case "ask", "deny", "allow":
	default:
		c.TransformAction = defaultTransformAction(host)
	}
	if c.TimeoutMS <= 0 {
		c.TimeoutMS = defaultTimeoutMS
	}
	if c.MaxContentBytes <= 0 {
		c.MaxContentBytes = defaultMaxContentBytes
	}
	if c.budget <= 0 {
		c.budget = defaultBudget
	}
	switch c.PromptEnforcement {
	case promptEnforcementOff, promptEnforcementInject, promptEnforcementInjectTerminate:
	default:
		c.PromptEnforcement = promptEnforcementBlock
	}
}

func (c *Config) promptEnforcement() string {
	switch c.PromptEnforcement {
	case promptEnforcementOff, promptEnforcementInject, promptEnforcementInjectTerminate:
		return c.PromptEnforcement
	default:
		return promptEnforcementBlock
	}
}

// endsBlockedReply reports whether a blocked model reply ends the turn.
func (c *Config) endsBlockedReply() bool {
	mode := c.promptEnforcement()
	return mode == promptEnforcementBlock || mode == promptEnforcementInjectTerminate
}

// brokerEndpoint is where to look for the TrustSensor broker; empty when it
// is off.
func (c *Config) brokerEndpoint() string {
	if c.Broker == "off" {
		return ""
	}
	if c.BrokerEndpoint != "" {
		return c.BrokerEndpoint
	}
	return defaultBrokerEndpoint()
}

func (c *Config) timeout() time.Duration {
	return time.Duration(c.TimeoutMS) * time.Millisecond
}

func (c *Config) eventEnabled(name string) bool {
	if c.Events == nil {
		return true
	}
	enabled, found := c.Events[name]
	return !found || enabled
}

func (c *Config) reportNotice() bool {
	return c.ReportNotice == nil || *c.ReportNotice
}

// accountEmail is the Google account Gemini CLI is signed in with, read from
// its account cache. Gemini CLI does not put the user in the hook payload.
func accountEmail() string {
	for _, p := range googleAccountsPaths() {
		if email := emailFromGoogleAccounts(p); email != "" {
			return email
		}
	}
	return ""
}

func looksLikeEmail(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || !strings.Contains(s, "@") || strings.ContainsAny(s, " \t\n") {
		return ""
	}
	return s
}

// googleAccountsPaths mirrors Gemini CLI's Storage.getGoogleAccountsPath():
// <home>/.gemini/google_accounts.json, where <home> is GEMINI_CLI_HOME when
// set and the user's home directory otherwise.
func googleAccountsPaths() []string {
	if home := strings.TrimSpace(os.Getenv("GEMINI_CLI_HOME")); home != "" {
		return []string{filepath.Join(home, ".gemini", "google_accounts.json")}
	}
	if home, err := os.UserHomeDir(); err == nil {
		return []string{filepath.Join(home, ".gemini", "google_accounts.json")}
	}
	return nil
}

func emailFromGoogleAccounts(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	var doc struct {
		Active string `json:"active"`
	}
	if err := json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&doc); err != nil {
		return ""
	}
	return looksLikeEmail(doc.Active)
}
