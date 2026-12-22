package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Config drives the hook runtime. Values resolve as env > user file > managed
// file > default — except in managed mode (see loadConfig), where the org key
// and its data-plane URL cannot be overridden by the developer.
type Config struct {
	// DataURL is the TrustGuard data-plane base URL (serves /v1/evaluate).
	DataURL string `json:"data_url"`
	// APIKey is a collector API key (tgk_…); with it no routing key is needed.
	// In enterprise deployments this is the org-wide Gemini CLI collector key,
	// provisioned by MDM — employees do not need a NeuralTrust account.
	APIKey string `json:"api_key"`
	// FailMode decides the verdict when TrustGuard is unreachable or errors:
	// "open" allows, "closed" denies.
	FailMode string `json:"fail_mode"`
	// TransformAction maps a `transform` verdict (DLP found PII/secrets; hooks
	// cannot rewrite content): "ask" (default), "deny" or "allow". Gemini CLI
	// honours decision "ask" on BeforeTool, so the developer confirms.
	TransformAction string `json:"transform_action"`
	// ReportNotice attaches a user-visible warning when findings are report-only.
	ReportNotice *bool `json:"report_notice"`
	// TimeoutMS bounds each /v1/evaluate call.
	TimeoutMS int `json:"timeout_ms"`
	// MaxContentBytes truncates tool content sent to the guard.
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
}

const (
	defaultDataURL         = "http://localhost:8081"
	defaultFailMode        = "open"
	defaultTransformAction = "ask"
	defaultTimeoutMS       = 5000
	defaultMaxContentBytes = 256 * 1024

	promptEnforcementBlock           = "block"
	promptEnforcementOff             = "off"
	promptEnforcementInject          = "inject"
	promptEnforcementInjectTerminate = "inject_terminate"
)

// configFileFor is dir's config file for host: Antigravity has its own, so it
// can carry its own collector key, and shares gemini-cli.json without one.
func configFileFor(dir, host string) string {
	if host == hostAntigravity {
		own := filepath.Join(dir, "antigravity.json")
		if _, err := os.Stat(own); !errors.Is(err, fs.ErrNotExist) {
			return own
		}
	}
	return filepath.Join(dir, "gemini-cli.json")
}

func defaultConfigPath(host string) string {
	if p := os.Getenv("TRUSTGUARD_GEMINI_CLI_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return configFileFor(filepath.Join(home, ".trustguard"), host)
}

// systemConfigPath is the managed (MDM-deployed) config location.
func systemConfigPath(host string) string {
	if p := os.Getenv("TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG"); p != "" {
		return p
	}
	switch runtime.GOOS {
	case "darwin":
		return configFileFor("/Library/Application Support/TrustGuard", host)
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return configFileFor(filepath.Join(programData, "TrustGuard"), host)
	default:
		return configFileFor("/etc/trustguard", host)
	}
}

// loadConfig layers configuration for two deployment modes:
//
//   - Managed (enterprise): the MDM system file carries an api_key or a
//     broker setting. The key, its data_url, fail_mode and the broker
//     settings are locked — user file and env cannot replace them. Soft prefs
//     (timeout, transform_action, events, consumer_id) still layer normally
//     for Gemini CLI. Antigravity keeps only report_notice and consumer_id
//     open: the rest decide how a rule is applied.
//   - Local / BYO: no managed key. User file then env win, as before.
func loadConfig(host string) Config {
	cfg := Config{}
	if raw, err := os.ReadFile(systemConfigPath(host)); err == nil {
		_ = json.Unmarshal(raw, &cfg)
		if strings.TrimSpace(cfg.APIKey) != "" || strings.TrimSpace(cfg.Broker) != "" {
			cfg.managed = true
		}
	}

	overlay := Config{}
	if path := defaultConfigPath(host); path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(raw, &overlay)
		}
	}
	managed := cfg
	applyOverlay(&cfg, overlay)
	applyEnv(&cfg)
	if cfg.managed && host == hostAntigravity {
		managed.ReportNotice, managed.ConsumerID = cfg.ReportNotice, cfg.ConsumerID
		cfg = managed
	}
	cfg.applyDefaults()
	return cfg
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

func (c *Config) applyDefaults() {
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
		c.TransformAction = defaultTransformAction
	}
	if c.TimeoutMS <= 0 {
		c.TimeoutMS = defaultTimeoutMS
	}
	if c.MaxContentBytes <= 0 {
		c.MaxContentBytes = defaultMaxContentBytes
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
