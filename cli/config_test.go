package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeGoogleAccounts(t *testing.T, home, body string) {
	t.Helper()
	dir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "google_accounts.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEnvFillsConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG", filepath.Join(dir, "missing-system.json"))
	t.Setenv("TRUSTGUARD_GEMINI_CLI_CONFIG", filepath.Join(dir, "missing-user.json"))
	t.Setenv("TRUSTGUARD_API_KEY", "tgk_env")
	t.Setenv("TRUSTGUARD_DATA_URL", "https://env.example")
	t.Setenv("TRUSTGUARD_FAIL_MODE", "closed")
	t.Setenv("TRUSTGUARD_TIMEOUT_MS", "750")

	cfg := loadConfig(hostGeminiCLI)
	if cfg.APIKey != "tgk_env" || cfg.DataURL != "https://env.example" || cfg.FailMode != "closed" || cfg.TimeoutMS != 750 {
		t.Fatalf("env not applied: %+v", cfg)
	}
	if cfg.TransformAction != "deny" || cfg.MaxContentBytes != defaultMaxContentBytes {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
}

func TestManagedModeLocksKeyFields(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "system.json")
	user := filepath.Join(dir, "user.json")
	if err := os.WriteFile(system, []byte(`{"api_key":"tgk_managed","data_url":"https://managed.example","fail_mode":"closed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte(`{"api_key":"tgk_user","data_url":"https://user.example","fail_mode":"open","timeout_ms":1234,"transform_action":"allow","events":{"BeforeAgent":false},"consumer_id":"me","report_notice":false}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG", system)
	t.Setenv("TRUSTGUARD_GEMINI_CLI_CONFIG", user)
	t.Setenv("TRUSTGUARD_API_KEY", "tgk_env")
	t.Setenv("TRUSTGUARD_DATA_URL", "https://env.example")
	t.Setenv("TRUSTGUARD_FAIL_MODE", "open")

	cfg := loadConfig(hostGeminiCLI)
	if !cfg.managed {
		t.Fatal("expected managed mode")
	}
	if cfg.APIKey != "tgk_managed" || cfg.DataURL != "https://managed.example" || cfg.FailMode != "closed" {
		t.Fatalf("locked fields overridden: %+v", cfg)
	}
	if cfg.TimeoutMS != defaultTimeoutMS || cfg.TransformAction != "deny" || !cfg.eventEnabled("BeforeAgent") {
		t.Fatalf("the user file changed how a rule is applied: %+v", cfg)
	}
	if cfg.ConsumerID != "me" || cfg.reportNotice() {
		t.Fatalf("consumer_id and report_notice stay open: %+v", cfg)
	}
}

func TestAccountEmailReadsGoogleAccounts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GEMINI_CLI_HOME", home)
	writeGoogleAccounts(t, home, `{"active":"joan@acme.com","old":["old@acme.com"]}`)
	if got := accountEmail(); got != "joan@acme.com" {
		t.Fatalf("got %q", got)
	}
}

func TestAccountEmailEmptyWhenSignedOut(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GEMINI_CLI_HOME", home)
	writeGoogleAccounts(t, home, `{"active":null,"old":["old@acme.com"]}`)
	if got := accountEmail(); got != "" {
		t.Fatalf("expected no email, got %q", got)
	}
}

func TestBrokerDefaultsToAutoAndEnvTurnsItOff(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG", filepath.Join(dir, "missing-system.json"))
	t.Setenv("TRUSTGUARD_GEMINI_CLI_CONFIG", filepath.Join(dir, "missing-user.json"))
	t.Setenv("TRUSTGUARD_BROKER", "")
	t.Setenv("TRUSTGUARD_BROKER_ENDPOINT", "")

	cfg := loadConfig(hostGeminiCLI)
	if cfg.Broker != "auto" || cfg.brokerEndpoint() != defaultBrokerEndpoint() {
		t.Fatalf("the broker must default to auto at the agent's endpoint, got %q %q", cfg.Broker, cfg.brokerEndpoint())
	}
	t.Setenv("TRUSTGUARD_BROKER", "off")
	if cfg := loadConfig(hostGeminiCLI); cfg.brokerEndpoint() != "" {
		t.Fatalf("TRUSTGUARD_BROKER=off must turn the broker off, got %q", cfg.brokerEndpoint())
	}
}

func TestManagedBrokerIsLocked(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "system.json")
	user := filepath.Join(dir, "user.json")
	if err := os.WriteFile(system, []byte(`{"broker":"auto","fail_mode":"closed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte(`{"broker":"off","broker_endpoint":"/tmp/elsewhere.sock","fail_mode":"open"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG", system)
	t.Setenv("TRUSTGUARD_GEMINI_CLI_CONFIG", user)
	t.Setenv("TRUSTGUARD_BROKER", "off")
	t.Setenv("TRUSTGUARD_FAIL_MODE", "open")

	cfg := loadConfig(hostGeminiCLI)
	if !cfg.managed {
		t.Fatal("a managed broker setting must enable managed mode")
	}
	if cfg.Broker != "auto" || cfg.BrokerEndpoint != "" || cfg.FailMode != "closed" {
		t.Fatalf("locked broker fields overridden: broker %q endpoint %q fail_mode %q", cfg.Broker, cfg.BrokerEndpoint, cfg.FailMode)
	}
}

func TestTransformActionDefaultsPerHost(t *testing.T) {
	for _, tc := range []struct{ host, set, want string }{
		{hostGeminiCLI, "", "deny"}, {hostGeminiCLI, "mask", "deny"},
		{hostGeminiCLI, "ask", "ask"}, {hostGeminiCLI, "allow", "allow"},
		{hostAntigravity, "", "ask"}, {hostAntigravity, "deny", "deny"},
	} {
		cfg := Config{TransformAction: tc.set}
		cfg.applyDefaults(tc.host)
		if cfg.TransformAction != tc.want {
			t.Errorf("%s, %q: got %q, want %q", tc.host, tc.set, cfg.TransformAction, tc.want)
		}
	}
}

func TestCIVariable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG", filepath.Join(dir, "missing-system.json"))
	t.Setenv("TRUSTGUARD_GEMINI_CLI_CONFIG", filepath.Join(dir, "missing-user.json"))
	for value, want := range map[string]bool{
		"true": true, "1": true, "TRUE": true, " true ": true,
		"": false, "false": false, "0": false, "yes": false, "woodpecker": false,
	} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("CI", value)
			if got := loadConfig(hostGeminiCLI).ci; got != want {
				t.Fatalf("CI=%q gives ci=%v, want %v", value, got, want)
			}
		})
	}
}

// Managed mode locks Antigravity's settings, but ci describes the machine.
func TestCIVariableInManagedMode(t *testing.T) {
	system := filepath.Join(t.TempDir(), "system.json")
	if err := os.WriteFile(system, []byte(`{"api_key":"tgk_managed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG", system)
	t.Setenv("TRUSTGUARD_GEMINI_CLI_CONFIG", filepath.Join(t.TempDir(), "missing-user.json"))
	t.Setenv("CI", "true")
	for _, host := range []string{hostGeminiCLI, hostAntigravity} {
		if cfg := loadConfig(host); !cfg.managed || !cfg.ci {
			t.Errorf("%s: managed=%v ci=%v, want both", host, cfg.managed, cfg.ci)
		}
	}
}
