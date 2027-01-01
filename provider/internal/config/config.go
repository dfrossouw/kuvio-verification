package config

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const Version = "1.3.0"

// Config is persisted at ~/.kuvio/provider.json (mode 0600).
type Config struct {
	APIURL            string  `json:"api_url"`
	Token             string  `json:"token,omitempty"`
	NodeName          string  `json:"node_name"`
	Region            string  `json:"region"`
	CPUCores          int     `json:"cpu_cores"`
	MemoryMB          int     `json:"memory_mb"`
	MaxConcurrentJobs int     `json:"max_concurrent_jobs"`
	DailyComputeLimit float64 `json:"daily_compute_limit_gb_sec"` // 0 = unlimited
	PollMS            int     `json:"poll_ms"`
	UIPort            int     `json:"ui_port"`
	Version           string  `json:"version,omitempty"`
}

func Default() Config {
	host, _ := os.Hostname()
	return Config{
		APIURL:            "https://kuvio.dev",
		NodeName:          host,
		Region:            "local",
		CPUCores:          2,
		MemoryMB:          1024,
		MaxConcurrentJobs: 2,
		DailyComputeLimit: 0,
		PollMS:            500,
		UIPort:            8484,
		Version:           Version,
	}
}

func Path() string {
	if v := os.Getenv("KUVIO_CONFIG"); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".kuvio", "provider.json")
}

func StatePath() string {
	dir := filepath.Dir(Path())
	return filepath.Join(dir, "provider-state.json")
}

func Load() (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(Path())
	if err != nil && !os.IsNotExist(err) {
		return cfg, err
	}
	if err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("invalid config at %s: %w", Path(), err)
		}
	}
	// Environment overrides are useful for CI/systemd and one-off commands.
	if v := os.Getenv("KUVIO_API_URL"); v != "" {
		cfg.APIURL = v
	}
	if v := os.Getenv("KUVIO_TOKEN"); v != "" {
		cfg.Token = v
	}
	if v := os.Getenv("KUVIO_UI_PORT"); v != "" {
		var p int
		if _, err := fmt.Sscanf(v, "%d", &p); err == nil && p > 0 {
			cfg.UIPort = p
		}
	}
	cfg.Clamp()
	return cfg, nil
}

// Clamp enforces safe bounds on values that may come from hand-edited configs
// or older versions.
func (c *Config) Clamp() {
	if c.CPUCores < 1 {
		c.CPUCores = 2
	}
	if c.CPUCores > 128 {
		c.CPUCores = 128
	}
	if c.MemoryMB < 64 {
		c.MemoryMB = 1024
	}
	if c.MemoryMB > 65536 {
		c.MemoryMB = 65536
	}
	if c.MaxConcurrentJobs < 1 {
		c.MaxConcurrentJobs = 2
	}
	if c.MaxConcurrentJobs > 16 {
		c.MaxConcurrentJobs = 16
	}
	if c.DailyComputeLimit < 0 {
		c.DailyComputeLimit = 0
	}
	if c.PollMS < 100 {
		c.PollMS = 500
	}
	if c.PollMS > 30000 {
		c.PollMS = 30000
	}
	if c.UIPort < 1 {
		c.UIPort = 8484
	}
	if c.UIPort > 65535 {
		c.UIPort = 8484
	}
	if strings.TrimSpace(c.APIURL) == "" {
		c.APIURL = "https://kuvio.dev"
	}
	c.APIURL = strings.TrimRight(c.APIURL, "/")
	c.Version = Version
}

func (c Config) Save() error {
	c.Clamp()
	path := Path()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// PublicView hides the raw token while keeping enough information for the UI.
func (c Config) PublicView() Config {
	c.Token = ""
	return c
}

func (c Config) Redacted() Config {
	if c.Token != "" {
		c.Token = c.Token[:6] + "…" + c.Token[len(c.Token)-4:]
	}
	return c
}

// Prompt asks for a value with a default. Non-interactive environments
// (no stdin) simply return the default.
func Prompt(reader *bufio.Reader, label, def string) string {
	fmt.Printf("%s [%s]: ", label, def)
	line, err := reader.ReadString('\n')
	if err != nil {
		return def
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}
