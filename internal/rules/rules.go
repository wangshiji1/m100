package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/fohash/fohash/internal/hasher"
)

type FileFilter struct {
	IncludeExts    []string `json:"include_exts,omitempty" yaml:"include_exts,omitempty"`
	ExcludeExts    []string `json:"exclude_exts,omitempty" yaml:"exclude_exts,omitempty"`
	MinSize        int64    `json:"min_size,omitempty" yaml:"min_size,omitempty"`
	MaxSize        int64    `json:"max_size,omitempty" yaml:"max_size,omitempty"`
	ModifiedAfter  string   `json:"modified_after,omitempty" yaml:"modified_after,omitempty"`
	ModifiedBefore string   `json:"modified_before,omitempty" yaml:"modified_before,omitempty"`
	IncludePattern []string `json:"include_pattern,omitempty" yaml:"include_pattern,omitempty"`
	ExcludePattern []string `json:"exclude_pattern,omitempty" yaml:"exclude_pattern,omitempty"`
	IgnoreDotFiles bool     `json:"ignore_dot_files,omitempty" yaml:"ignore_dot_files,omitempty"`
}

type NotifierConfig struct {
	Type     string            `json:"type" yaml:"type"`
	Enabled  bool              `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Config   map[string]string `json:"config,omitempty" yaml:"config,omitempty"`
}

type WatchRule struct {
	ID          string           `json:"id" yaml:"id"`
	Name        string           `json:"name" yaml:"name"`
	Description string           `json:"description,omitempty" yaml:"description,omitempty"`
	Enabled     bool             `json:"enabled" yaml:"enabled"`
	Paths       []string         `json:"paths" yaml:"paths"`
	Algorithm   hasher.Algorithm `json:"algorithm" yaml:"algorithm"`
	Cron        string           `json:"cron,omitempty" yaml:"cron,omitempty"`
	Interval    string           `json:"interval,omitempty" yaml:"interval,omitempty"`
	Filter      FileFilter       `json:"filter,omitempty" yaml:"filter,omitempty"`
	Notifiers   []string         `json:"notifiers,omitempty" yaml:"notifiers,omitempty"`
	Baseline    string           `json:"baseline,omitempty" yaml:"baseline,omitempty"`
	CreatedAt   time.Time        `json:"created_at,omitempty" yaml:"created_at,omitempty"`
	UpdatedAt   time.Time        `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
}

type Config struct {
	Version   string            `json:"version" yaml:"version"`
	Rules     []*WatchRule      `json:"rules" yaml:"rules"`
	Notifiers []*NotifierConfig `json:"notifiers,omitempty" yaml:"notifiers,omitempty"`
	Global    struct {
		Workers   int    `json:"workers,omitempty" yaml:"workers,omitempty"`
		BaselineDir string `json:"baseline_dir,omitempty" yaml:"baseline_dir,omitempty"`
	} `json:"global,omitempty" yaml:"global,omitempty"`
}

func NewConfig() *Config {
	return &Config{
		Version: "1.0",
		Rules:   make([]*WatchRule, 0),
	}
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg Config
	ext := filepath.Ext(path)

	switch ext {
	case ".yaml", ".yml":
		err = yaml.Unmarshal(data, &cfg)
	default:
		err = json.Unmarshal(data, &cfg)
	}

	if err != nil {
		return nil, err
	}

	if cfg.Version == "" {
		cfg.Version = "1.0"
	}
	if cfg.Rules == nil {
		cfg.Rules = make([]*WatchRule, 0)
	}

	return &cfg, nil
}

func (c *Config) Save(path string) error {
	var data []byte
	var err error
	ext := filepath.Ext(path)

	switch ext {
	case ".yaml", ".yml":
		data, err = yaml.Marshal(c)
	default:
		data, err = json.MarshalIndent(c, "", "  ")
	}

	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	return os.WriteFile(path, data, 0644)
}

func (c *Config) AddRule(rule *WatchRule) {
	rule.CreatedAt = time.Now()
	rule.UpdatedAt = time.Now()
	c.Rules = append(c.Rules, rule)
}

func (c *Config) GetRule(id string) *WatchRule {
	for _, r := range c.Rules {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func (c *Config) RemoveRule(id string) bool {
	for i, r := range c.Rules {
		if r.ID == id {
			c.Rules = append(c.Rules[:i], c.Rules[i+1:]...)
			return true
		}
	}
	return false
}

func (c *Config) GetNotifier(name string) *NotifierConfig {
	for _, n := range c.Notifiers {
		if n.Type == name {
			return n
		}
	}
	return nil
}

func NewWatchRule(id, name string, paths []string) *WatchRule {
	return &WatchRule{
		ID:        id,
		Name:      name,
		Enabled:   true,
		Paths:     paths,
		Algorithm: hasher.SHA256,
		Interval:  "1h",
	}
}

func (r *WatchRule) Validate() error {
	if r.ID == "" {
		return &RuleError{Msg: "rule id is required"}
	}
	if len(r.Paths) == 0 {
		return &RuleError{Msg: "at least one path is required"}
	}
	if r.Algorithm == "" {
		r.Algorithm = hasher.SHA256
	}
	return nil
}

type RuleError struct {
	Msg string
}

func (e *RuleError) Error() string {
	return e.Msg
}
