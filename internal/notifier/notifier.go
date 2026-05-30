package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

type AlertLevel string

const (
	LevelInfo  AlertLevel = "info"
	LevelWarn  AlertLevel = "warning"
	LevelError AlertLevel = "error"
	LevelCrit  AlertLevel = "critical"
)

type Alert struct {
	RuleID    string      `json:"rule_id"`
	RuleName  string      `json:"rule_name"`
	Level     AlertLevel  `json:"level"`
	Timestamp time.Time   `json:"timestamp"`
	Message   string      `json:"message"`
	Details   interface{} `json:"details,omitempty"`
}

type Notifier interface {
	Name() string
	Notify(alert Alert) error
}

type ConsoleNotifier struct {
	UseStderr bool
}

func NewConsoleNotifier() *ConsoleNotifier {
	return &ConsoleNotifier{UseStderr: false}
}

func (n *ConsoleNotifier) Name() string { return "console" }

func (n *ConsoleNotifier) Notify(alert Alert) error {
	out := os.Stdout
	if n.UseStderr {
		out = os.Stderr
	}
	level := alert.Level
	if level == "" {
		level = LevelInfo
	}
	fmt.Fprintf(out, "[%s] %s | %s - %s\n",
		alert.Timestamp.Format("2006-01-02 15:04:05"),
		level,
		alert.RuleName,
		alert.Message)
	return nil
}

type FileNotifier struct {
	path string
}

func NewFileNotifier(path string) *FileNotifier {
	return &FileNotifier{path: path}
}

func (n *FileNotifier) Name() string { return "file" }

func (n *FileNotifier) Notify(alert Alert) error {
	dir := filepath.Dir(n.path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	f, err := os.OpenFile(n.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	data, _ := json.Marshal(alert)
	_, err = fmt.Fprintf(f, "%s\n", string(data))
	return err
}

type WebhookNotifier struct {
	URL     string
	Method  string
	Headers map[string]string
	Client  *http.Client
}

func NewWebhookNotifier(url string) *WebhookNotifier {
	return &WebhookNotifier{
		URL:    url,
		Method: "POST",
		Headers: map[string]string{
			"Content-Type": "application/json",
		},
		Client: &http.Client{Timeout: 10 * time.Second},
	}
}

func (n *WebhookNotifier) Name() string { return "webhook" }

func (n *WebhookNotifier) Notify(alert Alert) error {
	data, err := json.Marshal(struct {
		Alert Alert `json:"alert"`
	}{Alert: alert})
	if err != nil {
		return err
	}

	method := n.Method
	if method == "" {
		method = "POST"
	}

	req, err := http.NewRequest(method, n.URL, bytes.NewReader(data))
	if err != nil {
		return err
	}

	for k, v := range n.Headers {
		req.Header.Set(k, v)
	}

	resp, err := n.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("webhook failed: %s - %s", resp.Status, string(body))
	}
	return nil
}

type Manager struct {
	notifiers map[string]Notifier
}

func NewManager() *Manager {
	return &Manager{notifiers: make(map[string]Notifier)}
}

func (m *Manager) Register(n Notifier) {
	m.notifiers[n.Name()] = n
}

func (m *Manager) Get(name string) Notifier {
	return m.notifiers[name]
}

func (m *Manager) NotifyAll(alert Alert) []error {
	var errs []error
	for _, n := range m.notifiers {
		if err := n.Notify(alert); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Name(), err))
		}
	}
	return errs
}

func (m *Manager) NotifyNames(alert Alert, names []string) []error {
	var errs []error
	for _, name := range names {
		if n, ok := m.notifiers[name]; ok {
			if err := n.Notify(alert); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
			}
		}
	}
	return errs
}

type AlertDiffDetails struct {
	Path          string `json:"path"`
	ChangeType    string `json:"change_type"`
	OldHash       string `json:"old_hash,omitempty"`
	NewHash       string `json:"new_hash,omitempty"`
	OldSize       int64  `json:"old_size,omitempty"`
	NewSize       int64  `json:"new_size,omitempty"`
}

func MakeTamperAlert(ruleID, ruleName string, details []AlertDiffDetails) Alert {
	msg := fmt.Sprintf("检测到 %d 个文件变更", len(details))
	if len(details) > 0 {
		types := make(map[string]int)
		for _, d := range details {
			types[d.ChangeType]++
		}
		parts := make([]string, 0)
		for t, c := range types {
			parts = append(parts, fmt.Sprintf("%s: %d", t, c))
		}
		msg += " (" + fmt.Sprint(parts) + ")"
	}
	return Alert{
		RuleID:    ruleID,
		RuleName:  ruleName,
		Level:     LevelCrit,
		Timestamp: time.Now(),
		Message:   msg,
		Details:   details,
	}
}
