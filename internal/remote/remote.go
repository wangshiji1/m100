package remote

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fohash/fohash/internal/hasher"
	"golang.org/x/crypto/ssh"
)

type SSHConfig struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	User       string `json:"user"`
	Password   string `json:"password,omitempty"`
	KeyPath    string `json:"key_path,omitempty"`
	Timeout    int    `json:"timeout,omitempty"`
	MaxRetries int    `json:"max_retries,omitempty"`
	RetryDelay int    `json:"retry_delay,omitempty"`
}

type RemoteFileHash struct {
	Path    string           `json:"path"`
	Algo    hasher.Algorithm `json:"algorithm"`
	Hash    string           `json:"hash"`
	Size    int64            `json:"size"`
	ModTime string           `json:"mod_time,omitempty"`
	Error   string           `json:"error,omitempty"`
}

type RemoteScanResult struct {
	Root   string            `json:"root"`
	Algo   hasher.Algorithm  `json:"algorithm"`
	Files  []*RemoteFileHash `json:"files"`
	Total  int               `json:"total"`
	Failed int               `json:"failed"`
}

type SSHPool struct {
	config  *SSHConfig
	clients chan *ssh.Client
	mu      sync.Mutex
}

func NewSSHPool(cfg *SSHConfig, size int) (*SSHPool, error) {
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 3
	}
	if cfg.RetryDelay == 0 {
		cfg.RetryDelay = 2
	}

	pool := &SSHPool{
		config:  cfg,
		clients: make(chan *ssh.Client, size),
	}

	for i := 0; i < size; i++ {
		client, err := dialSSHWithRetry(cfg)
		if err != nil {
			pool.Close()
			return nil, err
		}
		pool.clients <- client
	}

	return pool, nil
}

func (p *SSHPool) Get() (*ssh.Client, error) {
	select {
	case client := <-p.clients:
		return client, nil
	default:
		return dialSSHWithRetry(p.config)
	}
}

func (p *SSHPool) Put(client *ssh.Client) {
	select {
	case p.clients <- client:
	default:
		client.Close()
	}
}

func (p *SSHPool) Close() {
	close(p.clients)
	for client := range p.clients {
		client.Close()
	}
}

func dialSSHWithRetry(config *SSHConfig) (*ssh.Client, error) {
	var lastErr error
	delay := time.Duration(config.RetryDelay) * time.Second

	for i := 0; i <= config.MaxRetries; i++ {
		client, err := sshClient(config)
		if err == nil {
			return client, nil
		}
		lastErr = err
		if i < config.MaxRetries {
			time.Sleep(delay)
			delay *= 2
		}
	}
	return nil, fmt.Errorf("after %d retries: %w", config.MaxRetries, lastErr)
}

func sshClient(config *SSHConfig) (*ssh.Client, error) {
	timeout := time.Duration(config.Timeout) * time.Second
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	sshConfig := &ssh.ClientConfig{
		User:            config.User,
		Timeout:         timeout,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	if config.KeyPath != "" {
		key, err := os.ReadFile(config.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("read private key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		sshConfig.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	} else if config.Password != "" {
		sshConfig.Auth = []ssh.AuthMethod{ssh.Password(config.Password)}
	}

	addr := fmt.Sprintf("%s:%d", config.Host, config.Port)
	if config.Port == 0 {
		addr = fmt.Sprintf("%s:22", config.Host)
	}

	return ssh.Dial("tcp", addr, sshConfig)
}

func runCommandWithRetry(ctx context.Context, client *ssh.Client, cmd string, retries int, delaySec int) ([]byte, error) {
	var lastErr error
	delay := time.Duration(delaySec) * time.Second
	if delaySec == 0 {
		delay = 2 * time.Second
	}
	if retries == 0 {
		retries = 3
	}

	for i := 0; i <= retries; i++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		session, err := client.NewSession()
		if err != nil {
			lastErr = err
			time.Sleep(delay)
			delay *= 2
			continue
		}

		output, err := session.CombinedOutput(cmd)
		session.Close()

		if err == nil {
			return output, nil
		}
		lastErr = fmt.Errorf("%s: %s", err, string(output))

		if i < retries {
			time.Sleep(delay)
			delay *= 2
		}
	}
	return nil, fmt.Errorf("after %d retries: %w", retries, lastErr)
}

func algoCmdFlag(algo hasher.Algorithm) string {
	switch algo {
	case hasher.MD5:
		return "md5sum"
	case hasher.SHA1:
		return "sha1sum"
	case hasher.SHA256:
		return "sha256sum"
	case hasher.SHA512:
		return "sha512sum"
	default:
		return "sha256sum"
	}
}

func parseChecksumLineGNU(line, root string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", false
	}

	for _, hashLen := range []int{128, 64, 40, 32} {
		if len(line) < hashLen+2 {
			continue
		}
		hash := line[:hashLen]
		sep := line[hashLen : hashLen+2]
		if sep == "  " || sep == " *" {
			path := strings.TrimSpace(line[hashLen+2:])
			return hash, path, true
		}
	}
	return "", "", false
}

func HashRemoteFile(config *SSHConfig, remotePath string, algo hasher.Algorithm) (*RemoteFileHash, error) {
	result := &RemoteFileHash{
		Path: remotePath,
		Algo: algo,
	}

	client, err := dialSSHWithRetry(config)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	defer client.Close()

	ctx := context.Background()
	cmd := fmt.Sprintf("%s -b -- '%s' 2>&1", algoCmdFlag(algo), strings.ReplaceAll(remotePath, "'", "'\\''"))
	output, err := runCommandWithRetry(ctx, client, cmd, config.MaxRetries, config.RetryDelay)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}

	lines := strings.SplitN(strings.TrimSpace(string(output)), "\n", 2)
	if len(lines) > 0 {
		hash, _, ok := parseChecksumLineGNU(lines[0], "")
		if ok {
			result.Hash = hash
		}
	}

	result.ModTime = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	return result, nil
}

func ScanRemoteDirectory(config *SSHConfig, remotePath string, algo hasher.Algorithm) (*RemoteScanResult, error) {
	result := &RemoteScanResult{
		Root:  remotePath,
		Algo:  algo,
		Files: make([]*RemoteFileHash, 0, 1024),
	}

	client, err := dialSSHWithRetry(config)
	if err != nil {
		return result, err
	}
	defer client.Close()

	ctx := context.Background()
	cleanPath := strings.ReplaceAll(remotePath, "'", "'\\''")
	cmd := fmt.Sprintf(
		"cd '%s' 2>/dev/null && find . -type f -print0 2>/dev/null | xargs -0 -r %s -b 2>/dev/null",
		cleanPath, algoCmdFlag(algo),
	)

	output, err := runCommandWithRetry(ctx, client, cmd, config.MaxRetries, config.RetryDelay)
	if err != nil {
		cmd = fmt.Sprintf("find '%s' -type f -exec %s -b {} \\; 2>/dev/null", cleanPath, algoCmdFlag(algo))
		output, err = runCommandWithRetry(ctx, client, cmd, config.MaxRetries, config.RetryDelay)
		if err != nil {
			result.Failed = 1
			result.Files = append(result.Files, &RemoteFileHash{
				Path:  remotePath,
				Algo:  algo,
				Error: err.Error(),
			})
			return result, err
		}
	}

	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		hash, rawPath, ok := parseChecksumLineGNU(line, remotePath)
		if !ok {
			continue
		}

		rel := rawPath
		if strings.HasPrefix(rawPath, "./") {
			rel = rawPath[2:]
		} else if strings.HasPrefix(rawPath, remotePath) {
			rel, _ = filepath.Rel(remotePath, rawPath)
		}
		rel = filepath.ToSlash(rel)

		fh := &RemoteFileHash{
			Path: rel,
			Algo: algo,
			Hash: hash,
		}

		result.Files = append(result.Files, fh)
		result.Total++
	}

	return result, nil
}

func DownloadRemoteFile(config *SSHConfig, remotePath, localPath string) error {
	return DownloadRemoteFileResume(config, remotePath, localPath, 0)
}

func DownloadRemoteFileResume(config *SSHConfig, remotePath, localPath string, offset int64) error {
	client, err := dialSSHWithRetry(config)
	if err != nil {
		return err
	}
	defer client.Close()

	ctx := context.Background()
	return downloadWithRetry(ctx, client, remotePath, localPath, offset, config.MaxRetries, config.RetryDelay)
}

func downloadWithRetry(ctx context.Context, client *ssh.Client, remotePath, localPath string, offset int64, retries, delaySec int) error {
	var lastErr error
	delay := time.Duration(delaySec) * time.Second
	if delaySec == 0 {
		delay = 2 * time.Second
	}
	if retries == 0 {
		retries = 3
	}

	currentOffset := offset
	chunkSize := int64(4 * 1024 * 1024)

	for i := 0; i <= retries; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		session, err := client.NewSession()
		if err != nil {
			lastErr = err
			time.Sleep(delay)
			delay *= 2
			continue
		}

		var cmd string
		if currentOffset > 0 {
			cmd = fmt.Sprintf("dd if='%s' bs=%d skip=%d 2>/dev/null",
				strings.ReplaceAll(remotePath, "'", "'\\''"),
				chunkSize, currentOffset/chunkSize,
			)
		} else {
			cmd = fmt.Sprintf("cat '%s' 2>/dev/null", strings.ReplaceAll(remotePath, "'", "'\\''"))
		}

		r, err := session.StdoutPipe()
		if err != nil {
			session.Close()
			lastErr = err
			continue
		}

		if err := session.Start(cmd); err != nil {
			session.Close()
			lastErr = err
			continue
		}

		if currentOffset == 0 {
			if err := os.MkdirAll(filepath.Dir(localPath), 0755); err != nil {
				session.Close()
				return err
			}
		}

		flag := os.O_CREATE | os.O_WRONLY
		if currentOffset > 0 {
			flag |= os.O_APPEND
		} else {
			flag |= os.O_TRUNC
		}

		f, err := os.OpenFile(localPath, flag, 0644)
		if err != nil {
			session.Close()
			return err
		}

		buf := make([]byte, 128*1024)
		written := int64(0)
		var readErr error

		for {
			n, err := r.Read(buf)
			if n > 0 {
				if _, wErr := f.Write(buf[:n]); wErr != nil {
					readErr = wErr
					break
				}
				written += int64(n)
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				readErr = err
				break
			}
		}

		f.Close()
		waitErr := session.Wait()
		session.Close()

		if readErr == nil && waitErr == nil {
			return nil
		}

		currentOffset += written
		if readErr != nil {
			lastErr = readErr
		} else {
			lastErr = waitErr
		}

		if i < retries {
			time.Sleep(delay)
			delay *= 2
		}
	}

	return fmt.Errorf("after %d retries: %w", retries, lastErr)
}

func CopyReader(w io.Writer, r io.Reader, bufSize int) (int64, error) {
	buf := make([]byte, bufSize)
	total := int64(0)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			nw, ew := w.Write(buf[:n])
			if nw > 0 {
				total += int64(nw)
			}
			if ew != nil {
				return total, ew
			}
			if n != nw {
				return total, io.ErrShortWrite
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

type ProgressReader struct {
	r io.Reader
	n int64
}

func (pr *ProgressReader) Read(p []byte) (int, error) {
	n, err := pr.r.Read(p)
	pr.n += int64(n)
	return n, err
}

func (pr *ProgressReader) N() int64 { return pr.n }

func ParseChecksumOutput(data []byte, root string) map[string]string {
	result := make(map[string]string)
	lines := bytes.Split(data, []byte("\n"))
	for _, line := range lines {
		hash, path, ok := parseChecksumLineGNU(string(line), root)
		if ok {
			if strings.HasPrefix(path, "./") {
				path = path[2:]
			}
			result[filepath.ToSlash(path)] = hash
		}
	}
	return result
}
