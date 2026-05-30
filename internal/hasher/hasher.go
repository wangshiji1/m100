package hasher

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"io"
	"os"
)

type Algorithm string

const (
	MD5    Algorithm = "md5"
	SHA1   Algorithm = "sha1"
	SHA256 Algorithm = "sha256"
	SHA512 Algorithm = "sha512"
)

var SupportedAlgorithms = []Algorithm{MD5, SHA1, SHA256, SHA512}

func ParseAlgorithm(s string) (Algorithm, bool) {
	a := Algorithm(s)
	for _, sa := range SupportedAlgorithms {
		if a == sa {
			return a, true
		}
	}
	return "", false
}

func newHash(algo Algorithm) hash.Hash {
	switch algo {
	case MD5:
		return md5.New()
	case SHA1:
		return sha1.New()
	case SHA256:
		return sha256.New()
	case SHA512:
		return sha512.New()
	default:
		return sha256.New()
	}
}

type FileHash struct {
	Path     string    `json:"path"`
	Algo     Algorithm `json:"algorithm"`
	Hash     string    `json:"hash"`
	Size     int64     `json:"size"`
	ModTime  string    `json:"mod_time,omitempty"`
	Error    string    `json:"error,omitempty"`
}

func HashFile(path string, algo Algorithm) (*FileHash, error) {
	fh := &FileHash{
		Path: path,
		Algo: algo,
	}

	f, err := os.Open(path)
	if err != nil {
		fh.Error = err.Error()
		return fh, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		fh.Error = err.Error()
		return fh, err
	}
	fh.Size = info.Size()
	fh.ModTime = info.ModTime().Format("2006-01-02T15:04:05Z07:00")

	h := newHash(algo)
	if _, err := io.Copy(h, f); err != nil {
		fh.Error = err.Error()
		return fh, err
	}

	fh.Hash = hex.EncodeToString(h.Sum(nil))
	return fh, nil
}

func HashFileMulti(path string, algos []Algorithm) (*FileHashMulti, error) {
	result := &FileHashMulti{
		Path:  path,
		Hashes: make(map[Algorithm]string),
	}

	f, err := os.Open(path)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	result.Size = info.Size()
	result.ModTime = info.ModTime().Format("2006-01-02T15:04:05Z07:00")

	writers := make([]io.Writer, len(algos))
	hashers := make([]hash.Hash, len(algos))
	for i, algo := range algos {
		h := newHash(algo)
		hashers[i] = h
		writers[i] = h
	}

	multi := io.MultiWriter(writers...)
	if _, err := io.Copy(multi, f); err != nil {
		result.Error = err.Error()
		return result, err
	}

	for i, algo := range algos {
		result.Hashes[algo] = hex.EncodeToString(hashers[i].Sum(nil))
	}

	return result, nil
}

type FileHashMulti struct {
	Path   string             `json:"path"`
	Hashes map[Algorithm]string `json:"hashes"`
	Size   int64              `json:"size"`
	ModTime string            `json:"mod_time,omitempty"`
	Error  string             `json:"error,omitempty"`
}
