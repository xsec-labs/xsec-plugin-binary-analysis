package runtime

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxExtractFileBytes = 256 * 1024 * 1024
	extractDirPerm      = 0o755
)

// VerifyFileSHA256 fails unless the file has this SHA-256.
func VerifyFileSHA256(path, expectedHex string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open archive for checksum: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash archive: %w", err)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(expectedHex)) {
		return fmt.Errorf("SHA-256 mismatch: expected %s, got %s", expectedHex, actual)
	}
	return nil
}

// ExtractTarGz unpacks an archive with one top directory into destDir, without that directory.
func ExtractTarGz(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open tar.gz: %w", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			return nil
		}
		if nextErr != nil {
			return fmt.Errorf("read tar entry: %w", nextErr)
		}
		if err := writeTarEntry(destDir, hdr, tr); err != nil {
			return err
		}
	}
}

func writeTarEntry(destDir string, hdr *tar.Header, r io.Reader) error {
	rel, ok := stripLeadingSegment(hdr.Name)
	if !ok {
		return nil
	}
	target, err := safeJoin(destDir, rel)
	if err != nil {
		return err
	}
	switch hdr.Typeflag {
	case tar.TypeDir:
		return os.MkdirAll(target, extractDirPerm)
	case tar.TypeReg:
		return copyBoundedFile(target, r, os.FileMode(hdr.Mode)&0o777)
	case tar.TypeSymlink:
		return createSafeSymlink(destDir, target, hdr.Linkname)
	default:
		return nil
	}
}

// ExtractZip unpacks an archive with one top directory into destDir, without that directory.
func ExtractZip(archivePath, destDir string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()
	for _, entry := range zr.File {
		if err := writeZipEntry(destDir, entry); err != nil {
			return err
		}
	}
	return nil
}

func writeZipEntry(destDir string, entry *zip.File) error {
	rel, ok := stripLeadingSegment(entry.Name)
	if !ok {
		return nil
	}
	target, err := safeJoin(destDir, rel)
	if err != nil {
		return err
	}
	if entry.FileInfo().IsDir() {
		return os.MkdirAll(target, extractDirPerm)
	}
	rc, err := entry.Open()
	if err != nil {
		return fmt.Errorf("open zip member %s: %w", entry.Name, err)
	}
	defer rc.Close()
	return copyBoundedFile(target, rc, entry.Mode()&0o777)
}

func copyBoundedFile(target string, r io.Reader, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(target), extractDirPerm); err != nil {
		return fmt.Errorf("create parent dir: %w", err)
	}
	if mode == 0 {
		mode = 0o644
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("create extracted file %s: %w", target, err)
	}
	n, err := io.Copy(out, io.LimitReader(r, maxExtractFileBytes+1))
	closeErr := out.Close()
	if err != nil {
		return fmt.Errorf("write extracted file %s: %w", target, err)
	}
	if closeErr != nil {
		return fmt.Errorf("close extracted file %s: %w", target, closeErr)
	}
	if n > maxExtractFileBytes {
		return fmt.Errorf("extracted file %s exceeds %d bytes", target, maxExtractFileBytes)
	}
	return nil
}

func createSafeSymlink(destDir, target, linkname string) error {
	if filepath.IsAbs(linkname) {
		return fmt.Errorf("archive symlink %s uses absolute target", target)
	}
	resolved := filepath.Clean(filepath.Join(filepath.Dir(target), linkname))
	if _, err := safeJoin(destDir, mustRel(destDir, resolved)); err != nil {
		return fmt.Errorf("archive symlink escapes destination: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(target), extractDirPerm); err != nil {
		return err
	}
	_ = os.Remove(target)
	return os.Symlink(linkname, target)
}

func stripLeadingSegment(raw string) (string, bool) {
	cleaned := strings.TrimPrefix(filepath.ToSlash(raw), "./")
	idx := strings.IndexByte(cleaned, '/')
	if idx < 0 || idx+1 >= len(cleaned) {
		return "", false
	}
	rest := strings.TrimPrefix(cleaned[idx+1:], "/")
	if rest == "" {
		return "", false
	}
	return rest, true
}

func safeJoin(base, rel string) (string, error) {
	cleanBase := filepath.Clean(base)
	target := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(rel)))
	prefix := cleanBase + string(os.PathSeparator)
	if target != cleanBase && !strings.HasPrefix(target, prefix) {
		return "", fmt.Errorf("archive path escapes destination: %s", rel)
	}
	return target, nil
}

func mustRel(base, target string) string {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return ".."
	}
	return filepath.ToSlash(rel)
}
