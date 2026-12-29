package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	evidenceDirName = "evidence"
	recordsDirName  = "records"
	indexFileName   = "index.json"
	dirPerm         = 0o700
	filePerm        = 0o600
	maxRecords      = 200
	idHexLen        = 12
	maxSummaryRunes = 400
)

// RecordSummary describes one archived REA analysis/tool output for the Workbench UI.
type RecordSummary struct {
	ID           string `json:"id"`
	Tool         string `json:"tool"`
	Target       string `json:"target,omitempty"`
	Provider     string `json:"provider,omitempty"`
	REAVersion   string `json:"reaVersion,omitempty"`
	Status       string `json:"status"`
	Summary      string `json:"summary"`
	EvidenceFile string `json:"evidenceFile"`
	REAEvidenceID string `json:"reaEvidenceId,omitempty"`
	UnknownCount int    `json:"unknownCount,omitempty"`
	CreatedAt    string `json:"createdAt"`
}

// SaveInput provides data to persist one analysis result.
type SaveInput struct {
	Tool          string
	Target        string
	Provider      string
	REAVersion    string
	Status        string
	Summary       string
	REAEvidenceID string
	UnknownCount  int
	Payload       json.RawMessage
}

// Store persists REA investigation records under PLUGIN_DATA/evidence.
type Store struct {
	mu         sync.Mutex
	rootDir    string
	recordsDir string
	indexPath  string
}

// NewStore prepares an evidence Store rooted at dataDir/evidence.
func NewStore(dataDir string) (*Store, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, errors.New("evidence: data directory is required")
	}
	root := filepath.Join(trimmed, evidenceDirName)
	records := filepath.Join(root, recordsDirName)
	if err := os.MkdirAll(records, dirPerm); err != nil {
		return nil, fmt.Errorf("evidence: create directory: %w", err)
	}
	return &Store{
		rootDir:    root,
		recordsDir: records,
		indexPath:  filepath.Join(root, indexFileName),
	}, nil
}

// Save writes the full payload JSON and appends a summary entry to index.json.
func (s *Store) Save(in SaveInput) (RecordSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(in.Tool) == "" {
		return RecordSummary{}, errors.New("evidence: tool name is required")
	}
	if len(in.Payload) == 0 {
		return RecordSummary{}, errors.New("evidence: payload is required")
	}
	now := time.Now().UTC()
	id := generateRecordID(in.Tool, in.Payload, now)
	filePath := filepath.Join(s.recordsDir, id+".json")
	if err := writeAtomic(filePath, in.Payload); err != nil {
		return RecordSummary{}, err
	}
	summary := RecordSummary{
		ID:            id,
		Tool:          in.Tool,
		Target:        strings.TrimSpace(in.Target),
		Provider:      strings.TrimSpace(in.Provider),
		REAVersion:    strings.TrimSpace(in.REAVersion),
		Status:        defaultStatus(in.Status),
		Summary:       truncateSummary(in.Summary),
		EvidenceFile:  filePath,
		REAEvidenceID: strings.TrimSpace(in.REAEvidenceID),
		UnknownCount:  in.UnknownCount,
		CreatedAt:     now.Format(time.RFC3339),
	}
	entries, err := s.loadIndexLocked()
	if err != nil {
		return RecordSummary{}, err
	}
	entries = append([]RecordSummary{summary}, entries...)
	if len(entries) > maxRecords {
		entries = entries[:maxRecords]
	}
	if err := s.saveIndexLocked(entries); err != nil {
		return RecordSummary{}, err
	}
	return summary, nil
}

// List returns archived summaries newest-first, optionally capped by limit.
func (s *Store) List(limit int) ([]RecordSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.loadIndexLocked()
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(entries) > limit {
		return slices.Clone(entries[:limit]), nil
	}
	return slices.Clone(entries), nil
}

// ReadPayload loads the raw JSON payload for a stored record ID.
func (s *Store) ReadPayload(id string) (RecordSummary, json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || strings.ContainsAny(trimmed, `/\..`) {
		return RecordSummary{}, nil, fmt.Errorf("evidence: invalid record id %q", id)
	}
	entries, err := s.loadIndexLocked()
	if err != nil {
		return RecordSummary{}, nil, err
	}
	for _, entry := range entries {
		if entry.ID == trimmed {
			raw, readErr := os.ReadFile(entry.EvidenceFile)
			if readErr != nil {
				return RecordSummary{}, nil, fmt.Errorf("evidence: read %s: %w", entry.ID, readErr)
			}
			return entry, json.RawMessage(raw), nil
		}
	}
	return RecordSummary{}, nil, fmt.Errorf("evidence: record %q not found", trimmed)
}

func (s *Store) loadIndexLocked() ([]RecordSummary, error) {
	raw, err := os.ReadFile(s.indexPath)
	if errors.Is(err, os.ErrNotExist) {
		return []RecordSummary{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("evidence: read index: %w", err)
	}
	var entries []RecordSummary
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("evidence: decode index: %w", err)
	}
	return entries, nil
}

func (s *Store) saveIndexLocked(entries []RecordSummary) error {
	encoded, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return fmt.Errorf("evidence: encode index: %w", err)
	}
	return writeAtomic(s.indexPath, append(encoded, '\n'))
}

func writeAtomic(path string, content []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, content, filePerm); err != nil {
		return fmt.Errorf("evidence: write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("evidence: commit %s: %w", path, err)
	}
	return nil
}

func generateRecordID(tool string, payload []byte, now time.Time) string {
	h := sha256.New()
	h.Write([]byte(tool))
	h.Write([]byte(now.Format(time.RFC3339Nano)))
	h.Write(payload)
	sum := hex.EncodeToString(h.Sum(nil))
	return fmt.Sprintf("rec_%d_%s", now.Unix(), sum[:idHexLen])
}

func defaultStatus(status string) string {
	if trimmed := strings.TrimSpace(status); trimmed != "" {
		return trimmed
	}
	return "completed"
}

func truncateSummary(text string) string {
	cleaned := strings.TrimSpace(text)
	runes := []rune(cleaned)
	if len(runes) <= maxSummaryRunes {
		return cleaned
	}
	return string(runes[:maxSummaryRunes]) + "…"
}
