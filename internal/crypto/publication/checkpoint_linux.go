package publication

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	checkpointFile = "controller-publication.json"
	// Leave room for base64 of the bounded envelope, WASM and journal,
	// including separate padding for each field, plus metadata.
	maxStateBytes = (MaxProjectedBytes+4)/3*4 + 4096
)

var (
	ErrState     = errors.New("invalid controller publication checkpoint state")
	ErrClosed    = errors.New("controller publication checkpoint store closed")
	ErrNoCommit  = errors.New("no committed controller publication")
	ErrNoJournal = errors.New("reserved publication has no retained journal; supply independently saved exact bytes")
)

type checkpointState struct {
	Version       int        `json:"version"`
	Floor         Checkpoint `json:"floor"`
	TrustRevision uint64     `json:"trustRevision"`
	TrustID       string     `json:"trustID"`
	Envelope      []byte     `json:"envelope,omitempty"`
	WASM          []byte     `json:"wasm,omitempty"`
	Journal       []byte     `json:"journal,omitempty"`
}

type checkpointRecord struct {
	State  checkpointState `json:"state"`
	SHA256 string          `json:"sha256"`
}

// CheckpointStore holds the durable publication floor, exact committed artifact,
// and operator trust mark in one record. Use a dedicated private directory on
// trusted local storage that supports flock, atomic rename and fsync and is
// never restored with the controller datastore. It does not activate an evaluator.
type CheckpointStore struct {
	mu       sync.Mutex
	root     *os.Root
	dir      *os.File
	state    checkpointState
	fault    error
	syncDir  func() error
	syncFile func(*os.File) error
}

// EnrollCheckpointStore is an explicit administrative operation. A failed
// OpenCheckpointStore must never cause automatic enrollment. minimum is the
// independently established enrollment sequence, not a value from the volume.
func EnrollCheckpointStore(dir string, trust TrustRevision, minimum uint64) (*CheckpointStore, error) {
	if minimum == 0 || trust.revision == 0 {
		return nil, ErrState
	}
	s, err := lockCheckpointDir(dir)
	if err != nil {
		return nil, err
	}
	if _, err := s.root.Lstat(checkpointFile); !errors.Is(err, os.ErrNotExist) {
		_ = s.Close()
		if err == nil {
			return nil, fmt.Errorf("%w: already enrolled", ErrState)
		}
		return nil, err
	}
	state := checkpointState{Version: 1, Floor: Checkpoint{Target: trust.trust.Target, Era: trust.trust.Era, Sequence: minimum},
		TrustRevision: trust.revision, TrustID: trust.id}
	if err := s.write(state); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// OpenCheckpointStore recovers the durable floor without accepting any newly
// supplied trust. Call InstallTrust with current operator configuration before
// using a recovered publication. A missing checkpoint requires re-enrollment.
func OpenCheckpointStore(dir string, target Target) (*CheckpointStore, error) {
	s, err := lockCheckpointDir(dir)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*CheckpointStore, error) { _ = s.Close(); return nil, err }
	data, err := readRegularFileAt(s.dir, checkpointFile, maxStateBytes)
	if err != nil {
		return fail(fmt.Errorf("%w: read checkpoint: %w", ErrState, err))
	}
	var record checkpointRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return fail(ErrState)
	}
	canonical, err := encodeCheckpoint(record.State)
	if err != nil || !bytes.Equal(data, canonical) || !record.State.valid(target) {
		return fail(ErrState)
	}
	// The visible rename may have survived a failed directory sync in cache.
	// The record's data was synced before rename; require durable directory
	// metadata now before making its floor available to the caller.
	if err := s.syncDir(); err != nil {
		return fail(fmt.Errorf("%w: %w", ErrIndeterminate, err))
	}
	s.state = record.State
	return s, nil
}

func lockCheckpointDir(path string) (*CheckpointStore, error) {
	if path == "" {
		return nil, ErrState
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	dir, err := root.OpenFile(".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	info, err := dir.Stat()
	if err == nil && info.Mode().Perm() != 0o700 {
		err = fmt.Errorf("%w: checkpoint directory must have mode 0700", ErrState)
	}
	if err == nil {
		err = unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		_ = dir.Close()
		_ = root.Close()
		return nil, fmt.Errorf("lock checkpoint directory: %w", err)
	}
	return &CheckpointStore{root: root, dir: dir, syncDir: dir.Sync, syncFile: (*os.File).Sync}, nil
}

func (s checkpointState) valid(target Target) bool {
	if !target.valid() || (s.Version != 1 && s.Version != 2) || s.Floor.Target != target || !token(s.Floor.Era, 128) ||
		s.Floor.Sequence == 0 || s.TrustRevision == 0 || !validDigest(s.TrustID) {
		return false
	}
	if (s.Version == 2) != (len(s.Journal) > 0) {
		return false
	}
	if s.Floor.ID == "" {
		return len(s.Envelope) == 0 && len(s.WASM) == 0 && len(s.Journal) == 0
	}
	return len(s.Envelope) != 0 && len(s.WASM) != 0 && withinBudget(len(s.Envelope), len(s.WASM), len(s.Journal)) &&
		validDigest(s.Floor.ID) && digest(s.Envelope) == s.Floor.ID
}

func encodeCheckpoint(state checkpointState) ([]byte, error) {
	data, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	return json.Marshal(checkpointRecord{State: state, SHA256: digest(data)})
}

func (s *CheckpointStore) writable() error {
	if s.dir == nil {
		return ErrClosed
	}
	return s.fault
}

// InstallTrust persists a monotonic trust mark before the supplied trust can
// be used. Same-revision changes are rejected, and changing recovery era
// requires a separate operator-authorized recovery protocol. The caller must
// serialize this operation and any active evaluator changes with policy commit.
func (s *CheckpointStore) InstallTrust(trust TrustRevision) (Checkpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return Checkpoint{}, err
	}
	state := s.state
	if trust.trust.Target != state.Floor.Target || trust.trust.Era != state.Floor.Era || trust.revision < state.TrustRevision ||
		(trust.revision == state.TrustRevision && trust.id != state.TrustID) {
		return Checkpoint{}, ErrTrust
	}
	if trust.revision > state.TrustRevision {
		state.TrustRevision, state.TrustID = trust.revision, trust.id
		if err := s.write(state); err != nil {
			return Checkpoint{}, err
		}
	}
	return state.Floor, nil
}

// Recover re-verifies the exact durable publication under the currently
// installed trust. A caller must recheck runtime compatibility before use.
func (s *CheckpointStore) Recover(trust TrustRevision) (Verified, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recover(trust, false, nil)
}

// RecoverReservation verifies the entire writer reservation against the
// installed trust without altering the ledger. Legacy v1 reservations require
// the independently saved journal; it cannot override bytes in a v2 record.
func (s *CheckpointStore) RecoverReservation(trust TrustRevision, legacyJournal []byte) (Verified, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recover(trust, true, legacyJournal)
}

// ReadSavedJournal reads bounded operator-supplied bytes. The file is not
// trusted until RecoverReservation verifies it against the existing floor.
func ReadSavedJournal(path string) ([]byte, error) {
	dir, err := os.OpenFile(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return readRegularFileAt(dir, filepath.Base(path), MaxSnapshotBytes)
}

func (s *CheckpointStore) recover(trust TrustRevision, reservation bool, legacyJournal []byte) (Verified, error) {
	if err := s.writable(); err != nil {
		return Verified{}, err
	}
	state := s.state
	if trust.revision != state.TrustRevision || trust.id != state.TrustID {
		return Verified{}, ErrTrust
	}
	if state.Floor.ID == "" {
		return Verified{}, ErrNoCommit
	}
	var v Verified
	var err error
	if reservation {
		journal := state.Journal
		if state.Version == 1 {
			journal = legacyJournal
		} else if len(legacyJournal) != 0 {
			return Verified{}, fmt.Errorf("%w: journal override is only for v1 reservations", ErrState)
		}
		if len(journal) == 0 {
			return Verified{}, ErrNoJournal
		}
		v, err = Verify(state.Envelope, state.WASM, journal, trust.trust, state.Floor)
	} else {
		v, err = VerifyArtifact(state.Envelope, state.WASM, trust.trust, state.Floor)
	}
	if err != nil {
		return Verified{}, err
	}
	if v.Checkpoint() != state.Floor {
		return Verified{}, ErrState
	}
	return v, nil
}

// Commit atomically persists the floor and the bytes needed to recover the
// candidate without the projection. Use after preparation and compatibility
// checks and before live activation. A failed or uncertain commit must not be
// acknowledged.
func (s *CheckpointStore) Commit(v Verified, trust TrustRevision) error {
	return s.commit(v, trust, false)
}

// Reserve commits a verified controller publication and its journal before
// the API write. Nodes use Commit, which never stores a journal.
func (s *CheckpointStore) Reserve(v Verified, trust TrustRevision) error {
	if len(v.journal) == 0 {
		return ErrNoJournal
	}
	return s.commit(v, trust, true)
}

func (s *CheckpointStore) commit(v Verified, trust TrustRevision, reservation bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return err
	}
	state := s.state
	if !reservation && state.Version == 2 {
		return ErrState
	}
	if trust.revision != state.TrustRevision || trust.id != state.TrustID {
		return ErrTrust
	}
	next := v.Checkpoint()
	if next.Target != state.Floor.Target || next.Era != state.Floor.Era {
		return ErrTarget
	}
	key := trust.trust.Keys[v.publication.KeyID]
	if len(key) != ed25519.PublicKeySize || !bytes.Equal(key, v.signer[:]) {
		return ErrTrust
	}
	if !validDigest(next.ID) || next.Sequence < state.Floor.Sequence ||
		(next.Sequence == state.Floor.Sequence && state.Floor.ID != "" && next.ID != state.Floor.ID) {
		return ErrReplay
	}
	if next == state.Floor {
		if !bytes.Equal(state.Envelope, v.wire) || !bytes.Equal(state.WASM, v.wasm) {
			return ErrState
		}
		if !reservation || state.Version == 2 {
			return nil
		}
	}
	state.Floor = next
	state.Envelope, state.WASM = v.wire, v.wasm
	if reservation {
		state.Version, state.Journal = 2, v.journal
	}
	return s.write(state)
}

func (s *CheckpointStore) write(state checkpointState) error {
	data, err := encodeCheckpoint(state)
	if err != nil {
		return err
	}
	if len(data) > maxStateBytes {
		return ErrState
	}
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	temp := ".publication-" + hex.EncodeToString(suffix[:])
	f, err := s.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = s.root.Remove(temp) }()
	_, err = f.Write(data)
	if err == nil {
		err = s.syncFile(f)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := s.root.Rename(temp, checkpointFile); err != nil {
		return err
	}
	if err := s.syncDir(); err != nil {
		s.fault = fmt.Errorf("%w: %w", ErrIndeterminate, err)
		return s.fault
	}
	s.state = state
	return nil
}

func (s *CheckpointStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == nil {
		return nil
	}
	err := errors.Join(s.root.Close(), s.dir.Close())
	s.dir = nil
	return err
}
