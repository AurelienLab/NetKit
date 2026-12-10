// Package update checks GitHub Releases for a newer NetKit and installs it.
package update

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/creativeprojects/go-selfupdate"
)

// Info describes the outcome of an update check.
type Info struct {
	Current   string    `json:"current"`
	Latest    string    `json:"latest"`
	Available bool      `json:"available"`
	URL       string    `json:"url"`
	Notes     string    `json:"notes"`
	Error     string    `json:"error"`
	CheckedAt time.Time `json:"checkedAt"`
}

// ErrNoRepo is returned when no GitHub repository is configured.
var ErrNoRepo = errors.New("aucun dépôt configuré")

// Settings is what the updater reads from the app config.
type Settings struct {
	Repo  string // "owner/name"
	Token string // optional, for private repositories
}

// Updater checks and applies updates for the running version.
type Updater struct {
	current  string
	settings func() Settings
}

func New(current string, settings func() Settings) *Updater {
	return &Updater{current: current, settings: settings}
}

// IsDev tells whether the version is a development build that never updates.
func IsDev(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || strings.EqualFold(v, "dev") {
		return true
	}
	_, err := semver.NewVersion(v)
	return err != nil
}

func normRepo(repo string) string {
	repo = strings.TrimSpace(repo)
	repo = strings.TrimPrefix(repo, "https://")
	repo = strings.TrimPrefix(repo, "github.com/")
	return strings.Trim(strings.TrimSuffix(repo, ".git"), "/")
}

func (u *Updater) newUpdater(s Settings) (*selfupdate.Updater, selfupdate.RepositorySlug, error) {
	repo := normRepo(s.Repo)
	if repo == "" {
		return nil, selfupdate.RepositorySlug{}, ErrNoRepo
	}
	if strings.Count(repo, "/") != 1 {
		return nil, selfupdate.RepositorySlug{}, fmt.Errorf("dépôt invalide : %q (attendu : propriétaire/nom)", s.Repo)
	}
	src, err := selfupdate.NewGitHubSource(selfupdate.GitHubConfig{APIToken: strings.TrimSpace(s.Token)})
	if err != nil {
		return nil, selfupdate.RepositorySlug{}, err
	}
	up, err := selfupdate.NewUpdater(selfupdate.Config{Source: src})
	if err != nil {
		return nil, selfupdate.RepositorySlug{}, err
	}
	return up, selfupdate.ParseSlug(repo), nil
}

// Check looks for the latest release. It never panics and reports problems
// in Info.Error. No network call happens when no repository is configured.
func (u *Updater) Check(ctx context.Context) Info {
	info := Info{Current: u.current, CheckedAt: time.Now()}
	up, slug, err := u.newUpdater(u.settings())
	if err != nil {
		info.Error = err.Error()
		return info
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rel, found, err := up.DetectLatest(ctx, slug)
	if err != nil {
		info.Error = "vérification impossible : " + err.Error()
		return info
	}
	if !found {
		info.Error = "aucune version publiée pour " + runtime.GOOS + "/" + runtime.GOARCH
		return info
	}
	info.Latest = rel.Version()
	info.URL = rel.URL
	info.Notes = rel.ReleaseNotes
	if !IsDev(u.current) {
		info.Available = rel.GreaterThan(strings.TrimPrefix(strings.TrimSpace(u.current), "v"))
	}
	return info
}

// Apply downloads the latest release and replaces the running executable.
// The caller asks the user to relaunch afterwards.
func (u *Updater) Apply(ctx context.Context) error {
	if IsDev(u.current) {
		return errors.New("version de développement : mise à jour désactivée")
	}
	up, slug, err := u.newUpdater(u.settings())
	if err != nil {
		return err
	}
	rel, found, err := up.DetectLatest(ctx, slug)
	if err != nil {
		return fmt.Errorf("vérification impossible : %w", err)
	}
	if !found {
		return errors.New("aucune version publiée pour cette plateforme")
	}
	if !rel.GreaterThan(strings.TrimPrefix(strings.TrimSpace(u.current), "v")) {
		return errors.New("NetKit est déjà à jour")
	}
	exe, err := selfupdate.ExecutablePath()
	if err != nil {
		return fmt.Errorf("exécutable introuvable : %w", err)
	}
	if err := up.UpdateTo(ctx, rel, exe); err != nil {
		return fmt.Errorf("mise à jour échouée : %w", err)
	}
	if runtime.GOOS == "darwin" {
		resign(exe)
	}
	return nil
}

// AppBundle returns the enclosing .app of a macOS executable, or "".
func AppBundle(exe string) string {
	for dir := filepath.Dir(exe); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if strings.HasSuffix(dir, ".app") {
			return dir
		}
	}
	return ""
}

// resign re-applies an ad hoc signature so Gatekeeper accepts the modified bundle.
// Errors (including a missing codesign) are ignored on purpose.
func resign(exe string) {
	target := AppBundle(exe)
	if target == "" {
		target = exe
	}
	path, err := exec.LookPath("codesign")
	if err != nil {
		return
	}
	_ = exec.Command(path, "--force", "--deep", "--sign", "-", target).Run()
}
