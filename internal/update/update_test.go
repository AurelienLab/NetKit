package update

import (
	"context"
	"testing"
)

func TestCheckWithoutRepoMakesNoCall(t *testing.T) {
	u := New("1.0.0", func() Settings { return Settings{} })
	info := u.Check(context.Background())
	if info.Error != "aucun dépôt configuré" || info.Available || info.Current != "1.0.0" {
		t.Errorf("info: %+v", info)
	}
}

func TestApplyDev(t *testing.T) {
	u := New("dev", func() Settings { return Settings{Repo: "owner/name"} })
	if err := u.Apply(context.Background()); err == nil {
		t.Error("dev build must refuse to update")
	}
}

func TestIsDev(t *testing.T) {
	for v, want := range map[string]bool{"dev": true, "": true, "1.2.3": false, "v1.2.3": false, "abc": true} {
		if IsDev(v) != want {
			t.Errorf("IsDev(%q) != %v", v, want)
		}
	}
}

func TestAppBundle(t *testing.T) {
	if got := AppBundle("/Applications/NetKit.app/Contents/MacOS/NetKit"); got != "/Applications/NetKit.app" {
		t.Errorf("got %q", got)
	}
	if got := AppBundle("/usr/local/bin/netkit"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestNormRepo(t *testing.T) {
	if normRepo(" https://github.com/me/NetKit.git ") != "me/NetKit" {
		t.Error("normRepo")
	}
}
