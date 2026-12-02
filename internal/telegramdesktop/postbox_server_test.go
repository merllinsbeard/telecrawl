package telegramdesktop

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	postboxpkg "github.com/openclaw/telecrawl/internal/telegramdesktop/postbox"
)

// writeServerLane writes a Telegram 13.4 lane whose database key cannot be
// opened here (a device-bound envelope without a keychain) and whose
// accounts-shared-data holds an authorized session for each account.
func writeServerLane(t *testing.T, root string, accounts ...string) string {
	t.Helper()
	lane := filepath.Join(root, "stable")
	if err := os.MkdirAll(filepath.Join(lane, ".tempkeyEncrypted"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lane, ".tempkeyEncrypted.v2"), []byte("TGKEY003 unreadable without the keychain"), 0o600); err != nil {
		t.Fatal(err)
	}
	authKey := base64.StdEncoding.EncodeToString(make([]byte, 256))
	var records []any
	for _, account := range accounts {
		dbDir := filepath.Join(lane, account, "postbox", "db")
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dbDir, "db_sqlite"), []byte("SQLite format 3\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		id, err := postboxpkg.AccountDirRecordID(account)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, map[string]any{
			"id":          json.Number(strconv.FormatInt(id, 10)),
			"primaryId":   json.Number("2"),
			"datacenters": []any{json.Number("2"), map[string]any{"masterKey": map[string]any{"data": authKey}}},
		})
	}
	data, err := json.Marshal(map[string]any{"accounts": records})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lane, "accounts-shared-data"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return lane
}

func TestValidateImportIdentityFromServerSkipsDatabaseKey(t *testing.T) {
	lane := writeServerLane(t, t.TempDir(), "account-1")
	if err := ValidateImportIdentity(context.Background(), lane, false); err == nil {
		t.Fatal("local Postbox validation succeeded without a readable database key")
	}
	if err := ValidateImportIdentity(context.Background(), lane, true); err != nil {
		t.Fatalf("server validation = %v, want the native session to suffice", err)
	}
}

func TestValidateImportIdentityFromServerNeedsOneSession(t *testing.T) {
	root := t.TempDir()
	lane := writeServerLane(t, root, "account-1", "account-2")
	err := ValidateImportIdentity(context.Background(), lane, true)
	if err == nil || !strings.Contains(err.Error(), "stable/account-1, stable/account-2") {
		t.Fatalf("err = %v, want the accounts to choose from", err)
	}
	if err := ValidateImportIdentity(context.Background(), filepath.Join(lane, "account-2"), true); err != nil {
		t.Fatalf("account directory: %v", err)
	}
	if err := os.Remove(filepath.Join(lane, "accounts-shared-data")); err != nil {
		t.Fatal(err)
	}
	if err := ValidateImportIdentity(context.Background(), lane, true); err == nil || !strings.Contains(err.Error(), "no authorized Telegram for macOS session") {
		t.Fatalf("err = %v, want missing session", err)
	}
}

func TestFromServerDefaultsToNativeSourceAndRejectsTData(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("APPDATA", "")
	tdata := DefaultPath()
	if err := os.MkdirAll(tdata, 0o700); err != nil {
		t.Fatal(err)
	}
	writeServerLane(t, DefaultPostboxPath(), "account-1")

	if err := ValidateImportIdentity(context.Background(), "", true); err != nil {
		t.Fatalf("default server source: %v", err)
	}
	err := ValidateImportIdentity(context.Background(), tdata, true)
	if err == nil || !strings.Contains(err.Error(), "--from-server needs a native Telegram for macOS source") {
		t.Fatalf("err = %v, want tdata rejected", err)
	}
	if _, err := Import(context.Background(), ImportOptions{Path: tdata, FromServer: true}, filepath.Join(home, "archive.db")); err == nil || !strings.Contains(err.Error(), "--from-server needs a native Telegram for macOS source") {
		t.Fatalf("Import err = %v, want tdata rejected", err)
	}
}
