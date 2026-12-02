package postbox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The seal helpers follow DatabaseSeal and DatabaseSealDeviceBound in
// Telegram for macOS (submodules/BuildConfig/Sources/AppEncryptionParameters.m).

func sealPasscodeEnvelope(t *testing.T, passcode string, payload []byte) []byte {
	t.Helper()
	salt := randomBytes(t, 16)
	key := derivePasscodeKey(t, passcode, salt, envelopeMinRounds)
	var flags byte
	if passcode != defaultPasscode {
		flags = envelopeFlagProtected
	}
	header := envelopeHeader(envelopeMagicV2, envelopeMinRounds, flags, nil, salt)
	return sealEnvelope(t, header, key, payload)
}

func sealDeviceBoundEnvelope(t *testing.T, deviceKey []byte, passcode string, flags byte, payload []byte) []byte {
	t.Helper()
	salt := randomBytes(t, 16)
	var rounds uint32
	kekInput := []byte("telegram.database.kek.v3")
	if passcode != defaultPasscode {
		flags |= envelopeFlagProtected
		rounds = envelopeMinRounds
		kekInput = append(kekInput, derivePasscodeKey(t, passcode, salt, rounds)...)
	}
	header := envelopeHeader(envelopeMagicV3, rounds, flags, deviceKeyCheck(deviceKey), salt)
	return sealEnvelope(t, header, hmacSHA256(deviceKey, kekInput), payload)
}

func envelopeHeader(magic string, rounds uint32, flags byte, keyCheck, salt []byte) []byte {
	header := []byte(magic)
	header = binary.BigEndian.AppendUint32(header, rounds)
	header = append(header, flags)
	header = append(header, keyCheck...)
	return append(header, salt...)
}

func sealEnvelope(t *testing.T, header, key, payload []byte) []byte {
	t.Helper()
	iv := randomBytes(t, 16)
	block, err := aes.NewCipher(hmacSHA256(key, []byte("telegram.database.encryption.v2")))
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(payload)%aes.BlockSize
	plain := append(bytes.Clone(payload), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ciphertext := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, plain)
	out := append(append(bytes.Clone(header), iv...), ciphertext...)
	return append(out, hmacSHA256(hmacSHA256(key, []byte("telegram.database.authentication.v2")), out)...)
}

func derivePasscodeKey(t *testing.T, passcode string, salt []byte, rounds uint32) []byte {
	t.Helper()
	key, err := pbkdf2.Key(sha256.New, passcode, salt, int(rounds), 32)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	out := make([]byte, n)
	if _, err := rand.Read(out); err != nil {
		t.Fatal(err)
	}
	return out
}

// useKeychain replaces the keychain with fixed device keys per account.
func useKeychain(t *testing.T, keys map[string][]byte) {
	t.Helper()
	previous := readDeviceKey
	readDeviceKey = func(account string) ([]byte, error) {
		if key, ok := keys[account]; ok {
			return key, nil
		}
		return nil, fmt.Errorf("security: item %s could not be found (exit status 44)", account)
	}
	t.Cleanup(func() { readDeviceKey = previous })
}

// writeV2Lane writes the on-disk state Telegram 13.4 leaves behind: an empty
// .tempkeyEncrypted guard directory next to the .tempkeyEncrypted.v2 envelope.
func writeV2Lane(t *testing.T, root, laneName string, envelope []byte) Source {
	t.Helper()
	source := makePostboxSourceFixture(t, root, laneName, "account-1")
	lane := filepath.Dir(source.KeyPath)
	if err := os.Remove(source.KeyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(source.KeyPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lane, ".tempkeyEncrypted.v2"), envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	return source
}

func testPayload() []byte {
	payload := make([]byte, 48)
	for i := range payload {
		payload[i] = byte(3 * i)
	}
	return payload
}

func readDiscoveredKey(t *testing.T, root string) ([]byte, error) {
	t.Helper()
	sources, err := DiscoverSources(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 1 {
		t.Fatalf("sources = %#v, want one", sources)
	}
	if filepath.Base(sources[0].KeyPath) != ".tempkeyEncrypted.v2" {
		t.Fatalf("key path = %s, want the .v2 envelope", sources[0].KeyPath)
	}
	return ReadTempKey(sources[0].KeyPath, DefaultPasscodes)
}

func TestReadTempKeyOpensDeviceBoundEnvelope(t *testing.T) {
	deviceKey := randomBytes(t, 32)
	payload := testPayload()
	for _, tc := range []struct {
		name  string
		lane  string
		flags byte
	}{
		{name: "stable lane", lane: "stable"},
		{name: "rotation requested", lane: "stable", flags: envelopeFlagRotation},
		{name: "lane copied by a backup", lane: "lane.next"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useKeychain(t, map[string][]byte{"profile.stable": deviceKey})
			root := t.TempDir()
			writeV2Lane(t, root, tc.lane, sealDeviceBoundEnvelope(t, deviceKey, defaultPasscode, tc.flags, payload))
			got, err := readDiscoveredKey(t, root)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("key = %x, want %x", got, payload)
			}
		})
	}
}

func TestReadTempKeyOpensDefaultPasscodeEnvelopeWithoutKeychain(t *testing.T) {
	previous := readDeviceKey
	readDeviceKey = func(string) ([]byte, error) {
		t.Fatal("TGKEY002 must not read the keychain")
		return nil, nil
	}
	t.Cleanup(func() { readDeviceKey = previous })
	payload := testPayload()
	root := t.TempDir()
	writeV2Lane(t, root, "stable", sealPasscodeEnvelope(t, defaultPasscode, payload))
	got, err := readDiscoveredKey(t, root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("key = %x, want %x", got, payload)
	}
}

func TestReadTempKeyRejectsUnusableEnvelopes(t *testing.T) {
	deviceKey := randomBytes(t, 32)
	payload := testPayload()
	tampered := sealDeviceBoundEnvelope(t, deviceKey, defaultPasscode, 0, payload)
	tampered[60] ^= 1
	for _, tc := range []struct {
		name     string
		keychain map[string][]byte
		envelope []byte
		want     error
		hint     string
	}{
		{
			name:     "tampered ciphertext",
			keychain: map[string][]byte{"profile.stable": deviceKey},
			envelope: tampered,
			want:     ErrEnvelopeAuth,
		},
		{
			name:     "wrong device key",
			keychain: map[string][]byte{"profile.stable": randomBytes(t, 32)},
			envelope: sealDeviceBoundEnvelope(t, deviceKey, defaultPasscode, 0, payload),
			want:     ErrDeviceKeyMismatch,
		},
		{
			name:     "keychain denies access",
			envelope: sealDeviceBoundEnvelope(t, deviceKey, defaultPasscode, 0, payload),
			want:     ErrDeviceKeyUnavailable,
			hint:     "Always Allow",
		},
		{
			name:     "key rotation in progress",
			keychain: map[string][]byte{"profile.stable": deviceKey},
			envelope: sealDeviceBoundEnvelope(t, deviceKey, defaultPasscode, envelopeFlagRotation, append(testPayload(), randomBytes(t, 48)...)),
			want:     ErrKeyRotationInProgress,
		},
		{
			name:     "device-bound envelope with local passcode",
			keychain: map[string][]byte{"profile.stable": deviceKey},
			envelope: sealDeviceBoundEnvelope(t, deviceKey, "1234", 0, payload),
			want:     ErrPasscodeProtected,
		},
		{
			name:     "passcode envelope with local passcode",
			envelope: sealPasscodeEnvelope(t, "1234", payload),
			want:     ErrPasscodeProtected,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useKeychain(t, tc.keychain)
			root := t.TempDir()
			writeV2Lane(t, root, "stable", tc.envelope)
			got, err := readDiscoveredKey(t, root)
			if !errors.Is(err, tc.want) {
				t.Fatalf("key = %x, err = %v, want %v", got, err, tc.want)
			}
			if tc.hint != "" && !strings.Contains(err.Error(), tc.hint) {
				t.Fatalf("err = %v, want hint %q", err, tc.hint)
			}
		})
	}
}

func TestDiscoverSourcesPrefersV2Envelope(t *testing.T) {
	root := t.TempDir()
	source := makePostboxSourceFixture(t, root, "stable", "account-1")
	v2 := filepath.Join(filepath.Dir(source.KeyPath), ".tempkeyEncrypted.v2")
	if err := os.WriteFile(v2, []byte("TGKEY003"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root, filepath.Dir(filepath.Dir(filepath.Dir(source.DBPath)))} {
		sources, err := DiscoverSources(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(sources) != 1 || sources[0].KeyPath != v2 {
			t.Fatalf("DiscoverSources(%s) = %#v, want key %s", path, sources, v2)
		}
	}
}

func TestParseDeviceKeyAcceptsSecurityOutput(t *testing.T) {
	want := bytes.Repeat([]byte{0xab}, 32)
	for name, out := range map[string][]byte{
		"hex with newline": []byte(strings.Repeat("ab", 32) + "\n"),
		"raw bytes":        want,
	} {
		got, err := parseDeviceKey(out)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: key = %x, err = %v", name, got, err)
		}
	}
	if _, err := parseDeviceKey([]byte("abcd\n")); err == nil {
		t.Fatal("short device key accepted")
	}
}
