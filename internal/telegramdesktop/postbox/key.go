package postbox

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"
)

const tempKeyMurmurSeed uint32 = 0xf7ca7fd2

// defaultPasscode is the passcode Telegram for macOS uses when the user has
// not set a local passcode.
const defaultPasscode = "no-matter-key"

var DefaultPasscodes = [][]byte{[]byte(defaultPasscode), {}}

// KeyFileNames lists the database key files Telegram for macOS keeps in a lane,
// in the order Telegram reads them. Since 13.4 the legacy name may be a guard
// directory next to the current .v2 envelope.
var KeyFileNames = []string{".tempkeyEncrypted.v2", ".tempkeyEncrypted"}

// LaneKeyPath returns the key file Telegram would read for lane, or "" when
// the lane holds no readable key file.
func LaneKeyPath(lane string) string {
	for _, name := range KeyFileNames {
		if path := filepath.Join(lane, name); fileExists(path) {
			return path
		}
	}
	return ""
}

// Errors callers can branch on when a key envelope cannot be opened.
var (
	ErrPasscodeProtected     = errors.New("telegram database key is protected by a local passcode; turn the passcode off in Telegram for macOS and retry")
	ErrKeyRotationInProgress = errors.New("telegram is rotating its database key; open Telegram for macOS, let it finish and retry")
	ErrEnvelopeAuth          = errors.New("telegram database key envelope failed authentication")
	ErrDeviceKeyMismatch     = errors.New("no keychain device key matches this Telegram database key envelope")
	ErrDeviceKeyUnavailable  = errors.New("cannot read Telegram's database device key from the macOS keychain")
)

const (
	deviceKeyService      = "org.telegram.database.device-key.v1"
	envelopeMagicV2       = "TGKEY002"
	envelopeMagicV3       = "TGKEY003"
	envelopeFlagProtected = 1
	envelopeFlagRotation  = 2
	envelopeMinRounds     = 600000
	envelopeMaxRounds     = 3000000
	envelopeTagLength     = 32
	envelopePayloadLength = 48
)

// readDeviceKey returns the raw keychain secret for one keychain account.
// Tests replace it so they never call the real keychain.
var readDeviceKey = securityDeviceKey

// ReadTempKey returns the 48-byte SQLCipher key and salt for a Telegram for
// macOS lane from its legacy .tempkeyEncrypted file or its .v2 envelope.
func ReadTempKey(path string, passcodes [][]byte) ([]byte, error) {
	encrypted, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	switch {
	case bytes.HasPrefix(encrypted, []byte(envelopeMagicV2)):
		return openPasscodeEnvelope(encrypted)
	case bytes.HasPrefix(encrypted, []byte(envelopeMagicV3)):
		return openDeviceBoundEnvelope(encrypted, deviceKeyAccounts(filepath.Base(filepath.Dir(path))))
	}
	return DecryptTempKey(encrypted, passcodes)
}

// openPasscodeEnvelope opens a TGKEY002 envelope sealed with Telegram's
// default passcode.
func openPasscodeEnvelope(envelope []byte) ([]byte, error) {
	if len(envelope) != 141 || envelope[12] > envelopeFlagProtected {
		return nil, fmt.Errorf("invalid TGKEY002 envelope (%d bytes)", len(envelope))
	}
	if envelope[12]&envelopeFlagProtected != 0 {
		return nil, ErrPasscodeProtected
	}
	key, err := envelopePasscodeKey(envelope, 45)
	if err != nil {
		return nil, err
	}
	return openEnvelope(envelope, 45, key)
}

// openDeviceBoundEnvelope opens a TGKEY003 envelope with the first keychain
// device key whose check value matches the envelope.
func openDeviceBoundEnvelope(envelope []byte, accounts []string) ([]byte, error) {
	if len(envelope) != 145 && len(envelope) != 193 {
		return nil, fmt.Errorf("invalid TGKEY003 envelope (%d bytes)", len(envelope))
	}
	flags := envelope[12]
	rounds := binary.BigEndian.Uint32(envelope[8:12])
	if flags&^(envelopeFlagProtected|envelopeFlagRotation) != 0 || (flags&envelopeFlagProtected == 0) != (rounds == 0) {
		return nil, errors.New("invalid TGKEY003 envelope header")
	}
	if flags&envelopeFlagProtected != 0 {
		return nil, ErrPasscodeProtected
	}
	var readErrs []error
	found := false
	for _, account := range accounts {
		deviceKey, err := readDeviceKey(account)
		if err != nil {
			readErrs = append(readErrs, fmt.Errorf("%s: %w", account, err))
			continue
		}
		found = true
		if !hmac.Equal(deviceKeyCheck(deviceKey), envelope[13:17]) {
			continue
		}
		return openEnvelope(envelope, 49, hmacSHA256(deviceKey, []byte("telegram.database.kek.v3")))
	}
	if found {
		return nil, fmt.Errorf("%w (tried keychain accounts %v)", ErrDeviceKeyMismatch, accounts)
	}
	return nil, fmt.Errorf("%w: run telecrawl from a logged-in macOS GUI session and click \"Always Allow\" when macOS asks whether /usr/bin/security may read keychain item %q (tried accounts %v): %w",
		ErrDeviceKeyUnavailable, deviceKeyService, accounts, errors.Join(readErrs...))
}

func envelopePasscodeKey(envelope []byte, header int) ([]byte, error) {
	rounds := binary.BigEndian.Uint32(envelope[8:12])
	if rounds < envelopeMinRounds || rounds > envelopeMaxRounds {
		return nil, fmt.Errorf("invalid key envelope rounds: %d", rounds)
	}
	salt := envelope[header-32 : header-16]
	return pbkdf2.Key(sha256.New, defaultPasscode, salt, int(rounds), 32)
}

// openEnvelope verifies the HMAC tag of a TGKEY002/TGKEY003 envelope with the
// envelope key and returns its 48-byte database key and salt.
func openEnvelope(envelope []byte, header int, key []byte) ([]byte, error) {
	body := envelope[:len(envelope)-envelopeTagLength]
	macKey := hmacSHA256(key, []byte("telegram.database.authentication.v2"))
	if !hmac.Equal(hmacSHA256(macKey, body), envelope[len(body):]) {
		return nil, ErrEnvelopeAuth
	}
	ciphertext := body[header:]
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, ErrEnvelopeAuth
	}
	block, err := aes.NewCipher(hmacSHA256(key, []byte("telegram.database.encryption.v2")))
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, body[header-16:header]).CryptBlocks(plain, ciphertext)
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > aes.BlockSize || !bytes.Equal(plain[len(plain)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, ErrEnvelopeAuth
	}
	plain = plain[:len(plain)-pad]
	switch len(plain) {
	case envelopePayloadLength:
		return plain, nil
	case 2 * envelopePayloadLength:
		return nil, ErrKeyRotationInProgress
	}
	return nil, fmt.Errorf("unexpected key envelope payload length: %d", len(plain))
}

// deviceKeyAccounts lists the keychain accounts that may hold the device key
// for a lane directory, most specific first. Telegram names the account after
// the lane directory; backups copy lanes under other names, so the shipped
// lane names follow.
func deviceKeyAccounts(lane string) []string {
	var out []string
	for _, name := range []string{lane, "stable", "appstore"} {
		account := "profile." + name
		if name != "" && name != "." && !slices.Contains(out, account) {
			out = append(out, account)
		}
	}
	return out
}

func deviceKeyCheck(deviceKey []byte) []byte {
	return hmacSHA256(deviceKey, []byte("telegram.database.device-key-check.v3"))[:4]
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// securityDeviceKey reads the device key through /usr/bin/security, which
// prints the 32-byte secret as hex. Its keychain item trusts only Telegram, so
// the user must allow /usr/bin/security once from a GUI session.
func securityDeviceKey(account string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-s", deviceKeyService, "-a", account, "-w") // #nosec G204 -- fixed binary and service; account is "profile." plus a lane directory name; no shell.
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("security find-generic-password: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return parseDeviceKey(out)
}

func parseDeviceKey(out []byte) ([]byte, error) {
	out = bytes.TrimSuffix(out, []byte("\n"))
	if len(out) == 64 {
		if key, err := hex.DecodeString(string(out)); err == nil {
			return key, nil
		}
	}
	if len(out) == 32 {
		return out, nil
	}
	return nil, fmt.Errorf("device key has unexpected length %d", len(out))
}

func DecryptTempKey(encrypted []byte, passcodes [][]byte) ([]byte, error) {
	if len(encrypted) == 0 || len(encrypted)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid tempkey size: %d", len(encrypted))
	}
	if len(passcodes) == 0 {
		passcodes = DefaultPasscodes
	}
	for _, passcode := range passcodes {
		key, iv := tempKeyCipher(passcode)
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		data := make([]byte, len(encrypted))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(data, encrypted)
		if len(data) < 52 {
			continue
		}
		dbKeyAndSalt := data[:48]
		expected := int32(binary.LittleEndian.Uint32(data[48:52]))
		if murmur3_32(dbKeyAndSalt, tempKeyMurmurSeed) == expected {
			out := make([]byte, len(dbKeyAndSalt))
			copy(out, dbKeyAndSalt)
			return out, nil
		}
	}
	return nil, errors.New("unable to decrypt tempkey")
}

func tempKeyCipher(passcode []byte) (key []byte, iv []byte) {
	digest := sha512.Sum512(passcode)
	return digest[:32], digest[48:]
}

func murmur3_32(data []byte, seed uint32) int32 {
	length := len(data)
	h1 := seed
	const c1 uint32 = 0xcc9e2d51
	const c2 uint32 = 0x1b873593
	roundedEnd := length & 0xfffffffc
	for i := 0; i < roundedEnd; i += 4 {
		k1 := uint32(data[i]) | uint32(data[i+1])<<8 | uint32(data[i+2])<<16 | uint32(data[i+3])<<24
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h1 ^= k1
		h1 = (h1 << 13) | (h1 >> 19)
		h1 = h1*5 + 0xe6546b64
	}
	var k1 uint32
	switch length & 3 {
	case 3:
		k1 ^= uint32(data[roundedEnd+2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(data[roundedEnd+1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(data[roundedEnd])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h1 ^= k1
	}
	h1 ^= uint32(length)
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return int32(h1)
}
