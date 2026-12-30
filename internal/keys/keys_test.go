package keys

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

func TestParseMasterKeyAcceptsHexAndBase64(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	hexKey := hex.EncodeToString(raw)
	b64 := base64.StdEncoding.EncodeToString(raw)

	got, err := ParseMasterKey(hexKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("hex master key decoded to the wrong bytes")
	}
	Zero(got)

	got, err = ParseMasterKey(b64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("base64 master key decoded to the wrong bytes")
	}
	Zero(got)
}

func TestParseMasterKeyRejectsWrongLengthAndWeakKeys(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 16))
	if _, err := ParseMasterKey(short); err == nil {
		t.Fatal("16-byte master key was accepted")
	}
	if _, err := ParseMasterKey("not-a-key"); err == nil {
		t.Fatal("non hex/base64 master key was accepted")
	}
	if _, err := ParseMasterKey(strings.Repeat("00", 32)); err == nil {
		t.Fatal("all-zero master key was accepted")
	}
	if _, err := ParseMasterKey(""); err == nil {
		t.Fatal("empty master key was accepted")
	}
}

func TestNormalizeAlgorithm(t *testing.T) {
	got, err := NormalizeAlgorithm("")
	if err != nil || got != AlgRS256 {
		t.Fatalf("default algorithm = %q, %v", got, err)
	}
	got, err = NormalizeAlgorithm("es256")
	if err != nil || got != AlgES256 {
		t.Fatalf("es256 = %q, %v", got, err)
	}
	got, err = NormalizeAlgorithm("eddsa")
	if err != nil || got != AlgEdDSA {
		t.Fatalf("eddsa = %q, %v", got, err)
	}
	if _, err := NormalizeAlgorithm("hs256"); err == nil {
		t.Fatal("hs256 was accepted")
	} else if !strings.Contains(err.Error(), "keys.algorithm") {
		t.Fatalf("error = %v, want keys.algorithm", err)
	}
}

func TestKeysSuiteSQLite(t *testing.T) {
	runKeysSuite(t, store.DriverSQLite, filepath.Join(t.TempDir(), "keys.db"))
}

func TestKeysSuiteMySQL(t *testing.T) {
	runKeysSuite(t, store.DriverMySQL, newKeysMySQLDatabase(t))
}

func runKeysSuite(t *testing.T, driver, dsn string) {
	t.Helper()
	ctx := context.Background()
	st := openMigrated(t, driver, dsn)
	master := mustMasterKey(t, 0x31)
	defer Zero(master)

	kid, alg, err := Generate(ctx, st, master, "")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if alg != AlgRS256 {
		t.Fatalf("alg = %q, want RS256", alg)
	}
	stored, err := st.ListSigningKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].Kid != kid || !stored[0].Signing {
		t.Fatalf("stored = %+v", stored)
	}
	if err := InspectPrivateKey(master, stored[0].Kid, stored[0].PrivateKey, stored[0].Alg); err != nil {
		t.Fatalf("inspect generated key: %v", err)
	}
	if !strings.HasPrefix(stored[0].PrivateKey, MasterKeyID(master)) {
		t.Fatal("stored value does not start with the master key id")
	}
	assertNoPlaintext(t, stored[0].PrivateKey)

	if _, _, err := Generate(ctx, st, master, "rs256"); err != ErrKeyExists {
		t.Fatalf("second generate err = %v, want ErrKeyExists", err)
	}
	count, err := st.CountSigningKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count after refused generate = %d", count)
	}

	activeBefore := stored[0]
	nextKID, nextAlg, promoted, err := Rotate(ctx, st, master, "rs256")
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if promoted {
		t.Fatal("first rotate promoted a key")
	}
	if nextAlg != AlgRS256 || nextKID == kid {
		t.Fatalf("rotate created %s (%s)", nextKID, nextAlg)
	}
	stored, err = st.ListSigningKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 {
		t.Fatalf("after rotate count = %d", len(stored))
	}
	var active, next store.SigningKey
	for _, key := range stored {
		if key.Signing {
			active = key
		} else {
			next = key
		}
		assertNoPlaintext(t, key.PrivateKey)
		if err := InspectPrivateKey(master, key.Kid, key.PrivateKey, key.Alg); err != nil {
			t.Fatalf("inspect %s: %v", key.Kid, err)
		}
	}
	if active.Kid != activeBefore.Kid || active.PrivateKey != activeBefore.PrivateKey || active.Alg != activeBefore.Alg {
		t.Fatal("active key changed during rotate")
	}
	if next.Kid != nextKID || next.Signing {
		t.Fatal("rotate did not store a non-signing next key")
	}

	nonceA, err := storedNonce(active.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	nonceB, err := storedNonce(next.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(nonceA, nonceB) {
		t.Fatal("two stored keys reused a nonce")
	}

	if err := st.ReplaceSigningKeyPrivateValue(ctx, active.Kid, next.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceSigningKeyPrivateValue(ctx, next.Kid, active.PrivateKey); err != nil {
		t.Fatal(err)
	}
	swapped, err := st.ListSigningKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range swapped {
		if err := InspectPrivateKey(master, key.Kid, key.PrivateKey, key.Alg); err == nil {
			t.Fatal("swapped ciphertext decrypted")
		}
	}
}

func TestGenerateAlgorithmsAndParameters(t *testing.T) {
	for _, tc := range []struct {
		driver string
		dsn    string
	}{
		{store.DriverSQLite, filepath.Join(t.TempDir(), "algs.db")},
		{store.DriverMySQL, newKeysMySQLDatabase(t)},
	} {
		t.Run(tc.driver, func(t *testing.T) {
			ctx := context.Background()
			master := mustMasterKey(t, 0x41)
			defer Zero(master)
			for _, alg := range []string{"rs256", "es256", "eddsa"} {
				dsn := tc.dsn + "-" + alg
				if tc.driver == store.DriverMySQL {
					dsn = newKeysMySQLDatabase(t)
				}
				st := openMigrated(t, tc.driver, dsn)
				kid, gotAlg, err := Generate(ctx, st, master, alg)
				if err != nil {
					t.Fatalf("%s generate: %v", alg, err)
				}
				want, _ := NormalizeAlgorithm(alg)
				if gotAlg != want {
					t.Fatalf("alg = %q, want %q", gotAlg, want)
				}
				stored, err := st.ListSigningKeys(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if len(stored) != 1 || stored[0].Kid != kid {
					t.Fatalf("stored = %+v", stored)
				}
				if err := InspectPrivateKey(master, stored[0].Kid, stored[0].PrivateKey, stored[0].Alg); err != nil {
					t.Fatalf("%s parameters: %v", alg, err)
				}
			}
		})
	}
}

func TestWrongMasterKeyFailsRotateWithoutLeaking(t *testing.T) {
	for _, tc := range suiteDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			ctx := context.Background()
			st := openMigrated(t, tc.driver, tc.dsn)
			masterA := mustMasterKey(t, 0x51)
			masterB := mustMasterKey(t, 0x52)
			defer Zero(masterA)
			defer Zero(masterB)
			if _, _, err := Generate(ctx, st, masterA, "rs256"); err != nil {
				t.Fatal(err)
			}
			_, _, _, err := Rotate(ctx, st, masterB, "rs256")
			if err != ErrDecrypt {
				t.Fatalf("rotate err = %v, want decrypt failure", err)
			}
			if strings.Contains(err.Error(), hex.EncodeToString(masterA)) || strings.Contains(err.Error(), hex.EncodeToString(masterB)) {
				t.Fatal("error contained master key material")
			}
			count, err := st.CountSigningKeys(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if count != 1 {
				t.Fatalf("wrong master key stored a key, count = %d", count)
			}
		})
	}
}

func TestRotateTwicePromotesAndRetires(t *testing.T) {
	for _, tc := range suiteDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			ctx := context.Background()
			st := openMigrated(t, tc.driver, tc.dsn)
			master := mustMasterKey(t, 0x71)
			defer Zero(master)
			oldKID, _, err := Generate(ctx, st, master, "rs256")
			if err != nil {
				t.Fatal(err)
			}
			nextKID, _, promoted, err := Rotate(ctx, st, master, "rs256")
			if err != nil {
				t.Fatal(err)
			}
			if promoted {
				t.Fatal("first rotate promoted")
			}
			activated, _, promoted, err := Rotate(ctx, st, master, "rs256")
			if err != nil {
				t.Fatal(err)
			}
			if !promoted || activated != nextKID {
				t.Fatalf("second rotate promoted=%v kid=%s", promoted, activated)
			}
			records, err := st.ListPublishedKeyRecords(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var signing, retired int
			for _, record := range records {
				if record.Signing {
					signing++
					if record.Kid != nextKID {
						t.Fatalf("signing kid = %s, want %s", record.Kid, nextKID)
					}
				}
				if record.Kid == oldKID {
					if record.RetiredAt.IsZero() {
						t.Fatal("old key has no retirement time")
					}
					retired++
				}
			}
			if signing != 1 || retired != 1 {
				t.Fatalf("signing=%d retired=%d", signing, retired)
			}
		})
	}
}

func TestConcurrentRotateKeepsOneSigningAndOneNext(t *testing.T) {
	for _, tc := range suiteDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			ctx := context.Background()
			st := openMigrated(t, tc.driver, tc.dsn)
			master := mustMasterKey(t, 0x72)
			defer Zero(master)
			if _, _, err := Generate(ctx, st, master, "rs256"); err != nil {
				t.Fatal(err)
			}

			var wg sync.WaitGroup
			errs := make(chan error, 2)
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					db, err := store.Open(ctx, tc.driver, tc.dsn)
					if err != nil {
						errs <- err
						return
					}
					defer func() { _ = db.Close() }()
					_, _, _, err = Rotate(ctx, db, master, "rs256")
					errs <- err
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatalf("concurrent rotate: %v", err)
				}
			}
			records, err := st.ListPublishedKeyRecords(ctx)
			if err != nil {
				t.Fatal(err)
			}
			signing, next := 0, 0
			for _, record := range records {
				if record.Signing {
					signing++
					continue
				}
				if record.RetiredAt.IsZero() {
					next++
				}
			}
			if signing != 1 {
				t.Fatalf("signing keys = %d, want 1", signing)
			}
			if next > 1 {
				t.Fatalf("next keys = %d, want at most 1", next)
			}
		})
	}
}

func TestDeactivateWithoutRetirementIsRefused(t *testing.T) {
	st := openMigrated(t, store.DriverSQLite, filepath.Join(t.TempDir(), "deactivate.db"))
	master := mustMasterKey(t, 0x73)
	defer Zero(master)
	kid, _, err := Generate(context.Background(), st, master, "rs256")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeactivateSigningKey(context.Background(), kid, time.Time{}); err == nil {
		t.Fatal("deactivate without retirement succeeded")
	}
	stored, err := st.ListSigningKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || !stored[0].Signing {
		t.Fatal("signing key was deactivated without retirement")
	}
}

func TestConcurrentGenerateStoresOneFirstKey(t *testing.T) {
	for _, tc := range suiteDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			ctx := context.Background()
			_ = openMigrated(t, tc.driver, tc.dsn)
			master := mustMasterKey(t, 0x61)
			defer Zero(master)

			var wg sync.WaitGroup
			errs := make(chan error, 2)
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					st, err := store.Open(ctx, tc.driver, tc.dsn)
					if err != nil {
						errs <- err
						return
					}
					defer func() { _ = st.Close() }()
					_, _, err = Generate(ctx, st, master, "rs256")
					errs <- err
				}()
			}
			wg.Wait()
			close(errs)
			var success, exists int
			for err := range errs {
				switch err {
				case nil:
					success++
				case ErrKeyExists:
					exists++
				default:
					t.Fatalf("concurrent generate: %v", err)
				}
			}
			if success != 1 {
				t.Fatalf("successful generates = %d, want 1", success)
			}
			st, err := store.Open(ctx, tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			count, err := st.CountSigningKeys(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if count != 1 {
				t.Fatalf("stored keys = %d, want 1", count)
			}
		})
	}
}

func TestMigrateCreatesSigningKeyTable(t *testing.T) {
	for _, tc := range suiteDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := openMigrated(t, tc.driver, tc.dsn)
			tables, err := st.Tables(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, name := range tables {
				if name == "poorter_signing_keys" {
					found = true
				}
			}
			if !found {
				t.Fatal("poorter_signing_keys was not created")
			}
			applied, err := st.AppliedMigrations(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			foundMig := false
			for _, version := range applied {
				if version == "0002_signing_keys" {
					foundMig = true
				}
			}
			if !foundMig {
				t.Fatal("0002_signing_keys was not applied")
			}
			again, err := st.Migrate(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if again != 0 {
				t.Fatalf("second migrate applied %d", again)
			}
		})
	}
}

func assertNoPlaintext(t *testing.T, stored string) {
	t.Helper()
	if strings.Contains(stored, "PRIVATE KEY") || strings.Contains(stored, "BEGIN ") {
		t.Fatal("stored value contained PEM private key material")
	}
	dot := strings.IndexByte(stored, '.')
	if dot < 0 {
		t.Fatal("stored value is missing the master key id prefix")
	}
	payload, err := base64.StdEncoding.DecodeString(stored[dot+1:])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(payload, []byte{0x30, 0x82}) && bytes.Contains(payload, []byte("RSA")) {
		t.Fatal("stored value looked like plaintext key material")
	}
}

func mustMasterKey(t *testing.T, fill byte) []byte {
	t.Helper()
	key := bytes.Repeat([]byte{fill}, 32)
	if fill == 0 {
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
	}
	return key
}

func openMigrated(t *testing.T, driver, dsn string) *store.SQLStore {
	t.Helper()
	st, err := store.Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

type suiteDSN struct {
	driver string
	dsn    string
}

func suiteDSNs(t *testing.T) []suiteDSN {
	t.Helper()
	return []suiteDSN{
		{driver: store.DriverSQLite, dsn: filepath.Join(t.TempDir(), "suite.db")},
		{driver: store.DriverMySQL, dsn: newKeysMySQLDatabase(t)},
	}
}

func newKeysMySQLDatabase(t *testing.T) string {
	t.Helper()
	adminDSN := os.Getenv("POORTER_TEST_MYSQL_DSN")
	if adminDSN == "" {
		adminDSN = "root:poorter@tcp(127.0.0.1:3306)/"
	}
	admin, err := sql.Open("mysql", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		_ = admin.Close()
		if os.Getenv("CI") != "" {
			t.Fatalf("MySQL is required in CI: %v", err)
		}
		t.Skip("MySQL is not available")
	}
	name := fmt.Sprintf("poorter_keys_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE `" + name + "`"); err != nil {
		_ = admin.Close()
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS `" + name + "`")
		_ = admin.Close()
	})
	if strings.HasSuffix(adminDSN, "/") {
		return adminDSN + name
	}
	return strings.TrimRight(adminDSN, "/") + "/" + name
}
