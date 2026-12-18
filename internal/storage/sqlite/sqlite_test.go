package sqlite

import (
	"path/filepath"
	"testing"
)

func TestOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store ?#.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO response_cache VALUES('k',x'30',10)"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var value string
	if err = db.QueryRow("SELECT response FROM response_cache WHERE key='k'").Scan(&value); err != nil || value != "0" {
		t.Fatal(value, err)
	}
	if _, err = db.Exec("PRAGMA user_version=999"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if d, err := Open(path); err == nil {
		d.Close()
		t.Fatal("opened a newer database")
	}
}
