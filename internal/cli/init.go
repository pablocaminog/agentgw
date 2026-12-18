package cli

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	"github.com/pablocaminog/agentgw/internal/config"
	"gopkg.in/yaml.v3"
)

func randomKey() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}
func initFiles(dir string) (result map[string]string, err error) {
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	created := []string{}
	defer func() {
		if err != nil {
			for _, p := range created {
				os.Remove(p)
			}
		}
	}()
	write := func(name string, data []byte) error {
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		created = append(created, path)
		_, err = f.Write(data)
		return errors.Join(err, f.Close())
	}
	ref := func(name string) string { return (&url.URL{Scheme: "file", Path: filepath.Join(dir, name)}).String() }
	c := config.Defaults()
	c.Storage.MasterKey = ref("master.key")
	c.Auth.Tokens = []config.Token{{ID: "admin", Subject: "operator", Scopes: []string{"admin"}, Secret: ref("admin.token")}, {ID: "test", Subject: "developer", Scopes: []string{"ai", "mcp"}, Secret: ref("test.token")}}
	c.MCPPortal.Portals = map[string]config.Portal{"default": {Servers: []string{}, CodeMode: "disabled"}}
	data, err := yaml.Marshal(c)
	if err != nil {
		return nil, err
	}
	for _, file := range []struct{ name, value string }{{"master.key", randomKey()}, {"admin.token", "gw_" + randomKey()}, {"test.token", "gw_" + randomKey()}} {
		if err = write(file.name, []byte(file.value+"\n")); err != nil {
			return nil, err
		}
	}
	if err = write("gateway.yaml", data); err != nil {
		return nil, err
	}
	return map[string]string{"config": created[3], "master_key_file": created[0], "admin_token_file": created[1], "test_token_file": created[2]}, nil
}
