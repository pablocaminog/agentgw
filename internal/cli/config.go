package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func (o *options) configCommands() *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Inspect and edit local settings; run gateway apply after writing"}
	cmd.AddCommand(&cobra.Command{
		Use: "show [section]", Short: "Show effective, redacted local settings or one top-level section", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			c, err := o.load()
			if err != nil {
				return errors.New("cannot load configuration; check the file, secret references and policies")
			}
			settings := config.Snapshot(c)
			if len(args) == 0 {
				return o.print(settings)
			}
			section, ok := settings[args[0]]
			if !ok {
				return errors.New("unknown configuration section; use gateway config show to list sections")
			}
			return o.print(section)
		},
	}, &cobra.Command{
		Use: "schema", Short: "Print the JSON Schema for the local configuration file", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return o.print(config.Schema()) },
	})
	var input string
	var write bool
	patch := &cobra.Command{
		Use: "patch --input FILE|- [--write]", Short: "Validate a JSON Merge Patch and preview redacted settings", Args: cobra.NoArgs,
		Long: `Merge a JSON object into the local source file. Objects merge recursively,
null removes a field, and arrays replace entire lists. Use secret references,
not resolved values. The preview is redacted and is not a patch template.
Dry run by default. After --write, run gateway apply with the same --config.`,
		RunE: func(*cobra.Command, []string) error {
			p, err := readPatch(input, o.in)
			if err != nil {
				return err
			}
			c, err := editConfig(o.path, write, func(root *yaml.Node) error {
				mergePatch(root, p)
				return nil
			})
			if err != nil {
				return err
			}
			return o.print(map[string]any{"valid": true, "written": write, "config": config.Snapshot(c)})
		},
	}
	patch.Flags().StringVar(&input, "input", "", "JSON Merge Patch file or - for stdin (maximum 4 MiB)")
	patch.Flags().BoolVar(&write, "write", false, "replace the local file after validation; does not apply it")
	cmd.AddCommand(patch)
	return cmd
}

func readPatch(input string, r io.Reader) (*yaml.Node, error) {
	if input == "" || input == "-" && r == nil {
		return nil, errors.New("supply a JSON Merge Patch with --input FILE or --input -")
	}
	if input != "-" {
		f, err := os.Open(input)
		if err != nil {
			return nil, errors.New("cannot open patch file")
		}
		defer f.Close()
		r = f
	}
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("cannot read patch or patch exceeds 4 MiB")
	}
	var doc yaml.Node
	if !utf8.Valid(data) || !json.Valid(data) || yaml.Unmarshal(data, &doc) != nil || doc.Content[0].Kind != yaml.MappingNode || !editable(doc.Content[0]) {
		return nil, errors.New("expected one JSON Merge Patch object with unique keys")
	}
	return doc.Content[0], nil
}

// Aliases and merge keys can make an edit affect other paths or resurrect
// deleted values. Reject ambiguous trees before removing or replacing nodes.
func editable(n *yaml.Node) bool {
	switch n.Kind {
	case yaml.AliasNode:
		return false
	case yaml.MappingNode:
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || seen[k.Value] || !editable(n.Content[i+1]) {
				return false
			}
			seen[k.Value] = true
		}
	case yaml.SequenceNode:
		for _, child := range n.Content {
			if !editable(child) {
				return false
			}
		}
	}
	return true
}

func mappingIndex(n *yaml.Node, key string) int {
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return i
		}
	}
	return -1
}

// RFC 7396 merges into an empty object when the target is not an object.
// Keep source nodes for untouched fields, including comments and secret refs.
func mergePatch(dst, patch *yaml.Node) {
	if patch.Kind != yaml.MappingNode || dst.Kind != yaml.MappingNode {
		head, line, foot := dst.HeadComment, dst.LineComment, dst.FootComment
		if patch.Kind == yaml.MappingNode {
			*dst = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		} else {
			*dst = *patch
		}
		dst.HeadComment, dst.LineComment, dst.FootComment = head, line, foot
		if patch.Kind != yaml.MappingNode {
			return
		}
	}
	for i := 0; i < len(patch.Content); i += 2 {
		key, val := patch.Content[i], patch.Content[i+1]
		j := mappingIndex(dst, key.Value)
		if val.ShortTag() == "!!null" {
			if j >= 0 {
				dst.Content = slices.Delete(dst.Content, j, j+2)
			}
			continue
		}
		if j < 0 {
			j = len(dst.Content)
			dst.Content = append(dst.Content, key, new(yaml.Node))
		}
		mergePatch(dst.Content[j+1], val)
	}
}

// Serialize CLI writers across rename, then check for non-CLI edits too.
// Stage beside the source so relative paths resolve the same way on validation.
func editConfig(path string, write bool, edit func(*yaml.Node) error) (config.Config, error) {
	var empty config.Config
	if write {
		lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return empty, errors.New("cannot lock configuration; check permissions and concurrent edits")
		}
		defer os.Remove(lock.Name())
		lock.Close()
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return empty, errors.New("edit requires a regular configuration file, not a symlink")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return empty, errors.New("cannot read configuration")
	}
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if dec.Decode(&doc) != nil || dec.Decode(new(yaml.Node)) != io.EOF || doc.Content[0].Kind != yaml.MappingNode || !editable(doc.Content[0]) {
		return empty, errors.New("expected one configuration mapping without duplicate keys, aliases or YAML merges")
	}
	if err := edit(doc.Content[0]); err != nil {
		return empty, err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".gateway-*")
	if err != nil {
		return empty, errors.New("cannot stage configuration in its directory")
	}
	defer os.Remove(file.Name())
	isJSON := json.Valid(data) || strings.EqualFold(filepath.Ext(path), ".json")
	if errors.Join(writeConfig(file, &doc, isJSON), file.Close()) != nil {
		return empty, errors.New("cannot encode or save configuration")
	}
	c, err := (&options{path: file.Name()}).load()
	if err != nil {
		return empty, errors.New("edited configuration is invalid; check schema, secret references and policies including CEL")
	}
	if write {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(info, current) {
			return empty, errors.New("configuration replaced during edit")
		}
		if latest, err := os.ReadFile(path); err != nil || !bytes.Equal(data, latest) {
			return empty, errors.New("configuration changed during edit")
		}
		if current.Mode().Perm() == 0640 {
			if err := preserveGroup(file.Name(), current); err != nil {
				return empty, err
			}
		}
		if os.Rename(file.Name(), path) != nil {
			return empty, errors.New("cannot replace configuration")
		}
	}
	return c, nil
}

func writeConfig(w io.Writer, doc *yaml.Node, isJSON bool) error {
	if isJSON {
		var obj any
		if err := doc.Decode(&obj); err != nil {
			return err
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(obj)
	}
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	return errors.Join(enc.Encode(doc), enc.Close())
}
