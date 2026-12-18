package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/invopop/jsonschema"
	validator "github.com/santhosh-tekuri/jsonschema/v6"
)

func Schema() *jsonschema.Schema {
	r := jsonschema.Reflector{Anonymous: true, Mapper: func(t reflect.Type) *jsonschema.Schema {
		if t == reflect.TypeFor[time.Duration]() {
			return &jsonschema.Schema{Type: "string", Description: "Go duration, e.g. 30s or 1h"}
		}
		return nil
	}}
	return r.Reflect(Config{})
}

var compiled = sync.OnceValues(func() (*validator.Schema, error) {
	data, err := json.Marshal(Schema())
	if err != nil {
		return nil, err
	}
	doc, err := validator.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	const id = "https://agentgw.local/gateway.schema.json"
	c := validator.NewCompiler()
	if err = c.AddResource(id, doc); err != nil {
		return nil, err
	}
	return c.Compile(id)
})

func checkSchema(doc any) error {
	s, err := compiled()
	if err != nil {
		return err
	}
	// Normalize YAML timestamps and numbers to the JSON data model.
	b, err := json.Marshal(doc)
	if err != nil {
		return errors.New("not a JSON-compatible configuration")
	}
	v, err := validator.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return errors.New("invalid document")
	}
	if err = s.Validate(v); err != nil {
		var ve *validator.ValidationError
		if errors.As(err, &ve) {
			for len(ve.Causes) > 0 {
				ve = ve.Causes[0]
			}
			return fmt.Errorf("configuration schema violation at /%s", strings.Join(ve.InstanceLocation, "/"))
		}
		return errors.New("invalid configuration")
	}
	return nil
}
