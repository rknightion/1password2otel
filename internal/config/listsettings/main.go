// Command listsettings prints the name of every key the YAML configuration
// accepts, one a line. The docs check in CI compares the list with the
// settings tables in docs/configuration.md.
package main

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/rknightion/1password2otel/internal/config"
)

func main() {
	list("", reflect.TypeFor[config.Config]())
}

// list prints the YAML keys of t. A nested struct contributes its own keys
// under its name; any other type, a map or list included, is one setting.
func list(prefix string, t reflect.Type) {
	for field := range t.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
		if !field.IsExported() || name == "-" {
			continue
		}
		if name == "" {
			name = strings.ToLower(field.Name)
		}
		if field.Type.Kind() == reflect.Struct {
			list(prefix+name+".", field.Type)
			continue
		}
		fmt.Println(prefix + name)
	}
}
