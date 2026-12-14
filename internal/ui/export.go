package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/moexx399/infi9/internal/infisical"
	"gopkg.in/yaml.v3"
)

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func defaultExportName(project, env, path string) string {
	name := project + "_" + env
	if p := strings.Trim(path, "/"); p != "" {
		name += "_" + strings.ReplaceAll(p, "/", "-")
	}
	return unsafeName.ReplaceAllString(name, "_") + ".env"
}

// exportSecrets fetches the values of keys and writes them to file (0600,
// never overwriting). The format follows the extension.
func (a *App) exportSecrets(p infisical.Project, env, path string, keys []string, file string) {
	file = strings.TrimSpace(file)
	if file == "" {
		return
	}
	if strings.HasPrefix(file, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			file = filepath.Join(home, file[2:])
		}
	}
	a.flash(colFlashInfo, fmt.Sprintf("Exporting %d secrets…", len(keys)))
	var written string
	a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		values := make(map[string]string, len(keys))
		var (
			mu       sync.Mutex
			wg       sync.WaitGroup
			firstErr error
		)
		sem := make(chan struct{}, 4)
		for _, k := range keys {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				s, err := api.GetSecret(ctx, p.ID, env, path, k)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					if firstErr == nil {
						firstErr = fmt.Errorf("%s: %w", k, err)
					}
					return
				}
				values[k] = s.Value
			}()
		}
		wg.Wait()
		if firstErr != nil {
			return nil, firstErr
		}
		data, err := encodeExport(file, keys, values)
		if err != nil {
			return nil, err
		}
		if err := writeNew(file, data); err != nil {
			return nil, err
		}
		written = file
		return nil, nil
	}, func(err error) {
		if err == nil {
			a.flash(colOK, fmt.Sprintf("Exported %d secrets to %s (mode 0600)", len(keys), written))
		}
	})
}

func encodeExport(file string, keys []string, values map[string]string) ([]byte, error) {
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	switch strings.ToLower(filepath.Ext(file)) {
	case ".json":
		m := make(map[string]string, len(values))
		for _, k := range sorted {
			m[k] = values[k]
		}
		b, err := json.MarshalIndent(m, "", "  ")
		return append(b, '\n'), err
	case ".yaml", ".yml":
		var node yaml.Node
		node.Kind = yaml.MappingNode
		for _, k := range sorted {
			node.Content = append(node.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Value: k},
				&yaml.Node{Kind: yaml.ScalarNode, Value: values[k], Style: yaml.DoubleQuotedStyle})
		}
		return yaml.Marshal(&node)
	default:
		var b strings.Builder
		for _, k := range sorted {
			fmt.Fprintf(&b, "%s=%s\n", k, dotenvQuote(values[k]))
		}
		return []byte(b.String()), nil
	}
}

// dotenvQuote single-quotes values when needed; multi-line values use
// double quotes with escaped newlines, which dotenv parsers understand.
func dotenvQuote(v string) string {
	if v == "" {
		return "''"
	}
	if strings.ContainsAny(v, "\n\r") {
		r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`)
		return `"` + r.Replace(v) + `"`
	}
	if strings.ContainsAny(v, " \t#'\"$`\\=") {
		if !strings.Contains(v, "'") {
			return "'" + v + "'"
		}
		r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`")
		return `"` + r.Replace(v) + `"`
	}
	return v
}

func writeNew(file string, data []byte) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists; pick another name", file)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
