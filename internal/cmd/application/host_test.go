package application

import (
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// A directory entry with no host (an INFRA app without a domain) has an empty or null URL. The
// table shows a dash, and no bare "https://" is printed.
func TestDirectoryListShowsDashForEmptyURL(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newFake()
	p.answers["GET /api/v1/apps"] = reply(`[
		{"id":"0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a3001","slug":"infra-tool","name":"Infra tool","url":"","favorite":false},
		{"id":"0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a3002","slug":"wiki-null","name":"Wiki","url":null,"favorite":true}]`)
	env := cmdtest.New(t, p, nil)
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "list", "--directory"); err != nil {
		t.Fatal(err)
	}
	out := env.Out.String()
	if strings.Contains(out, "https://") || strings.Count(out, "—") < 2 {
		t.Fatalf("directory list without URLs:\n%s", out)
	}
}
