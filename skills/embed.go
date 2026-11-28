// Package skills embeds the Agent Skills shipped with the CLI, so `hsulab agent` works offline
// and always matches the binary's version. The files in this directory are the canonical copies.
package skills

import (
	"bytes"
	"embed"
	"io/fs"
)

//go:embed hsulab
var files embed.FS

// Name is the skill's name and the directory it is installed as.
const Name = "hsulab"

// Skill returns the files of the hsulab skill, rooted at the skill directory
// (SKILL.md and any references).
func Skill() fs.FS {
	sub, err := fs.Sub(files, Name)
	if err != nil {
		panic(err) // the directory is embedded at build time
	}
	return sub
}

// Document returns the skill's SKILL.md, front matter included.
func Document() []byte {
	data, err := fs.ReadFile(files, Name+"/SKILL.md")
	if err != nil {
		panic(err) // the file is embedded at build time
	}
	return data
}

// Body returns SKILL.md without its YAML front matter.
func Body() []byte {
	doc := Document()
	normalized := bytes.ReplaceAll(doc, []byte("\r\n"), []byte("\n"))
	if !bytes.HasPrefix(normalized, []byte("---\n")) {
		return doc
	}
	end := bytes.Index(normalized[4:], []byte("\n---\n"))
	if end < 0 {
		return doc
	}
	return bytes.TrimLeft(normalized[4+end+5:], "\n")
}
