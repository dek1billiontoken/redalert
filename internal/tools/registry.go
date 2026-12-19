package tools

import (
	"strings"
)

// builtinSpecs assembles every built-in tool in the canonical order.
func builtinSpecs() []*ToolSpec {
	specs := []*ToolSpec{
		httpRequestSpec(),
		dnsLookupSpec(),
		portScanSpec(),
		tlsInfoSpec(),
		webCrawlSpec(),
	}
	specs = append(specs, externalSpecs()...)
	specs = append(specs, githubSpecs()...)
	specs = append(specs, c2Specs()...)
	specs = append(specs,
		runCommandSpec(),
		readFileSpec(),
		writeFileSpec(),
		listDirSpec(),
		fileInfoSpec(),
		stringsExtractSpec(),
		grepWorkspaceSpec(),
		repoInfoSpec(),
		gitLogSpec(),
		findPatchCommitsSpec(),
		patchDiffSpec(),
		gitShowCommitSpec(),
	)
	specs = append(specs, findingSpecs()...)
	return specs
}

// BuildRegistry builds the full built-in tool registry.
func BuildRegistry() *Registry {
	return NewRegistry().Register(builtinSpecs()...)
}

// CatalogEntry describes a tool for CLI/TUI display.
type CatalogEntry struct {
	Name        string
	Category    string
	Description string
}

// ToolCatalog returns (name, category, first description line) per registered tool.
func ToolCatalog() []CatalogEntry {
	registry := BuildRegistry()
	out := make([]CatalogEntry, 0, len(registry.Names()))
	for _, name := range registry.Names() {
		spec := registry.Get(name)
		if spec == nil {
			continue
		}
		desc := spec.Description
		if i := strings.Index(desc, "\n"); i >= 0 {
			desc = desc[:i]
		}
		out = append(out, CatalogEntry{Name: spec.Name, Category: spec.Category, Description: desc})
	}
	return out
}
