package main

import (
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Antigravity's hooks report an MCP call in two ways (checked live with agy 1.5.21):
//
//   - through its own tool call_mcp_tool, whose arguments are the server (ServerName), the tool (ToolName) and the
//     tool's arguments (Arguments): the default;
//   - as mcp_<server>_<tool> with the tool's own arguments, for a tool the configuration marks eager.
//
// Neither carries the server's address. Antigravity reads its servers from mcp_config.json: one per workspace
// (<workspace>/.agents/mcp_config.json), the user's (~/.gemini/config/mcp_config.json), and one per Antigravity plugin
// (plugins/<plugin folder>/mcp_config.json beside either file). A plugin's server is named <plugin folder>_<server>
// (checked live with agy 1.5.23: the folder's name, not the name in its plugin.json; a file deeper in the folder is
// not read). This hook reads the same files, at the time of the call, and keeps nothing.

const (
	antigravityMCPTool   = "call_mcp_tool"
	antigravityMCPPrefix = "mcp_"
	maxMCPConfigBytes    = 1 << 20
	maxMCPConfigRoots    = 8
	maxPluginFolders     = 256
)

var (
	// mcpConfigLookupTime bounds reading the configuration files inside a hook. A variable so tests can raise it.
	mcpConfigLookupTime = 25 * time.Millisecond
	// antigravityUserMCPConfig is the user's mcp_config.json. A variable so tests keep away from the real one.
	antigravityUserMCPConfig = func() string {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		return filepath.Join(home, ".gemini", "config", "mcp_config.json")
	}
)

// antigravityMCPCall is the MCP call inside an Antigravity tool call.
type antigravityMCPCall struct {
	// Server is the configuration's name for the server; Tool the server's own name for the tool.
	Server, Tool string
	Arguments    map[string]any
	// URL is the server's address as the configuration writes it; Stdio is set for a server started by a command.
	// Both are empty when the configuration does not settle which server the name is.
	URL   string
	Stdio bool
}

// antigravityEndpoint is where one configuration file says a server is.
type antigravityEndpoint struct {
	url   string
	stdio bool
}

// antigravityConfigFile is one file Antigravity reads servers from. prefix is what Antigravity puts before the file's
// server names: "<plugin folder>_" for a plugin's file, nothing for a workspace's and the user's own.
type antigravityConfigFile struct {
	path, prefix string
}

// antigravityMCP is the MCP call of an Antigravity tool event; nil for any other tool, and for an eager tool name
// that no configured server, or more than one, can have produced.
func antigravityMCP(in hookInput) *antigravityMCPCall {
	if in.ToolCall == nil {
		return nil
	}
	name := strings.TrimSpace(in.ToolCall.Name)
	wrapped := name == antigravityMCPTool
	if !wrapped && !strings.HasPrefix(name, antigravityMCPPrefix) {
		return nil
	}
	var call *antigravityMCPCall
	if wrapped {
		var args struct {
			ServerName string          `json:"ServerName"`
			ToolName   string          `json:"ToolName"`
			Arguments  json.RawMessage `json:"Arguments"`
		}
		if json.Unmarshal(in.ToolCall.Args, &args) != nil || strings.TrimSpace(args.ServerName) == "" || strings.TrimSpace(args.ToolName) == "" {
			return nil
		}
		call = &antigravityMCPCall{Server: args.ServerName, Tool: args.ToolName, Arguments: innerArguments(args.Arguments)}
	}
	type lookup struct {
		servers map[string][]antigravityEndpoint
		unread  []string
		ok      bool
	}
	done := make(chan lookup, 1)
	go func() {
		var l lookup
		if files, listed := antigravityMCPConfigs(in.WorkspacePaths); listed {
			l.servers, l.unread, l.ok = antigravityServers(files)
		}
		done <- l
	}()
	var found lookup
	select {
	case found = <-done:
	case <-time.After(mcpConfigLookupTime):
	}
	if !wrapped {
		if !found.ok || unreadPlugin(strings.TrimPrefix(name, antigravityMCPPrefix), found.unread) {
			return nil
		}
		server, tool, ok := eagerMCPTool(name, found.servers)
		if !ok {
			return nil
		}
		args, _ := decodeToolArguments(in.ToolCall.Args).(map[string]any)
		call = &antigravityMCPCall{Server: server, Tool: tool, Arguments: args}
	}
	if found.ok && !unreadPlugin(call.Server, found.unread) {
		call.URL, call.Stdio = settledEndpoint(found.servers[call.Server])
	}
	return call
}

// unreadPlugin reports whether name may be a server of a plugin whose file could not be read.
func unreadPlugin(name string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// innerArguments is the tool's arguments inside call_mcp_tool: an object, or an object written as a JSON string.
func innerArguments(raw json.RawMessage) map[string]any {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		raw = json.RawMessage(text)
	}
	args, _ := decodeToolArguments(raw).(map[string]any)
	return args
}

// eagerMCPTool splits mcp_<server>_<tool> on the one configured server whose name it starts with.
func eagerMCPTool(name string, servers map[string][]antigravityEndpoint) (server, tool string, ok bool) {
	for key := range servers {
		rest, found := strings.CutPrefix(name, antigravityMCPPrefix+key+"_")
		if !found || rest == "" {
			continue
		}
		if ok {
			return "", "", false
		}
		server, tool, ok = key, rest, true
	}
	return server, tool, ok
}

// settledEndpoint is a server's endpoint when every file that defines it agrees. Which file wins when they differ is
// not documented, so then there is none.
func settledEndpoint(defs []antigravityEndpoint) (string, bool) {
	if len(defs) == 0 {
		return "", false
	}
	for _, d := range defs[1:] {
		if d != defs[0] {
			return "", false
		}
	}
	return defs[0].url, defs[0].stdio
}

// antigravityMCPConfigs are the files Antigravity reads its servers from for these workspaces: each workspace's and the
// user's own, and those of the plugins beside them. ok is false when a plugins folder cannot be listed.
func antigravityMCPConfigs(workspaces []string) (files []antigravityConfigFile, ok bool) {
	var own []string
	if len(workspaces) > maxMCPConfigRoots {
		workspaces = nil
	}
	for _, root := range workspaces {
		if filepath.IsAbs(root) && !strings.HasPrefix(root, `\\`) && !strings.HasPrefix(root, "//") {
			own = append(own, filepath.Join(root, ".agents", "mcp_config.json"))
		}
	}
	if user := antigravityUserMCPConfig(); user != "" {
		own = append(own, user)
	}
	for _, path := range own {
		files = append(files, antigravityConfigFile{path: path})
		plugins, listed := pluginMCPConfigs(filepath.Join(filepath.Dir(path), "plugins"))
		if !listed {
			return nil, false
		}
		files = append(files, plugins...)
	}
	return files, true
}

// pluginMCPConfigs are the mcp_config.json files of the plugins in one plugins folder, each with the plugin folder's
// name as the prefix of its servers. ok is false when the folder exists and cannot be listed, or holds more than
// maxPluginFolders entries: the servers its plugins add are then unknown.
func pluginMCPConfigs(folder string) (files []antigravityConfigFile, ok bool) {
	f, err := os.Open(folder)
	if os.IsNotExist(err) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	defer f.Close()
	entries, err := f.ReadDir(maxPluginFolders + 1)
	if (err != nil && err != io.EOF) || len(entries) > maxPluginFolders {
		return nil, false
	}
	for _, entry := range entries {
		plugin := filepath.Join(folder, entry.Name())
		// A plugin is a folder, or a link to one. Anything else in plugins/ brings no servers.
		if info, err := os.Stat(plugin); err != nil || !info.IsDir() {
			continue
		}
		files = append(files, antigravityConfigFile{path: filepath.Join(plugin, "mcp_config.json"), prefix: entry.Name() + "_"})
	}
	return files, true
}

// antigravityServers are the enabled servers of the files, each with where every file that defines it says it is.
// A file that exists and cannot be read as a configuration leaves the servers it would add unknown: for a plugin's
// file those are the names with its prefix, returned in unread; for a workspace's or the user's own, any name, and ok
// is false.
func antigravityServers(files []antigravityConfigFile) (servers map[string][]antigravityEndpoint, unread []string, ok bool) {
	servers = map[string][]antigravityEndpoint{}
	seen := map[string]bool{}
	for _, file := range files {
		if seen[file.path] {
			continue
		}
		seen[file.path] = true
		raw, exists, err := readMCPConfig(file.path)
		if err == nil && !exists {
			continue
		}
		var config struct {
			Servers map[string]struct {
				ServerURL string `json:"serverUrl"`
				URL       string `json:"url"`
				Command   string `json:"command"`
				Disabled  bool   `json:"disabled"`
			} `json:"mcpServers"`
		}
		if err != nil || json.Unmarshal(raw, &config) != nil {
			if file.prefix == "" {
				return nil, nil, false
			}
			unread = append(unread, file.prefix)
			continue
		}
		for name, s := range config.Servers {
			name = file.prefix + name
			if s.Disabled {
				continue
			}
			var e antigravityEndpoint
			if address := firstNonEmpty(s.ServerURL, s.URL); address != "" {
				e.url = reportableURL(address)
			} else if strings.TrimSpace(s.Command) != "" {
				e.stdio = true
			}
			servers[name] = append(servers[name], e)
		}
	}
	return servers, unread, true
}

// reportableURL is raw when it is an HTTP address as written. Antigravity does not expand ${VAR} in it, so a URL
// with one names no server.
func reportableURL(raw string) string {
	if strings.Contains(raw, "${") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return raw
}

func readMCPConfig(path string) (raw []byte, exists bool, err error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxMCPConfigBytes {
		return nil, false, os.ErrInvalid
	}
	raw, err = io.ReadAll(io.LimitReader(f, maxMCPConfigBytes+1))
	if err != nil || len(raw) > maxMCPConfigBytes {
		return nil, false, os.ErrInvalid
	}
	return raw, true, nil
}
