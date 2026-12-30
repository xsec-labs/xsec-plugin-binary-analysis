package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/caller"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/engine"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/ghidra"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/hostnotify"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/journal"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/tools"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/workbench"
	"github.com/xsec-labs/xsec-plugins/sdk/go/hostsdk"
)

const pluginDataEnv = "PLUGIN_DATA"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "reverse_workbench_mcp.fatal error=%v\n", err)
		os.Exit(1)
	}
}

func run() error {
	dataDir, err := requirePluginDataDir()
	if err != nil {
		return err
	}
	cfgStore, err := config.NewStore(dataDir)
	if err != nil {
		return err
	}
	rtMgr, err := runtime.NewManager(dataDir)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	transport := &hostnotify.Transport{Inner: &mcp.StdioTransport{}}
	changed := func() {
		if err := transport.Changed(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "reverse_workbench_mcp.notify_failed error=%v\n", err)
		}
	}
	installer := &ghidra.Installer{DataDir: dataDir, Changed: changed}
	rea := engine.Managed{DataDir: dataDir, Runtime: rtMgr, Config: cfgStore, Engine: installer}
	setup := &tools.Setup{DataDir: dataDir, Config: cfgStore, Runtime: rtMgr, REA: rea, Engine: installer, Changed: changed}
	installer.Installed = setup.EngineInstalled
	pool := engine.NewPool(rea)
	service := workbench.New(journal.New(dataDir), pool, changed, func() time.Duration {
		cfg, err := cfgStore.Load()
		if err != nil {
			return config.DefaultTimeoutSecs * time.Second
		}
		return time.Duration(cfg.EffectiveTimeout()) * time.Second
	})
	defer func() {
		installer.Close()
		service.Close()
		pool.Close()
	}()
	server := tools.NewServer(tools.Dependencies{
		DataDir:   dataDir,
		Config:    cfgStore,
		Runtime:   rtMgr,
		Workbench: service,
		Callers:   callers(),
		Setup:     setup,
	})
	fmt.Fprintf(os.Stderr, "reverse_workbench_mcp.started data_dir_configured=true\n")
	return server.Run(ctx, transport)
}

// callers identifies callers through the Host RPC the Host injects. Without it the settings calls
// still work, and every call that reads or writes records fails.
func callers() caller.Resolver {
	endpoint, _ := hostsdk.EndpointFromEnv()
	client, err := hostsdk.New(endpoint, 30*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "reverse_workbench_mcp.host_rpc_unavailable error=%v\n", err)
		return caller.Unavailable{Err: err}
	}
	return caller.Host{Client: client}
}

func requirePluginDataDir() (string, error) {
	value, ok := os.LookupEnv(pluginDataEnv)
	if !ok || strings.TrimSpace(value) == "" {
		return "", errors.New("PLUGIN_DATA is required for reverse-workbench MCP sidecar")
	}
	return strings.TrimSpace(value), nil
}
