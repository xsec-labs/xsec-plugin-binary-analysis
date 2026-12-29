package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/evidence"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/reaclient"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/tools"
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
	evStore, err := evidence.NewStore(dataDir)
	if err != nil {
		return err
	}
	supervisor := reaclient.NewSupervisor(dataDir, rtMgr)
	defer func() {
		_ = supervisor.Close()
	}()
	server := tools.NewServer(tools.Dependencies{
		DataDir:    dataDir,
		Config:     cfgStore,
		Runtime:    rtMgr,
		Evidence:   evStore,
		Supervisor: supervisor,
	})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "reverse_workbench_mcp.started data_dir_configured=true\n")
	return server.Run(ctx, &mcp.StdioTransport{})
}

func requirePluginDataDir() (string, error) {
	value, ok := os.LookupEnv(pluginDataEnv)
	if !ok || strings.TrimSpace(value) == "" {
		return "", errors.New("PLUGIN_DATA is required for reverse-workbench MCP sidecar")
	}
	return strings.TrimSpace(value), nil
}
