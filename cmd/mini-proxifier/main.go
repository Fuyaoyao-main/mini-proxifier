package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"mini-proxifier/internal/config"
	"mini-proxifier/internal/console"
	"mini-proxifier/internal/engine"
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/version"
)

func main() {
	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	defaultCfg := "config.json"
	if cand := filepath.Join(exeDir, "config.json"); fileExists(cand) {
		defaultCfg = cand
	} else if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
		defaultCfg = filepath.Join(localApp, "MiniProxifier", "config.json")
	}
	defaultLog := filepath.Join(exeDir, "mini-proxifier.log")
	if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
		defaultLog = filepath.Join(localApp, "MiniProxifier", "logs", "mini-proxifier-cli.log")
	}

	cfgPath := flag.String("config", defaultCfg, "path to JSON configuration file")
	logPath := flag.String("log", defaultLog, "path to persistent rotating log file (empty to disable)")
	checkOnly := flag.Bool("check-config", false, "validate configuration and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("mini-proxifier %s (WinDivert 2.2 pure-Go)\n", version.Version)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] %v\n", err)
		os.Exit(1)
	}

	if *checkOnly {
		fmt.Printf("Config OK: %s (redirect_port=%d, proxies=%d, rules=%d, default=%s, system_dns=%s)\n",
			*cfgPath, cfg.RedirectPort, len(cfg.Proxies), len(cfg.Rules), cfg.DefaultAction, cfg.EffectiveSystemDNSMode())
		return
	}

	if !proc.IsAdmin() {
		fmt.Fprintf(os.Stderr, "[FATAL] Administrator privileges required to load WinDivert driver. Please run as Administrator (or use run-admin.bat).\n")
		os.Exit(1)
	}

	// Prevent Windows cmd.exe QuickEdit selection mode from freezing console output & WinDivert loops.
	qeDisabled := console.DisableQuickEdit()

	logger := console.NewSafeAsyncLogger(*logPath, os.Stdout, 5*1024*1024)
	logger.SetPersistConnectionDetails(cfg.PersistConnectionLogs, cfg.DiagnosticUntilMs)
	defer logger.Close()
	log.SetOutput(logger)
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	log.Printf("[INIT]  mini-proxifier %s | pid=%d | quickedit_disabled=%v | config=%s | log=%s",
		version.Version, os.Getpid(), qeDisabled, *cfgPath, *logPath)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Also catch window close button (CTRL_CLOSE_EVENT) so WinDivert handles always unload cleanly.
	console.RegisterCloseHandler(cancel)

	eng := engine.New(cfg)
	if err := eng.Run(ctx); err != nil {
		log.Printf("[FATAL] %v", err)
		logger.Close()
		os.Exit(1)
	}
	log.Printf("[EXIT]  Stopped cleanly.")
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
