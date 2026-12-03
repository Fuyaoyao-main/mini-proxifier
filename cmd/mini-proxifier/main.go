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
)

const appVersion = "0.3.0"

func main() {
	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	defaultCfg := "config.json"
	if cand := filepath.Join(exeDir, "config.json"); fileExists(cand) {
		defaultCfg = cand
	}
	defaultLog := filepath.Join(exeDir, "mini-proxifier.log")

	cfgPath := flag.String("config", defaultCfg, "path to JSON configuration file")
	logPath := flag.String("log", defaultLog, "path to persistent log file (empty to disable)")
	checkOnly := flag.Bool("check-config", false, "validate configuration and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("mini-proxifier %s (WinDivert 2.2 pure-Go)\n", appVersion)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] %v\n", err)
		os.Exit(1)
	}

	if *checkOnly {
		fmt.Printf("Config OK: %s (redirect_port=%d, proxies=%d, rules=%d, default=%s)\n",
			*cfgPath, cfg.RedirectPort, len(cfg.Proxies), len(cfg.Rules), cfg.DefaultAction)
		return
	}

	if !proc.IsAdmin() {
		fmt.Fprintf(os.Stderr, "[FATAL] Administrator privileges required to load WinDivert driver. Please run as Administrator (or use run-admin.bat).\n")
		os.Exit(1)
	}

	// Prevent Windows cmd.exe QuickEdit selection mode from freezing console output & WinDivert loops.
	qeDisabled := console.DisableQuickEdit()

	closeLog := console.SetupAsyncLogger(*logPath)
	defer closeLog()

	log.Printf("[INIT]  mini-proxifier %s | pid=%d | quickedit_disabled=%v | log=%s",
		appVersion, os.Getpid(), qeDisabled, *logPath)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Also catch window close button (CTRL_CLOSE_EVENT) so WinDivert handles always unload cleanly.
	console.RegisterCloseHandler(cancel)

	eng := engine.New(cfg)
	if err := eng.Run(ctx); err != nil {
		log.Printf("[FATAL] %v", err)
		closeLog()
		os.Exit(1)
	}
	log.Printf("[EXIT]  Stopped cleanly.")
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
