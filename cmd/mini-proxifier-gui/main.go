package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	webview2 "github.com/jchv/go-webview2"

	"mini-proxifier/internal/app"
	"mini-proxifier/internal/config"
	"mini-proxifier/internal/console"
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/server"
	"mini-proxifier/internal/telemetry"
	"mini-proxifier/internal/tray"
	"mini-proxifier/internal/ui"
	"mini-proxifier/internal/version"
)

func init() {
	// Win32 / WebView2 requires the GUI message loop to stay pinned on the main OS thread.
	runtime.LockOSThread()
	// Activate Per-Monitor V2 High-DPI awareness before any Win32/WebView2 initialization.
	tray.EnableHighDPI()
}

func resolveDefaultPaths() (cfgPath, logPath string) {
	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
		_ = os.Remove(filepath.Join(exeDir, "MiniProxifier.old.exe"))
	}

	userDataDir := exeDir
	if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
		userDataDir = filepath.Join(localApp, "MiniProxifier")
	}

	// Preserve existing portable config.json beside the executable if present;
	// otherwise keep writable config & logs separated in %LOCALAPPDATA%\MiniProxifier.
	portableCfg := filepath.Join(exeDir, "config.json")
	if fileExists(portableCfg) {
		cfgPath = portableCfg
	} else if absCwdCfg, err := filepath.Abs("config.json"); err == nil && fileExists(absCwdCfg) {
		cfgPath = absCwdCfg
	} else {
		cfgPath = filepath.Join(userDataDir, "config.json")
	}

	logPath = filepath.Join(userDataDir, "logs", "mini-proxifier.log")
	if abs, err := filepath.Abs(cfgPath); err == nil {
		cfgPath = abs
	}
	if abs, err := filepath.Abs(logPath); err == nil {
		logPath = abs
	}
	return cfgPath, logPath
}

func main() {
	defaultCfg, defaultLog := resolveDefaultPaths()

	cfgPath := flag.String("config", defaultCfg, "path to JSON configuration file")
	logPath := flag.String("log", defaultLog, "path to persistent rotating log file (empty to disable)")
	listenAddr := flag.String("listen", "127.0.0.1:0", "local loopback HTTP server bind address")
	autostart := flag.Bool("autostart", true, "automatically start interception engine if running as Administrator")
	headless := flag.Bool("headless", false, "run HTTP API + UI server without opening WebView2 window (for testing)")
	debugMode := flag.Bool("debug", false, "enable WebView2 DevTools")
	handoffEvent := flag.String("handoff-event", "", "internal named Win32 event to signal once elevated instance is ready")
	devAuthToken := flag.String("dev-auth-token", "", "optional bootstrap token for headless/dev API clients only")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("MiniProxifier GUI %s\n", version.Version)
		return
	}

	absCfgPath, err := filepath.Abs(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Invalid config path %q: %v\n", *cfgPath, err)
		os.Exit(1)
	}
	absLogPath := *logPath
	if absLogPath != "" {
		if p, err := filepath.Abs(absLogPath); err == nil {
			absLogPath = p
		}
	}

	store := telemetry.NewStore()
	defer store.Close()

	logger := console.NewSafeAsyncLogger(absLogPath, store, 5*1024*1024)
	defer logger.Close()
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	log.SetOutput(logger)

	log.Printf("[INIT]  Mini-Proxifier GUI %s | pid=%d | admin=%v | config=%s", version.Version, os.Getpid(), proc.IsAdmin(), absCfgPath)

	mgr, err := app.NewManager(absCfgPath, absLogPath, store)
	if err != nil {
		log.Printf("[ERROR] Load config failed: %v", err)
		os.Exit(1)
	}
	mgr.SetClearDiskLogFunc(logger.ClearDiskLog)
	mgr.SetDropQueuedSinkLogsFunc(logger.DropQueuedSinkLogs)
	mgr.SetOnConfigChange(func(c *config.Config) {
		logger.SetPersistConnectionDetails(c.PersistConnectionLogs, c.DiagnosticUntilMs)
	})

	uiFS, err := ui.FS()
	if err != nil {
		log.Printf("[ERROR] Load embedded UI failed: %v", err)
		os.Exit(1)
	}

	var (
		trayCtrl *tray.Controller
		wv       webview2.WebView
		quitOnce sync.Once
	)

	var srv *server.Server
	doQuit := func() {
		quitOnce.Do(func() {
			log.Printf("[STOP]  Mini-Proxifier GUI shutting down...")
			if err := mgr.StopEngine(); err != nil {
				log.Printf("[WARN]  Engine stop during shutdown reported error: %v", err)
			}
			if srv != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = srv.Shutdown(ctx)
				cancel()
			}
			if trayCtrl != nil {
				trayCtrl.Cleanup()
			}
			if wv != nil {
				wv.Dispatch(func() {
					wv.Terminate()
				})
			}
		})
	}

	srv = server.New(mgr, uiFS, func() {
		if trayCtrl != nil {
			trayCtrl.ForceQuit()
		} else {
			doQuit()
		}
	})
	if *devAuthToken != "" {
		srv.SetDevBootstrapToken(*devAuthToken)
	}

	url, err := srv.Start(*listenAddr)
	if err != nil {
		log.Printf("[ERROR] Start local UI server failed: %v", err)
		os.Exit(1)
	}
	log.Printf("[READY] Local GUI server listening at %s", url)

	// Confirm config identity & readiness to launching non-admin instance before it closes.
	if *handoffEvent != "" {
		if err := proc.SignalHandoffEvent(*handoffEvent); err != nil {
			log.Printf("[WARN]  Failed to signal elevation handoff event: %v", err)
		}
	}

	if *autostart && proc.IsAdmin() && !*headless {
		if err := mgr.StartEngine(); err != nil {
			log.Printf("[WARN]  Auto-start engine failed: %v", err)
		}
	} else if !proc.IsAdmin() {
		log.Printf("[WARN]  Running without Administrator privileges; click '以管理员身份重启' in UI to enable WinDivert interception.")
	}

	if *headless {
		fmt.Printf("HEADLESS_URL=%s\n", url)
		sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-sigCtx.Done()
		doQuit()
		return
	}

	// Ensure WebView2 UserDataFolder is in a user-writable directory even when elevated as Administrator.
	dataPath := filepath.Join(os.TempDir(), "MiniProxifier-WebView2")
	if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
		dataPath = filepath.Join(localApp, "MiniProxifier", "WebView2")
	}
	_ = os.MkdirAll(dataPath, 0o755)

	dpi := tray.SystemDPI()
	winW, winH := tray.ScaleWindowSize(1220, 780, dpi)
	minW, minH := tray.ScaleWindowSize(940, 600, dpi)

	wv = webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     *debugMode,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  "Mini-Proxifier",
			Width:  winW,
			Height: winH,
			Center: true,
		},
	})
	if wv == nil {
		log.Printf("[ERROR] Failed to initialize Microsoft WebView2 runtime.")
		doQuit()
		os.Exit(1)
	}
	wv.SetSize(int(minW), int(minH), webview2.HintMin)

	// Deliver short-lived, single-use session bootstrap nonces strictly via WebView2's private native IPC bridge
	// (never in URLs, logs, or unauthenticated HTTP responses).
	if err := wv.Bind("__mpIssueAuthNonce", func() (string, error) {
		return srv.IssueBootstrapNonce(), nil
	}); err != nil {
		log.Printf("[ERROR] Failed to bind native auth channel: %v", err)
		doQuit()
		os.Exit(1)
	}

	hwnd := uintptr(wv.Window())
	trayCtrl = tray.Attach(hwnd, tray.Callbacks{
		ShouldCloseToTray: func() bool {
			return mgr.Config().ShouldCloseToTray()
		},
		IsEngineRunning: func() bool {
			return mgr.IsRunning()
		},
		OnToggleEngine: func() {
			if mgr.IsRunning() {
				_ = mgr.StopEngine()
			} else {
				_ = mgr.StartEngine()
			}
		},
		OnQuit: doQuit,
	})

	st := mgr.Status()
	trayCtrl.UpdateStatus(st.EngineRunning, st.EngineError)
	mgr.SetOnStateChange(func() {
		cur := mgr.Status()
		if trayCtrl != nil {
			trayCtrl.UpdateStatus(cur.EngineRunning, cur.EngineError)
		}
		srv.NotifyChange()
	})

	wv.Navigate(url)
	wv.Run()
	doQuit()
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
