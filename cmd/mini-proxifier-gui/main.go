package main

import (
	"context"
	"flag"
	"fmt"
	"io"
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
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/server"
	"mini-proxifier/internal/telemetry"
	"mini-proxifier/internal/tray"
	"mini-proxifier/internal/ui"
)

func init() {
	// Win32 / WebView2 requires the GUI message loop to stay pinned on the main OS thread.
	runtime.LockOSThread()
	// Activate Per-Monitor V2 High-DPI awareness before any Win32/WebView2 initialization.
	tray.EnableHighDPI()
}

func main() {
	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
		// Best-effort cleanup of previous binary renamed during hot upgrade.
		_ = os.Remove(filepath.Join(exeDir, "MiniProxifier.old.exe"))
	}
	defaultCfg := filepath.Join(exeDir, "config.json")
	if !fileExists(defaultCfg) {
		defaultCfg = "config.json"
	}
	defaultLog := filepath.Join(exeDir, "mini-proxifier.log")

	cfgPath := flag.String("config", defaultCfg, "path to JSON configuration file")
	logPath := flag.String("log", defaultLog, "path to persistent log file")
	listenAddr := flag.String("listen", "127.0.0.1:0", "local HTTP server bind address")
	autostart := flag.Bool("autostart", true, "automatically start interception engine if running as Administrator")
	headless := flag.Bool("headless", false, "run HTTP API + UI server without opening WebView2 window (for testing)")
	debugMode := flag.Bool("debug", false, "enable WebView2 DevTools")
	flag.Parse()

	store := telemetry.NewStore()
	defer store.Close()

	closeFileLog := setupFileAndStoreLogger(*logPath, store)
	defer closeFileLog()

	log.Printf("[INIT]  Mini-Proxifier GUI %s | pid=%d | admin=%v", app.AppVersion, os.Getpid(), proc.IsAdmin())

	mgr, err := app.NewManager(*cfgPath, *logPath, store)
	if err != nil {
		log.Printf("[ERROR] Load config failed: %v", err)
		os.Exit(1)
	}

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
			mgr.StopEngine()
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
	url, err := srv.Start(*listenAddr)
	if err != nil {
		log.Printf("[ERROR] Start local UI server failed: %v", err)
		os.Exit(1)
	}
	log.Printf("[READY] Local GUI server listening at %s", url)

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
				mgr.StopEngine()
			} else {
				_ = mgr.StartEngine()
			}
		},
		OnQuit: doQuit,
	})

	// Keep tray icon status synchronized with engine state.
	trayCtrl.UpdateState(mgr.IsRunning())
	prevNotify := func() {
		trayCtrl.UpdateState(mgr.IsRunning())
	}
	mgr.SetOnStateChange(func() {
		prevNotify()
	})
	// Re-hook SSE wake + tray icon update cleanly.
	srv = rewireStateHook(srv, mgr, trayCtrl)

	wv.Navigate(url)
	wv.Run()
	doQuit()
}

func rewireStateHook(srv *server.Server, mgr *app.Manager, trayCtrl *tray.Controller) *server.Server {
	mgr.SetOnStateChange(func() {
		if trayCtrl != nil {
			trayCtrl.UpdateState(mgr.IsRunning())
		}
		srv.NotifyChange()
	})
	return srv
}

type asyncMultiWriter struct {
	ch chan string
}

func (w *asyncMultiWriter) Write(p []byte) (int, error) {
	select {
	case w.ch <- string(p):
	default:
	}
	return len(p), nil
}

func setupFileAndStoreLogger(logPath string, store *telemetry.Store) func() {
	var file *os.File
	if logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			file = f
		}
	}

	aw := &asyncMultiWriter{ch: make(chan string, 1024)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for msg := range aw.ch {
			_, _ = store.Write([]byte(msg))
			if file != nil {
				_, _ = io.WriteString(file, msg)
			}
		}
	}()

	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	log.SetOutput(aw)

	return func() {
		close(aw.ch)
		<-done
		if file != nil {
			_ = file.Close()
		}
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
