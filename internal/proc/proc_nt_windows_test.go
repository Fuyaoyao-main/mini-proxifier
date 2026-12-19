package proc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQueryProcessImagePathByNtSelf(t *testing.T) {
	pid := uint32(os.Getpid())
	ntResolved := queryProcessImagePathByNt(pid)
	if ntResolved == "" {
		t.Fatal("expected queryProcessImagePathByNt to resolve current process")
	}
	base := strings.ToLower(filepath.Base(ntResolved))
	if !strings.HasSuffix(base, ".exe") {
		t.Fatalf("expected .exe basename from Nt fallback, got %q (full=%q)", base, ntResolved)
	}
	// Drive-letter conversion should produce a standard Win32 path when on a mounted volume.
	if len(ntResolved) < 3 || ntResolved[1] != ':' {
		t.Logf("note: process resides on non-drive-letter or junction volume: %s", ntResolved)
	}
}

func TestApplyDriveMappingsPrefixBoundary(t *testing.T) {
	mappings := []ntDriveMapping{
		{device: `\Device\HarddiskVolume10`, drive: "D:"},
		{device: `\Device\HarddiskVolume1`, drive: "C:"},
	}

	got, ok := applyDriveMappings(`\Device\HarddiskVolume10\Games\app.exe`, mappings)
	if !ok || got != `D:\Games\app.exe` {
		t.Fatalf("got (%q, %v), want (D:\\Games\\app.exe, true)", got, ok)
	}

	got2, ok2 := applyDriveMappings(`\Device\HarddiskVolume1\Windows\System32\svchost.exe`, mappings)
	if !ok2 || got2 != `C:\Windows\System32\svchost.exe` {
		t.Fatalf("got (%q, %v), want (C:\\Windows\\System32\\svchost.exe, true)", got2, ok2)
	}

	// Must NOT mistakenly match \Device\HarddiskVolume1 against \Device\HarddiskVolume12.
	if got3, ok3 := applyDriveMappings(`\Device\HarddiskVolume12\foo.exe`, mappings); ok3 {
		t.Fatalf("unexpected partial prefix match: %q", got3)
	}
}

func TestNtDevicePathToWin32MUP(t *testing.T) {
	got := ntDevicePathToWin32(`\Device\Mup\fileserver\share\tool.exe`)
	if got != `\\fileserver\share\tool.exe` {
		t.Fatalf("got %q, want \\\\fileserver\\share\\tool.exe", got)
	}
}

func TestQueryProcessInfoResolvesProtectedWindowsServices(t *testing.T) {
	// Verify that running PPL / SYSTEM processes (such as lsass.exe or MsMpEng.exe)
	// resolve cleanly through the NtQuerySystemInformation fallback even when OpenProcess fails.
	running, err := ListRunningProcesses()
	if err != nil {
		t.Fatalf("ListRunningProcesses failed: %v", err)
	}
	checked := 0
	for _, rp := range running {
		lower := strings.ToLower(rp.Name)
		if lower == "lsass.exe" || lower == "msmpeng.exe" || lower == "mpdefendercoreservice.exe" {
			info := queryProcessInfo(rp.PID)
			if !strings.EqualFold(info.Name, rp.Name) {
				t.Errorf("queryProcessInfo(%d / %s) returned %+v", rp.PID, rp.Name, info)
			}
			if info.Path == "" {
				t.Errorf("expected non-empty path for protected process %s (PID %d)", rp.Name, rp.PID)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Log("no lsass/Defender process visible in snapshot; skipped live PPL assertion")
	}
}
