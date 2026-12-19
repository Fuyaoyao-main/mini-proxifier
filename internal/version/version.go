package version

// Version is the unified semantic version across CLI, GUI, HTTP status, and releases.
// It can be overridden at build time via:
//   -ldflags "-X mini-proxifier/internal/version.Version=x.y.z"
var Version = "0.5.2"
