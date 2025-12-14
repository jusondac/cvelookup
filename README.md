# CVE Lookup Panel

A terminal-based application for managing domains and tracking CVE (Common Vulnerabilities and Exposures) using the tview library in Go.

## Features

- **Multi-panel TUI layout** with title and help bars
- **Domain management** with add, list, and selection capabilities
- **CVE scanning** with simulated vulnerability detection
- **Nmap integration** for network scanning simulation
- **Encrypted state persistence** using AES-GCM encryption
- **Real-time updates** with async scanning
- **Keyboard-driven interface** for efficient navigation

## Architecture

The project follows SOLID principles with a clean separation of concerns:

```
cve/
├── handlers/       # Business logic handlers
│   ├── state_manager.go    # State persistence with encryption
│   ├── domain_handler.go   # Domain management
│   ├── cve_checker.go      # CVE scanning
│   └── nmap_scanner.go     # Network scanning
├── models/         # Data models
│   ├── domain.go           # Domain entity
│   ├── cve.go              # CVE entity
│   └── state.go            # Application state
├── panels/         # UI components
│   ├── domain_list.go      # Domain list panel (X)
│   ├── domain_info.go      # Domain info panel (Y)
│   ├── cve_list.go         # CVE list panel (Z)
│   └── nmap_log.go         # Nmap log panel (A)
├── utils/          # Utility functions
│   ├── encryption.go       # AES-GCM encryption
│   ├── builder.go          # Detail panel builder
│   └── helpers.go          # Helper functions
└── main.go         # Application entry point
```

## Panel Layout

```
┌─────────────────────────────────────────────┐
│          CVE LOOKUP PANEL                   │
├───────┬─────────────────┬───────────────────┤
│   X   │        Y        │        Z          │
│       │                 │                   │
│   X   │        Y        │        Z          │
├───────┴─────────────────────────────────────┤
│                  A                          │
│                                             │
│                  A                          │
├─────────────────────────────────────────────┤
│  a:Add | c:Check | ↑/↓:Nav | Tab:Focus...  │
└─────────────────────────────────────────────┘

X = Domain List
Y = Domain Info
Z = CVE List
A = Nmap Logs
```

## Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `a` | Add new domain |
| `c` | Check CVE for selected domain |
| `↑`/`↓` | Navigate domain list |
| `i` | Scroll CVE list up |
| `k` | Scroll CVE list down |
| `Tab` | Cycle focus between panels |
| `q` | Quit and save state |

## Installation

```bash
# Clone the repository
git clone <repository-url>
cd cve

# Install dependencies
go mod download

# Build the application
go build -o cve-lookup

# Run
./cve-lookup
```

## Usage

1. **Adding a domain**: Press `a` and enter the domain name
2. **Scanning for CVEs**: Select a domain and press `c`
3. **Viewing details**: Use arrow keys to navigate domains; info updates automatically
4. **Navigating CVEs**: Use `i` and `k` to scroll through the CVE list
5. **Switching panels**: Press `Tab` to cycle focus between panels
6. **Exiting**: Press `q` to quit and automatically save state

## State Persistence

The application automatically saves its state to an encrypted file (`~/.cve-lookup-state.enc`) when you quit. The state includes:

- List of added domains
- Discovered CVEs
- Domain metadata (IP, status, last checked time)

**Note**: The default encryption password is `default-password-change-me`. In production, this should be changed to a user-provided password.

## Dependencies

- [tview](https://github.com/rivo/tview) - Terminal UI library
- [tcell](https://github.com/gdamore/tcell) - Terminal cell library

## SOLID Principles Implementation

- **Single Responsibility Principle (SRP)**: Each handler manages one concern (state, domains, CVEs, scanning)
- **Open/Closed Principle (OCP)**: Handlers use callbacks for extensibility without modification
- **Interface Segregation Principle (ISP)**: Clean, focused interfaces for each component
- **Dependency Inversion Principle (DIP)**: Components depend on abstractions (callbacks, interfaces)

## Future Enhancements

- Integration with real CVE databases (NVD, CVE Details)
- Actual nmap command execution
- Export reports to various formats (PDF, CSV, JSON)
- Multi-user support with different encryption keys
- Advanced filtering and search capabilities
- Notification system for new CVEs

## License

MIT License

## Author

Built with Go and tview
