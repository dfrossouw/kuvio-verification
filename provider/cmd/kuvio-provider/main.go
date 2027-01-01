// Command kuvio-provider is the provider agent installed on a provider's own
// machine. It registers a node, publishes heartbeats, claims serverless jobs,
// executes them locally in a sandbox, and reports results and earnings.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dfrossouw/kuvio-verification/provider/internal/agent"
	"github.com/dfrossouw/kuvio-verification/provider/internal/appui"
	"github.com/dfrossouw/kuvio-verification/provider/internal/client"
	"github.com/dfrossouw/kuvio-verification/provider/internal/config"
)

func usage() {
	fmt.Printf(`Kuvio provider agent v%s

Install and run a compute node on your own machine. Jobs are pulled from the
Kuvio network, run in a sandboxed JavaScript runtime, and billed to clients.

Usage:
  kuvio-provider app [--port N]        Open the local provider dashboard (default)
  kuvio-provider init [flags]          Configure this machine (interactive)
  kuvio-provider run [--verbose]       Start the headless agent daemon
  kuvio-provider doctor                Diagnose connectivity and configuration
  kuvio-provider status                Provider profile status
  kuvio-provider schedule              List weekly availability windows
  kuvio-provider schedule add          Add an availability window
  kuvio-provider schedule remove ID    Remove a window
  kuvio-provider nodes                 List this account's agent nodes
  kuvio-provider nodes remove ID       Retire a node
  kuvio-provider earnings              View earnings and available balance
  kuvio-provider withdraw AMOUNT --to DESTINATION
                                       Request an earnings withdrawal
  kuvio-provider pause | resume        Pause/resume job routing
  kuvio-provider version               Print version
  kuvio-provider help                  This help

Common flags (all commands): --api-url URL --token JWT
Environment: KUVIO_API_URL, KUVIO_TOKEN, KUVIO_CONFIG

First time:  kuvio-provider app   (opens the local dashboard)
`, config.Version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	if cmd == "help" || cmd == "--help" || cmd == "-h" {
		usage()
		return
	}
	if cmd == "version" {
		fmt.Println(config.Version)
		return
	}

	cfg, err := config.Load()
	if err != nil {
		fail(err)
	}
	args = commonFlags(&cfg, args)

	switch cmd {
	case "app", "ui":
		doApp(cfg, args)
	case "init":
		doInit(&cfg, args)
	case "run":
		doRun(cfg, args)
	case "doctor":
		doDoctor(cfg)
	case "status":
		pretty(client.New(cfg.APIURL, cfg.Token).Status())
	case "earnings":
		pretty(client.New(cfg.APIURL, cfg.Token).Earnings())
	case "schedule":
		doSchedule(cfg, args)
	case "nodes":
		doNodes(cfg, args)
	case "withdraw":
		doWithdraw(cfg, args)
	case "pause":
		pretty(client.New(cfg.APIURL, cfg.Token).Pause())
	case "resume":
		pretty(client.New(cfg.APIURL, cfg.Token).Resume())
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
}

// commonFlags extracts only the two global flags, leaving every other flag
// for the command's own FlagSet. Supports both "--flag value" and "--flag=value".
func commonFlags(cfg *config.Config, args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "--api-url=") {
			cfg.APIURL = strings.TrimPrefix(a, "--api-url=")
			continue
		}
		if a == "--api-url" && i+1 < len(args) {
			cfg.APIURL = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--token=") {
			cfg.Token = strings.TrimPrefix(a, "--token=")
			continue
		}
		if a == "--token" && i+1 < len(args) {
			cfg.Token = args[i+1]
			i++
			continue
		}
		out = append(out, a)
	}
	return out
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func pretty(v any, err error) {
	if err != nil {
		fail(err)
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func needToken(cfg config.Config) {
	if cfg.Token == "" {
		fail(fmt.Errorf("no token configured — run `kuvio-provider init` or set KUVIO_TOKEN"))
	}
}

// doApp starts the embedded local web dashboard on 127.0.0.1. It is the
// primary way to configure schedules and compute limits.
func doApp(cfg config.Config, args []string) {
	fs := flag.NewFlagSet("app", flag.ExitOnError)
	port := fs.Int("port", cfg.UIPort, "loopback port for the local dashboard")
	noOpen := fs.Bool("no-open", false, "do not launch a browser")
	noStart := fs.Bool("no-start", false, "do not start the node automatically")
	_ = fs.Parse(args)

	srv, err := appui.New(*port, !*noStart)
	if err != nil {
		fail(err)
	}
	defer srv.Close()

	bound, httpSrv, err := srv.Listen()
	if err != nil {
		fail(err)
	}
	url := fmt.Sprintf("http://127.0.0.1:%d", bound)
	fmt.Printf("Kuvio provider app v%s\n", config.Version)
	fmt.Printf("Dashboard: %s\n", url)
	fmt.Println("Press Ctrl+C to stop the app (the node stops with it).")

	if !*noOpen {
		openBrowser(url)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	fmt.Println("\nProvider app stopped.")
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func doInit(cfg *config.Config, args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	name := fs.String("name", cfg.NodeName, "node name")
	region := fs.String("region", cfg.Region, "region label")
	cpu := fs.Int("cpu", cfg.CPUCores, "CPU cores to advertise")
	mem := fs.Int("memory", cfg.MemoryMB, "memory in MB to advertise")
	yes := fs.Bool("yes", false, "accept defaults without prompts")
	_ = fs.Parse(args)
	_ = yes

	reader := bufio.NewReader(os.Stdin)
	fmt.Println("Kuvio provider setup")
	fmt.Println("────────────────────────────────────────────")
	cfg.APIURL = config.Prompt(reader, "API URL", cfg.APIURL)
	if cfg.Token == "" {
		cfg.Token = strings.TrimSpace(config.Prompt(reader, "Provider access token (from dashboard)", ""))
	}
	cfg.NodeName = config.Prompt(reader, "Node name", *name)
	cfg.Region = config.Prompt(reader, "Region (e.g. eu-west, home)", *region)
	if s := config.Prompt(reader, "CPU cores to advertise", strconv.Itoa(*cpu)); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			cfg.CPUCores = n
		}
	}
	if s := config.Prompt(reader, "Memory in MB", strconv.Itoa(*mem)); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			cfg.MemoryMB = n
		}
	}

	needToken(*cfg)
	c := client.New(cfg.APIURL, cfg.Token)
	me, err := c.Me()
	if err != nil {
		fail(fmt.Errorf("token validation failed: %w", err))
	}
	if err := cfg.Save(); err != nil {
		fail(err)
	}
	fmt.Printf("\n✓ Connected as %v (%v)\n", me["email"], me["role"])
	fmt.Printf("✓ Config saved to %s (mode 0600)\n", config.Path())
	fmt.Println("\nNext steps:")
	fmt.Println("  1. Open the local app: kuvio-provider app")
	fmt.Println("  2. Set your weekly windows and compute allowance in the browser.")
	fmt.Println("  3. Start your node from the Overview tab.")
}

func doRun(cfg config.Config, args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	verbose := fs.Bool("verbose", false, "log every heartbeat and job")
	_ = fs.Parse(args)
	needToken(cfg)
	c := client.New(cfg.APIURL, cfg.Token)
	me, err := c.Me()
	if err != nil {
		fail(fmt.Errorf("token validation failed: %w", err))
	}
	fmt.Printf("Authenticated as %v (%v)\n", me["email"], me["role"])
	if err := agent.Run(cfg, c, *verbose); err != nil {
		fail(err)
	}
}

func doDoctor(cfg config.Config) {
	needToken(cfg)
	c := client.New(cfg.APIURL, cfg.Token)
	ok := true
	check := func(label string, err error, detail string) {
		mark := "✓"
		if err != nil {
			mark = "✗"
			ok = false
			detail = err.Error()
		}
		fmt.Printf("%s %-28s %s\n", mark, label, detail)
	}
	_, err := c.Health()
	check("API reachable", err, "HTTP "+cfg.APIURL)
	me, err := c.Me()
	check("Token valid", err, "")
	if err == nil {
		check("Role", nil, fmt.Sprint(me["role"]))
	}
	st, err := c.Status()
	check("Provider profile", err, fmt.Sprint(st["status"]))
	scheds, err := c.Schedules()
	today := time.Now().Weekday().String()
	covered := false
	for _, s := range scheds {
		m, _ := s.(map[string]any)
		if m["day_of_week"] == today || m["day"] == today {
			covered = true
		}
	}
	if err == nil && !covered {
		fmt.Printf("! %-28s no window for %s — you won't receive jobs today\n", "Availability", today)
	} else {
		check("Availability", err, fmt.Sprintf("%d window(s)", len(scheds)))
	}
	nodes, err := c.Nodes()
	online := 0
	for _, n := range nodes {
		if m, ok := n.(map[string]any); ok && m["online"] == true {
			online++
		}
	}
	if err == nil && online == 0 {
		fmt.Printf("! %-28s none online — run `kuvio-provider run`\n", "Agent nodes")
	} else {
		check("Agent nodes", err, fmt.Sprintf("%d online", online))
	}
	check("Config file", nil, config.Path())
	if !ok {
		os.Exit(1)
	}
	fmt.Println("\nAll checks passed.")
}

func doSchedule(cfg config.Config, args []string) {
	needToken(cfg)
	if len(args) > 0 && args[0] == "add" {
		fs := flag.NewFlagSet("schedule add", flag.ExitOnError)
		day := fs.String("day", time.Now().Weekday().String(), "Monday..Sunday")
		start := fs.String("start", "00:00", "HH:MM")
		end := fs.String("end", "23:59", "HH:MM")
		_ = fs.Parse(args[1:])
		pretty(client.New(cfg.APIURL, cfg.Token).Post("/provider/schedule", map[string]any{
			"day_of_week": *day, "start_time": *start, "end_time": *end,
		}))
		return
	}
	if len(args) >= 2 && args[0] == "remove" {
		pretty(client.New(cfg.APIURL, cfg.Token).Delete("/provider/schedule/" + args[1]))
		return
	}
	scheds, err := client.New(cfg.APIURL, cfg.Token).Schedules()
	if err != nil {
		fail(err)
	}
	if len(scheds) == 0 {
		fmt.Println("No availability windows. Add one: kuvio-provider schedule add --day Monday --start 09:00 --end 17:00")
		return
	}
	for _, s := range scheds {
		m, _ := s.(map[string]any)
		id, _ := m["id"].(string)
		fmt.Printf("%s  %-10s %s–%s\n", short(id), m["day_of_week"], m["start_time"], m["end_time"])
	}
}

func doNodes(cfg config.Config, args []string) {
	needToken(cfg)
	if len(args) >= 2 && args[0] == "remove" {
		pretty(client.New(cfg.APIURL, cfg.Token).DeleteNode(args[1]))
		return
	}
	nodes, err := client.New(cfg.APIURL, cfg.Token).Nodes()
	if err != nil {
		fail(err)
	}
	if len(nodes) == 0 {
		fmt.Println("No nodes registered. Run `kuvio-provider run` to bring this machine online.")
		return
	}
	for _, n := range nodes {
		m, _ := n.(map[string]any)
		id, _ := m["id"].(string)
		mark := "offline"
		if m["online"] == true {
			mark = "online "
		}
		fmt.Printf("%s  %-20s %-12s %vs / %vMB  last seen %v\n", short(id), m["name"], mark, m["cpu_cores"], m["memory_mb"], m["last_seen"])
	}
}

func doWithdraw(cfg config.Config, args []string) {
	needToken(cfg)
	fs := flag.NewFlagSet("withdraw", flag.ExitOnError)
	to := fs.String("to", "", "payout destination (bank account or Lightning destination)")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fail(fmt.Errorf("usage: kuvio-provider withdraw AMOUNT --to DESTINATION"))
	}
	amount, err := strconv.ParseFloat(fs.Arg(0), 64)
	if err != nil || amount <= 0 {
		fail(fmt.Errorf("amount must be a positive number"))
	}
	if *to == "" {
		fail(fmt.Errorf("--to is required"))
	}
	pretty(client.New(cfg.APIURL, cfg.Token).Withdraw(amount, *to))
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
