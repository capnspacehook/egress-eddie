package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	"github.com/landlock-lsm/go-landlock/landlock"
	llsyscall "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	egresseddie "github.com/capnspacehook/egress-eddie"
)

const defaultConfigPath = "/etc/egress-eddie.toml"

//nolint:vet
func usage() {
	fmt.Fprint(os.Stderr, `
Egress Eddie filters arbitrary outbound network traffic by domain names.

	egress-eddie [flags]

Egress Eddie filters DNS traffic and only allows requests and replies to
specified domains. It then caches the IP addresses from allowed DNS replies
and only allows traffic to go to them.

Egress Eddie requires nftables/iptables rules to be set to function correctly;
it will not modify firewall rules itself. For more information on how to
correctly configure iptables to work with Egress Eddie and how to configure
Egress Eddie itself see the GitHub link below.

Egress Eddie accepts the following flags:

`[1:])
	flag.PrintDefaults()
	fmt.Fprint(os.Stderr, `

For more information, see https://github.com/capnspacehook/egress-eddie.
`[1:])
}

func main() {
	flag.Usage = usage
	configPath := flag.String("c", defaultConfigPath, "path of the config file")
	debugLogs := flag.Bool("d", false, "enable debug logging")
	logFullDNSPackets := flag.Bool("f", false, "enable full DNS packet logging")
	logPath := flag.String("l", "stdout", "path to log to")
	permissiveMode := flag.Bool("insecure-permissive", false, "enable permissive mode: all traffic will be allowed and packet decisions will be logged only")
	startupChecks := flag.Bool("s", false, "validate the config, create required or validate existing nftables objects and exit")
	printVersion := flag.Bool("version", false, "print version and build information and exit")
	flag.Parse()

	info, ok := debug.ReadBuildInfo()
	if !ok {
		log.Fatal("build information not found")
	}

	if *printVersion {
		printVersionInfo(info)
		os.Exit(0)
	}

	logger := buildLogger(*logPath, *debugLogs, *startupChecks)

	var versionFields []zap.Field
	versionFields = append(versionFields, zap.String("version", version))
	for _, buildSetting := range info.Settings {
		if buildSetting.Key == "vcs.revision" {
			versionFields = append(versionFields, zap.String("commit", buildSetting.Value))
		}
		if buildSetting.Key == "CGO_ENABLED" && buildSetting.Value != "0" {
			logger.Fatal("this binary was built with cgo and will not function as intended; rebuild with cgo disabled")
		}
	}

	config, err := egresseddie.ParseConfig(*configPath)
	if *startupChecks {
		if err != nil {
			fmt.Fprintf(os.Stderr, "error parsing config: %v\n", err)
			os.Exit(1)
		}

		if err := egresseddie.InitNftables(config); err != nil {
			fmt.Fprintf(os.Stderr, "error initializing nftables: %v\n", err)
			os.Exit(1)
		}

		os.Exit(0)
	}
	if err != nil {
		logger.Fatal("parsing config", zap.Error(err))
	}

	logger.Info("starting Egress Eddie", versionFields...)

	// Preload the system root certs if DoH is enabled so we don't have
	// to allow reading these files in the landlock rules.
	if config.ResolveWithDoT || config.ResolveWithDoH {
		_, err := x509.SystemCertPool()
		if err != nil {
			logger.Fatal("loading system certificates", zap.Error(err))
		}
	}

	// Try to apply landlock rules, preventing access to non-essential
	// files. Most recent versions of the kernel support landlock (5.13+),
	// but we will ignore errors if the kernel itself does not support it.
	var allowedRules []landlock.Rule
	if *logPath != "stdout" && *logPath != "stderr" {
		allowedRules = []landlock.Rule{
			landlock.PathAccess(llsyscall.AccessFSWriteFile, *logPath),
		}
	}
	if config.ResolveWithDoT {
		// Allow connecting to a DNS resolver over DoT.
		allowedRules = append(allowedRules, landlock.ConnectTCP(853))
	} else if config.ResolveWithDoH {
		// Allow connecting to 443 over TCP if DoH resolving is enabled.
		u, err := url.Parse(config.DoHURL)
		if err != nil {
			logger.Fatal("parsing DoH URL", zap.Error(err))
		}
		port := uint16(443)
		if portStr := u.Port(); portStr != "" {
			p, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil {
				logger.Fatal("parsing DoH URL port", zap.Error(err))
			}
			port = uint16(p)
		}

		allowedRules = append(allowedRules, landlock.ConnectTCP(port))
	} else {
		// Allow connecting to a DNS resolver over TCP.
		allowedRules = append(allowedRules, landlock.ConnectTCP(53))
	}
	// Allow the TCP DNS servers to bind their listen ports.
	for _, filter := range config.Filters {
		allowedRules = append(allowedRules, landlock.BindTCP(filter.ListenPort))
	}
	if config.ResolverIP == "" {
		// Allow reading resolve.conf if no resolver is specified.
		allowedRules = append(allowedRules, landlock.PathAccess(llsyscall.AccessFSReadFile, "/etc/resolv.conf"))
	}

	err = landlock.V9.BestEffort().Restrict(
		allowedRules...,
	)
	if err != nil {
		if !strings.HasPrefix(err.Error(), "missing kernel Landlock support") {
			logger.Fatal("creating landlock rules", zap.Error(err))
		}
		logger.Warn("unable to apply landlock rules, kernel not supported")
	} else {
		logger.Info("applied landlock rules")
	}

	// Install seccomp filters to severely limit what egress-eddie is
	// allowed to do. The landlock rules plus the seccomp filters
	// should make it extremely difficult for an attacker to do
	// anything of value from the context of an egress-eddie process.
	numAllowedSyscalls, err := installSeccompFilters()
	if err != nil {
		logger.Error("error setting seccomp rules", zap.Error(err))
		return
	}
	logger.Info("applied seccomp filters", zap.Int("syscalls.allowed", numAllowedSyscalls))

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	err = egresseddie.ListenAndFilter(ctx, logger, config, *permissiveMode, *logFullDNSPackets)
	if err != nil {
		logger.Fatal("serving DNS", zap.Error(err))
	}
}

func buildLogger(logPath string, debugLogs, startupChecks bool) *zap.Logger {
	if startupChecks {
		return zap.NewNop()
	}

	logCfg := zap.NewProductionConfig()
	logCfg.OutputPaths = []string{logPath}
	if debugLogs {
		logCfg.Level.SetLevel(zap.DebugLevel)
	}
	logCfg.EncoderConfig.TimeKey = "time"
	logCfg.EncoderConfig.EncodeTime = zapcore.RFC3339NanoTimeEncoder
	logCfg.DisableCaller = true

	logger, err := logCfg.Build()
	if err != nil {
		log.Fatalf("error creating logger: %v", err)
	}

	return logger
}
