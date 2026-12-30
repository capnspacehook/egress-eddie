package main

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/seccomp"
)

var allowedSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	unix.SYS_CLOCK_GETTIME: seccomp.PerArg{
		seccomp.EqualTo(unix.CLOCK_MONOTONIC),
		seccomp.AnyValue{},
	},
	// used to create OS threads for the Go scheduler
	unix.SYS_CLONE: seccomp.PerArg{
		// parent_tidptr and child_tidptr are always 0 because neither
		// CLONE_PARENT_SETTID nor CLONE_CHILD_SETTID are used.
		seccomp.EqualTo(
			unix.CLONE_VM |
				unix.CLONE_FS |
				unix.CLONE_FILES |
				unix.CLONE_SETTLS |
				unix.CLONE_SIGHAND |
				unix.CLONE_SYSVSEM |
				unix.CLONE_THREAD),
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
		seccomp.EqualTo(0),
		seccomp.AnyValue{},
	},
	unix.SYS_CLOSE: seccomp.MatchAll{},
	unix.SYS_EPOLL_CTL: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.EPOLL_CTL_ADD),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.EPOLL_CTL_DEL),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
	},
	unix.SYS_EPOLL_PWAIT: seccomp.MatchAll{},
	unix.SYS_EXIT_GROUP:  seccomp.MatchAll{},
	unix.SYS_FCNTL: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.F_GETFL),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.F_SETFL),
		},
	},
	unix.SYS_FSTAT: seccomp.MatchAll{},
	unix.SYS_FUTEX: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAIT | linux.FUTEX_PRIVATE_FLAG),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
	},
	unix.SYS_GETPID:  seccomp.MatchAll{},
	unix.SYS_GETTID:  seccomp.MatchAll{},
	unix.SYS_MADVISE: seccomp.MatchAll{},
	unix.SYS_MMAP: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.PROT_READ | unix.PROT_WRITE),
			seccomp.EqualTo(unix.MAP_SHARED),
			seccomp.GreaterThan(0),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.PROT_READ | unix.PROT_WRITE),
			seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS),
			seccomp.GreaterThan(0),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.PROT_READ | unix.PROT_WRITE),
			seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED),
			seccomp.GreaterThan(0),
			seccomp.EqualTo(0),
		},
		// used by the Go runtime when calling getrandom and the kernel version is >= 6.11
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.PROT_READ | unix.PROT_WRITE),
			seccomp.EqualTo(unix.MAP_DROPPABLE | unix.MAP_ANONYMOUS),
			seccomp.GreaterThan(0),
			seccomp.EqualTo(0),
		},
		// used by the Go runtime to reserve address space before committing it
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.PROT_NONE),
			seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS),
			seccomp.GreaterThan(0),
			seccomp.EqualTo(0),
		},
	},
	unix.SYS_MUNMAP:     seccomp.MatchAll{},
	unix.SYS_NANOSLEEP:  seccomp.MatchAll{},
	unix.SYS_NEWFSTATAT: seccomp.MatchAll{},
	// used to name anonymous memory mappings
	unix.SYS_PRCTL: seccomp.PerArg{
		seccomp.EqualTo(unix.PR_SET_VMA),
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
	},
	unix.SYS_PREAD64:           seccomp.MatchAll{},
	unix.SYS_READ:              seccomp.MatchAll{},
	unix.SYS_RESTART_SYSCALL:   seccomp.MatchAll{},
	unix.SYS_RT_SIGACTION:      seccomp.MatchAll{},
	unix.SYS_RT_SIGPROCMASK:    seccomp.MatchAll{},
	unix.SYS_RT_SIGRETURN:      seccomp.MatchAll{},
	unix.SYS_SCHED_GETAFFINITY: seccomp.MatchAll{},
	unix.SYS_SCHED_YIELD:       seccomp.MatchAll{},
	unix.SYS_SIGALTSTACK:       seccomp.MatchAll{},
	unix.SYS_TGKILL: seccomp.PerArg{
		seccomp.EqualTo(uint64(os.Getpid())),
	},
	// used by the Go runtime to detect the kernel version, e.g. to decide
	// whether MPTCP is supported
	unix.SYS_UNAME: seccomp.MatchAll{},
	unix.SYS_WRITE: seccomp.MatchAll{},
	unix.SYS_ACCEPT4: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.SOCK_CLOEXEC | unix.SOCK_NONBLOCK),
	},
	// used to bind the DNS server listeners and the nftables netlink socket
	unix.SYS_BIND:        seccomp.MatchAll{},
	unix.SYS_CONNECT:     seccomp.MatchAll{},
	unix.SYS_GETPEERNAME: seccomp.MatchAll{},
	unix.SYS_GETRANDOM: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
	unix.SYS_GETSOCKNAME: seccomp.MatchAll{},
	unix.SYS_GETSOCKOPT: seccomp.Or{
		// used to read SO_ERROR to complete non-blocking connects
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_ERROR),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		// used to query the type of the netlink socket
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_TYPE),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
	},
	// used to listen for incoming TCP DNS connections
	unix.SYS_LISTEN: seccomp.MatchAll{},
	// used to read system files such as the resolver config and
	// /proc/sys/net/core/somaxconn
	unix.SYS_OPENAT: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.O_RDONLY | unix.O_CLOEXEC),
	},
	// used by the UDP DNS server to read batches of incoming queries
	unix.SYS_RECVMMSG: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
		seccomp.AnyValue{},
	},
	// used to receive netlink responses from nftables; the netlink library
	// peeks with MSG_PEEK|MSG_TRUNC to size the receive buffer
	unix.SYS_RECVMSG: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MSG_PEEK | unix.MSG_TRUNC),
		},
	},
	// used to send netlink requests to nftables
	unix.SYS_SENDMSG: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
	unix.SYS_SETSOCKOPT: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_BROADCAST),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		// used to mark Egress Eddie's own outbound traffic so the firewall
		// can distinguish it from the traffic it is filtering
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_MARK),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		// used when binding the TCP DNS server listeners by the Go runtime
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_REUSEADDR),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		// TCP keepalive and no-delay options set on outbound connections
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_KEEPALIVE),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_TCP),
			seccomp.EqualTo(unix.TCP_NODELAY),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_TCP),
			seccomp.EqualTo(unix.TCP_KEEPIDLE),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_TCP),
			seccomp.EqualTo(unix.TCP_KEEPINTVL),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_TCP),
			seccomp.EqualTo(unix.TCP_KEEPCNT),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		// IP_PKTINFO / IPV6_RECVPKTINFO let the UDP DNS server learn which
		// local address a query arrived on so it can reply from it
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_IP),
			seccomp.EqualTo(unix.IP_PKTINFO),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_IPV6),
			seccomp.EqualTo(unix.IPV6_RECVPKTINFO),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_IPV6),
			seccomp.EqualTo(unix.IPV6_V6ONLY),
			seccomp.AnyValue{},
			seccomp.EqualTo(4),
		},
	},
	unix.SYS_SOCKET: seccomp.Or{
		// AF_INET/AF_INET6 datagram sockets: UDP DNS listeners and UDP
		// connections to upstream resolvers
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_INET),
			seccomp.EqualTo(unix.SOCK_DGRAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_INET6),
			seccomp.EqualTo(unix.SOCK_DGRAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
			seccomp.EqualTo(0),
		},
		// AF_INET/AF_INET6 stream sockets: TCP DNS listeners and TCP/DoH
		// connections to upstream resolvers. The Go runtime probes with
		// IPPROTO_MPTCP and falls back to IPPROTO_TCP or the default
		// protocol, so all three are allowed.
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_INET),
			seccomp.EqualTo(unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_INET),
			seccomp.EqualTo(unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
			seccomp.EqualTo(unix.IPPROTO_TCP),
		},
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_INET),
			seccomp.EqualTo(unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
			seccomp.EqualTo(unix.IPPROTO_MPTCP),
		},
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_INET6),
			seccomp.EqualTo(unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_INET6),
			seccomp.EqualTo(unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
			seccomp.EqualTo(unix.IPPROTO_TCP),
		},
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_INET6),
			seccomp.EqualTo(unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
			seccomp.EqualTo(unix.IPPROTO_MPTCP),
		},
		// netlink socket used to talk to nftables
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_NETLINK),
			seccomp.EqualTo(unix.SOCK_RAW | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
			seccomp.EqualTo(unix.NETLINK_NETFILTER),
		},
	},
})

type nullEmitter struct{}

func (nullEmitter) Emit(_ int, _ log.Level, _ time.Time, _ string, _ ...any) {}

const violationAction = seccomp.KillProcess

func installSeccompFilters() (int, error) {
	// disable logging from seccomp package
	log.SetTarget(&nullEmitter{})

	p := &seccomp.Program{
		RuleSets: []seccomp.RuleSet{
			{
				Rules:  seccomp.DenyNewExecMappings,
				Action: violationAction,
			},
			{
				Rules:  allowedSyscalls,
				Action: seccomp.Allow,
			},
		},
		Options: seccomp.ProgramOptions{
			DefaultAction: violationAction,
			BadArchAction: violationAction,
		},
	}

	return allowedSyscalls.Size(), p.Install()
}
