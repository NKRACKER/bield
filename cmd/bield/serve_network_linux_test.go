package main

import (
	"context"
	"errors"
	"net"
	"testing"

	"golang.org/x/sys/unix"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"

	"github.com/manasseh-fikadu/bield/internal/config"
)

func TestOpenHostUsesNativeSockets(t *testing.T) {
	// netns is process-wide, so this test must not run in parallel.
	netns.SetEnabled(true)
	t.Cleanup(func() { netns.SetEnabled(true) })

	// Configure host mode without contacting a running tailscaled.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := openNode(ctx, testConfig(t, config.Host), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("openNode with a canceled context: got %v, want context.Canceled", err)
	}

	bus := eventbus.New()
	defer bus.Close()
	mon, err := netmon.New(bus, logger.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer mon.Close()

	// Use the same listener as netcheck. Binding to a specific interface
	// breaks replies from a DERP/STUN server on this machine; a bypass mark
	// would also override the host's normal routing policy.
	pc, err := netns.Listener(logger.Discard, mon).ListenPacket(t.Context(), "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	udp, ok := pc.(*net.UDPConn)
	if !ok {
		t.Fatalf("got packet connection %T, want *net.UDPConn", pc)
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) {
		mark, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		if err != nil {
			t.Error(err)
		}
		device, err := unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		if err != nil {
			t.Error(err)
		}
		if mark != 0 || device != "" {
			t.Errorf("host netcheck socket has mark %#x and device %q, want native routing", mark, device)
		}
	}); err != nil {
		t.Fatal(err)
	}
}
