package magitrickle

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"magitrickle/utils/dnsMITMProxy"
)

func TestListenerErrorReporterKeepsFirstError(t *testing.T) {
	listenerErrors, reportFatal := newListenerErrorReporter()
	first := errors.New("first listener failure")
	done := make(chan struct{})
	go func() {
		reportFatal(nil)
		reportFatal(first)
		for range 3 {
			reportFatal(errors.New("additional listener failure"))
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("reporter blocked without a reader")
	}
	select {
	case err := <-listenerErrors:
		if err != first {
			t.Fatalf("got %v, want the first error", err)
		}
	default:
		t.Fatal("first error was lost")
	}
}

func TestDNSListenerReportsDoNotBlock(t *testing.T) {
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	addr := tcp.Addr().(*net.TCPAddr)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.IP, Port: addr.Port})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	a := newApp()
	a.config.DNSProxy.Host.Address = addr.IP.String()
	a.config.DNSProxy.Host.Port = uint16(addr.Port)
	a.dnsMITM = dnsMITMProxy.NewDNSMITMProxy("127.0.0.1:1", 1, 1, time.Second)
	defer a.dnsMITM.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	listenerErrors, reportFatal := newListenerErrorReporter()
	reported := make(chan error, 2)
	a.startDNSListeners(ctx, func(err error) {
		reportFatal(err)
		reported <- err
	})

	var reports [2]error
	for i := range reports {
		select {
		case reports[i] = <-reported:
		case <-ctx.Done():
			t.Fatal("both DNS listeners must report without a reader")
		}
	}
	// Both calls finished before the reader ran. One error should still be pending.
	select {
	case err := <-listenerErrors:
		if err != reports[0] && err != reports[1] {
			t.Fatalf("unexpected pending error: %v", err)
		}
	default:
		t.Fatal("neither DNS listener error reached the channel")
	}

	both := reports[0].Error() + "\n" + reports[1].Error()
	for _, want := range []string{"failed to listen tcp port", "failed to listen udp port"} {
		if !strings.Contains(both, want) {
			t.Fatalf("missing %q in DNS bind errors: %s", want, both)
		}
	}
}
