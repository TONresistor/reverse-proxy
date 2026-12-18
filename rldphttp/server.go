package rldphttp

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	zerologlog "github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl"
	adnladdress "github.com/xssnick/tonutils-go/adnl/address"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"log"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"sync"
	"time"
)

type Server struct {
	dht DHT

	key            ed25519.PrivateKey
	handler        http.Handler
	activeRequests *activeRequestRegistry
	adnlServer     *adnl.Gateway
	tunneledQUIC   bool
	quicServer     *quic.Gateway
	quicConn       net.PacketConn
	dispatcher     *requestDispatcher

	closer chan bool
	closed bool
	mx     sync.RWMutex

	Timeout            time.Duration
	EnableQUIC         bool
	QUICPacketConn     net.PacketConn
	ConnectDialContext func(context.Context, string) (net.Conn, error)
}

const (
	// DefaultMaxConcurrentRequests is the server-wide admission limit used by NewServer.
	DefaultMaxConcurrentRequests = 20_000
	activeRequestShardCount      = 64
	maxHTTPHeaderCount           = 256
)

var (
	// ErrTooManyConcurrentRequests is returned without blocking when the server-wide limit is full.
	ErrTooManyConcurrentRequests = errors.New("too many concurrent TON HTTP requests")
	// ErrServerStopped is returned when a query arrives after Server.Stop.
	ErrServerStopped                 = errors.New("TON HTTP server is stopped")
	errPayloadContinuationInProgress = errors.New("TON HTTP payload continuation is already in progress")
)

var Logger = log.Println

func NewServer(key ed25519.PrivateKey, gate *adnl.Gateway, dht DHT, handler http.Handler) *Server {
	return newServer(key, gate, dht, handler, DefaultMaxConcurrentRequests)
}

// NewServerWithMaxConcurrentRequests creates a server with one concurrency limit shared by all peers.
func NewServerWithMaxConcurrentRequests(
	key ed25519.PrivateKey,
	gate *adnl.Gateway,
	dht DHT,
	handler http.Handler,
	maxConcurrentRequests int,
) (*Server, error) {
	if maxConcurrentRequests <= 0 {
		return nil, fmt.Errorf("max concurrent requests must be greater than zero, got %d", maxConcurrentRequests)
	}

	return newServer(key, gate, dht, handler, maxConcurrentRequests), nil
}

func newServer(
	key ed25519.PrivateKey,
	gate *adnl.Gateway,
	dht DHT,
	handler http.Handler,
	maxConcurrentRequests int,
) *Server {
	return &Server{
		key:            key,
		dht:            dht,
		handler:        handler,
		activeRequests: newActiveRequestRegistry(),
		dispatcher:     newRequestDispatcher(maxConcurrentRequests),
		closer:         make(chan bool, 1),
		Timeout:        30 * time.Second,
		EnableQUIC:     true,
		adnlServer:     gate,
	}
}

func (s *Server) ListenAndServe(listenAddr string) error {
	return s.listenAndServe(listenAddr, true)
}

// ListenAndServeTunnel serves RLDP on the tunnel gateway and enables QUIC
// when UseQUICTunnel supplied the corresponding packet connection.
func (s *Server) ListenAndServeTunnel(listenAddr string) error {
	return s.listenAndServe(listenAddr, s.tunneledQUIC && s.QUICPacketConn != nil)
}

func (s *Server) listenAndServe(listenAddr string, enableQUIC bool) error {
	go func() {
		for {
			select {
			case <-s.closer:
				return
			case <-time.After(5 * time.Second):
			}

			now := time.Now()

			for _, stream := range s.activeRequests.expired(now) {
				stream.finish()
			}
		}
	}()

	go func() {
		wait := 1 * time.Second
		// refresh dht records
		for {
			select {
			case <-s.closer:
				return
			case <-time.After(wait):
			}

			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
			err := s.updateDHT(ctx)
			cancel()

			if err != nil {
				Logger("DHT ADNL address record update failed: ", err, ". We will retry in 5 sec")

				// on err, retry sooner
				wait = 5 * time.Second
				continue
			}
			wait = 1 * time.Minute
		}
	}()

	s.adnlServer.SetConnectionHandler(func(client adnl.Peer) error {
		adnlAddr, err := SerializeADNLAddress(client.GetID())
		if err != nil {
			return err
		}

		previousHandler := client.GetQueryHandler()
		client.SetQueryHandler(func(query *adnl.MessageQuery) error {
			switch offer := query.Data.(type) {
			case GetCapabilities:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				err := client.Answer(ctx, query.ID, &Capabilities{Value: s.capabilitiesFor(offer.Capabilities)})
				cancel()
				if err != nil {
					return fmt.Errorf("failed to send capabilities answer: %w", err)
				}
				return nil
			}
			if previousHandler != nil {
				return previousHandler(query)
			}
			return fmt.Errorf("unexpected query type %s", reflect.TypeOf(query.Data))
		})

		rl := rldp.NewClientV2(client)
		rl.SetOnQuery(s.handle(rl, adnlAddr, client.RemoteAddr()))
		return nil
	})

	err := s.adnlServer.StartServer(listenAddr, runtime.NumCPU())
	if err != nil {
		_ = s.Stop()
		return err
	}

	if enableQUIC && s.EnableQUIC {
		if err := s.startQUIC(listenAddr); err != nil {
			zerologlog.Warn().Err(err).Msg("Failed to start QUIC, continuing with RLDP2")
		}
	}

	<-s.closer
	return nil
}

func (s *Server) Address() []byte {
	return s.adnlServer.GetID()
}

func (s *Server) updateDHT(ctx context.Context) error {
	addr := s.adnlServer.GetAddressList()

	ctxStore, cancel := context.WithTimeout(ctx, 80*time.Second)
	stored, id, err := s.dht.StoreAddress(ctxStore, addr, 15*time.Minute, s.key)
	cancel()
	if err != nil && stored == 0 {
		return err
	}

	// make sure it was saved
	_, _, err = s.dht.FindAddresses(ctx, id)
	if err != nil {
		return err
	}

	if len(addr.Addresses) == 0 {
		return fmt.Errorf("no addresses found for %s", hex.EncodeToString(id))
	}

	ip := adnladdress.IPValue(addr.Addresses[0])
	if ip == nil {
		return fmt.Errorf("no ip found for %s address %T", hex.EncodeToString(id), addr.Addresses[0])
	}

	Logger("DHT ADNL address record for TON Site was refreshed successfully on", stored,
		"nodes to ip", ip.String(), "with port", adnladdress.PortValue(addr.Addresses[0]))
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	select {
	case <-s.dispatcher.drain():
		// The last QUIC write has closed, but the FIN may still be queued.
		// Keep the remaining send window within the caller's deadline.
		s.dispatcher.mx.Lock()
		remaining := time.Until(s.dispatcher.lastRelease.Add(time.Second))
		s.dispatcher.mx.Unlock()
		if remaining > 0 {
			select {
			case <-time.After(remaining):
			case <-s.closer:
			case <-ctx.Done():
				return errors.Join(ctx.Err(), s.Stop())
			}
		}
	case <-s.closer:
	case <-ctx.Done():
		return errors.Join(ctx.Err(), s.Stop())
	}
	return s.Stop()
}

func (s *Server) Stop() (err error) {
	s.mx.Lock()
	defer s.mx.Unlock()

	if !s.closed {
		s.closed = true
		if s.dispatcher != nil {
			s.dispatcher.stop()
		}
		close(s.closer)
		for _, stream := range s.activeRequests.drain() {
			stream.finish()
		}
		if s.dht != nil {
			s.dht.Close()
		}

		if s.quicServer != nil {
			if closeErr := s.quicServer.Close(); closeErr != nil {
				Logger("failed to close QUIC gateway:", closeErr)
			}
			_ = s.quicConn.Close()
			s.quicServer = nil
			s.quicConn = nil
		}

		if s.adnlServer != nil {
			err = s.adnlServer.Close()
		}
	}
	return
}
