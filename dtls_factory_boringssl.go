// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js
// +build !js

package webrtc

/*
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <stdlib.h>

extern int go_boringssl_write_callback(void* ctx, char* buf, int len);
extern int go_boringssl_flush_callback(void* ctx);
extern int go_boringssl_query_mtu_callback(void* ctx);

static int stream_write(BIO* b, const char* in, int inl);
static long stream_ctrl(BIO* b, int cmd, long num, void* ptr);
static int stream_new(BIO* b);
static int stream_free(BIO* b);
static int verify_callback_allow_all(int preverify_ok, X509_STORE_CTX* x509_ctx);
static void webrtc_ssl_ctx_set_verify(SSL_CTX* ctx, int mode);
static void init_stream_method(void);
static BIO_METHOD* bio_stream_method = NULL;

static void init_stream_method(void) {
  bio_stream_method = BIO_meth_new(BIO_TYPE_BIO, "webrtc_boringssl_stream");
  if (bio_stream_method == NULL) {
    return;
  }
  BIO_meth_set_write(bio_stream_method, stream_write);
  BIO_meth_set_ctrl(bio_stream_method, stream_ctrl);
  BIO_meth_set_create(bio_stream_method, stream_new);
  BIO_meth_set_destroy(bio_stream_method, stream_free);
}

static BIO* BIO_new_stream() {
  if (bio_stream_method == NULL) {
    return NULL;
  }
  BIO* ret = BIO_new(bio_stream_method);
  if (ret == NULL) {
    return NULL;
  }
  return ret;
}

static int stream_new(BIO* b) {
  BIO_set_shutdown(b, 0);
  BIO_set_init(b, 1);
  BIO_set_data(b, NULL);
  return 1;
}

static int stream_free(BIO* b) {
  if (b == NULL) {
    return 0;
  }
  return 1;
}

static int verify_callback_allow_all(int preverify_ok, X509_STORE_CTX* x509_ctx) {
  (void)preverify_ok;
  (void)x509_ctx;
  return 1;
}

static void webrtc_ssl_ctx_set_verify(SSL_CTX* ctx, int mode) {
  SSL_CTX_set_verify(ctx, mode, verify_callback_allow_all);
}

static int stream_write(BIO* b, const char* in, int inl) {
  if (!in) {
    return -1;
  }
  return go_boringssl_write_callback(BIO_get_data(b), (char*)in, inl);
}

static long stream_ctrl(BIO* b, int cmd, long num, void* ptr) {
  (void)num;
  (void)ptr;
  switch (cmd) {
  case BIO_CTRL_RESET:
    return 0;
  case BIO_CTRL_EOF:
    return 0;
  case BIO_CTRL_WPENDING:
  case BIO_CTRL_PENDING:
    return 0;
  case BIO_CTRL_FLUSH:
    return go_boringssl_flush_callback(BIO_get_data(b));
  case BIO_CTRL_DGRAM_QUERY_MTU:
    return go_boringssl_query_mtu_callback(BIO_get_data(b));
  default:
    return 0;
  }
}

static int webrtc_ssl_get_selected_srtp_profile(SSL* ssl, unsigned long* out_id) {
  const SRTP_PROTECTION_PROFILE* profile = SSL_get_selected_srtp_profile(ssl);
  if (profile == NULL) {
    return 0;
  }
  *out_id = profile->id;
  return 1;
}

static int webrtc_ssl_get_peer_cert_der(SSL* ssl, uint8_t** out, size_t* out_len) {
  X509* cert = SSL_get_peer_certificate(ssl);
  if (cert == NULL) {
    return 0;
  }
  int len = i2d_X509(cert, NULL);
  if (len <= 0) {
    X509_free(cert);
    return 0;
  }
  uint8_t* buf = OPENSSL_malloc((size_t)len);
  if (buf == NULL) {
    X509_free(cert);
    return 0;
  }
  uint8_t* p = buf;
  if (i2d_X509(cert, &p) != len) {
    OPENSSL_free(buf);
    X509_free(cert);
    return 0;
  }
  X509_free(cert);
  *out = buf;
  *out_len = (size_t)len;
  return 1;
}

static void webrtc_ssl_free(void* p) {
  OPENSSL_free(p);
}
*/
import "C"

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/cgo"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/pion/dtls/v3"
	dtlsElliptic "github.com/pion/dtls/v3/pkg/crypto/elliptic"
	"github.com/pion/dtls/v3/pkg/protocol"
	"github.com/pion/srtp/v3"
	"github.com/pion/webrtc/v4/internal/mux"
)

// NewBoringSSLFactory returns a DTLSFactory backed by BoringSSL.
//
// Note: set CGO_CFLAGS and CGO_LDFLAGS to point at your BoringSSL build.
func NewBoringSSLFactory() DTLSFactory {
	return &boringSSLFactory{}
}

type boringSSLFactory struct{}

func (f *boringSSLFactory) Client(conn net.PacketConn, addr net.Addr, cfg *dtls.Config) (DTLSConn, error) {
	return newBoringSSLConn(packetConnAsConn(conn, addr), cfg, true)
}

func (f *boringSSLFactory) Server(conn net.PacketConn, addr net.Addr, cfg *dtls.Config) (DTLSConn, error) {
	return newBoringSSLConn(packetConnAsConn(conn, addr), cfg, false)
}

type boringSSLConn struct {
	net.Conn
	ssl                    *C.SSL
	ctx                    *C.SSL_CTX
	readBio                *C.BIO     // Memory BIO that receives inbound DTLS packets before SSL reads them.
	handle                 cgo.Handle // Stable pointer-sized token used by C BIO callbacks to get back to this Go object.
	handlePtr              unsafe.Pointer
	closeOnce              sync.Once
	mu                     sync.Mutex
	writeOpMu              sync.Mutex // Serializes SSL_write retries while an input wait releases mu.
	writeMu                sync.Mutex
	packetHookMu           sync.RWMutex
	lastWriteErr           error      // Captures Conn.Write failures from the BIO callback so SSL_* callers can return them.
	injectedMu             sync.Mutex // Serializes waiter enqueue with terminal handshake cleanup.
	injectedPackets        chan injectedPacket
	handshakeDone          bool
	handshakeErr           error
	handshakeComplete      atomic.Bool
	closeNotifyMu          sync.RWMutex
	closeNotifyHandler     func()
	closeNotifyOnce        sync.Once
	outboundHandshakeHook  func(datagrams [][]byte, rAddr net.Addr) bool
	pendingHandshakeFlight [][]byte // Protected by writeMu; published synchronously at BIO_flush.
	inboundHandshakeNotify func(packet []byte)
	deadlineMu             sync.Mutex
	verify                 func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error
	profile                dtls.SRTPProtectionProfile
	dtlsVersion            string
	dtlsCipherSuite        string
	dtlsGroup              string
	mtu                    int
	closed                 bool
	readDeadline           time.Time
	writeDeadline          time.Time
	activeWrite            bool
	readWait               *boringSSLReadWait // Protected by deadlineMu; remains owned until input reaches the BIO.
	deadlineChanged        chan struct{}      // Broadcasts user deadline updates to callers waiting for readWait.
}

// A read wait identifies one underlying Conn.Read, not a caller waiting to read.
// Its pointer is the generation token for cancellation and injection wakeups.
// All fields except the immutable done channel are protected by deadlineMu.
type boringSSLReadWait struct {
	done             chan struct{}
	deadlineKind     readDeadlineKind
	opDeadline       time.Time
	internalDeadline time.Time
	wakeDeadline     time.Time // An injection wake must survive unrelated user deadline updates.
	waiting          bool
}

type injectedPacket struct {
	packet    []byte
	processed chan error
}

type packetConnStream struct {
	net.PacketConn
	remote net.Addr
}

type readDeadlineKind uint8

const (
	readDeadlineNone readDeadlineKind = iota
	readDeadlineUserRead
	readDeadlineUserWrite
)

var boringSSLCipherSuiteNames = map[dtls.CipherSuiteID]string{
	dtls.TLS_ECDHE_ECDSA_WITH_AES_128_CCM:        "ECDHE-ECDSA-AES128-CCM",
	dtls.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8:      "ECDHE-ECDSA-AES128-CCM8",
	dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: "ECDHE-ECDSA-AES128-GCM-SHA256",
	dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: "ECDHE-ECDSA-AES256-GCM-SHA384",
	dtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:   "ECDHE-RSA-AES128-GCM-SHA256",
	dtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:   "ECDHE-RSA-AES256-GCM-SHA384",
	dtls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:    "ECDHE-ECDSA-AES256-SHA",
	dtls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:      "ECDHE-RSA-AES256-SHA",
}

var boringSSLSRTPProfileNames = map[dtls.SRTPProtectionProfile]string{
	dtls.SRTP_AEAD_AES_128_GCM:       "SRTP_AEAD_AES_128_GCM",
	dtls.SRTP_AEAD_AES_256_GCM:       "SRTP_AEAD_AES_256_GCM",
	dtls.SRTP_AES128_CM_HMAC_SHA1_80: "SRTP_AES128_CM_SHA1_80",
	dtls.SRTP_NULL_HMAC_SHA1_80:      "SRTP_NULL_SHA1_80",
}

var boringSSLSelectedSRTPProfiles = map[C.ulong]dtls.SRTPProtectionProfile{
	C.SRTP_AEAD_AES_128_GCM:  dtls.SRTP_AEAD_AES_128_GCM,
	C.SRTP_AEAD_AES_256_GCM:  dtls.SRTP_AEAD_AES_256_GCM,
	C.SRTP_AES128_CM_SHA1_80: dtls.SRTP_AES128_CM_HMAC_SHA1_80,
	C.SRTP_NULL_SHA1_80:      dtls.SRTP_NULL_HMAC_SHA1_80,
}
var bioStreamMethodOnce sync.Once

func packetConnAsConn(conn net.PacketConn, remote net.Addr) net.Conn {
	if c, ok := conn.(net.Conn); ok && c.RemoteAddr() != nil {
		return c
	}
	if c, ok := conn.(*mux.Endpoint); ok {
		// Endpoints write through ICE and can do so before a remote address is selected.
		return c
	}
	return &packetConnStream{PacketConn: conn, remote: remote}
}

func (c *packetConnStream) Read(p []byte) (int, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, err
		}
		if c.remote == nil {
			return n, nil
		}
		if addr != nil && addr.Network() == c.remote.Network() && addr.String() == c.remote.String() {
			return n, nil
		}
	}
}

func (c *packetConnStream) Write(p []byte) (int, error) {
	if c.remote == nil {
		return 0, errors.New("boringssl: missing remote address")
	}
	return c.PacketConn.WriteTo(p, c.remote)
}

func (c *packetConnStream) RemoteAddr() net.Addr {
	return c.remote
}

func newBoringSSLConn(conn net.Conn, cfg *dtls.Config, isClient bool) (*boringSSLConn, error) {
	if cfg == nil {
		return nil, errors.New("boringssl: nil dtls config")
	}

	for _, check := range []struct {
		unsupported bool
		field       string
	}{
		{cfg.CustomCipherSuites != nil, "cfg.CustomCipherSuites"},
		{len(cfg.SignatureSchemes) > 0, "cfg.SignatureSchemes"},
		{len(cfg.SRTPMasterKeyIdentifier) > 0, "cfg.SRTPMasterKeyIdentifier"},
		{cfg.DisableRetransmitBackoff, "cfg.DisableRetransmitBackoff"},
		{cfg.PSK != nil, "cfg.PSK"},
		{len(cfg.PSKIdentityHint) > 0, "cfg.PSKIdentityHint"},
		{cfg.InsecureHashes, "cfg.InsecureHashes"},
		{isClient && !cfg.InsecureSkipVerify, "cfg.InsecureSkipVerify=false"},
		{cfg.VerifyConnection != nil, "cfg.VerifyConnection"},
		{cfg.RootCAs != nil, "cfg.RootCAs"},
		{cfg.ClientCAs != nil, "cfg.ClientCAs"},
		{!isClient && !cfg.InsecureSkipVerifyHello, "server-side DTLS cookie exchange (cfg.InsecureSkipVerifyHello=false)"},
		{cfg.ServerName != "", "cfg.ServerName"},
		{cfg.KeyLogWriter != nil, "cfg.KeyLogWriter"},
		{cfg.SessionStore != nil, "cfg.SessionStore"},
		{len(cfg.SupportedProtocols) > 0, "cfg.SupportedProtocols"},
		{cfg.GetCertificate != nil, "cfg.GetCertificate"},
		{cfg.GetClientCertificate != nil, "cfg.GetClientCertificate"},
		{cfg.ConnectionIDGenerator != nil, "cfg.ConnectionIDGenerator"},
		{cfg.PaddingLengthGenerator != nil, "cfg.PaddingLengthGenerator"},
		{cfg.HelloRandomBytesGenerator != nil, "cfg.HelloRandomBytesGenerator"},
		{cfg.ClientHelloMessageHook != nil, "cfg.ClientHelloMessageHook"},
		{cfg.ServerHelloMessageHook != nil, "cfg.ServerHelloMessageHook"},
		{cfg.CertificateRequestMessageHook != nil, "cfg.CertificateRequestMessageHook"},
		{cfg.OnConnectionAttempt != nil, "cfg.OnConnectionAttempt"},
		{cfg.ExtendedMasterSecret != dtls.RequestExtendedMasterSecret, "cfg.ExtendedMasterSecret"},
		{cfg.FlightInterval != 0, "cfg.FlightInterval"},
		{cfg.ReplayProtectionWindow != 0, "cfg.ReplayProtectionWindow"},
		{!isClient && (cfg.ClientAuth == dtls.VerifyClientCertIfGiven || cfg.ClientAuth == dtls.RequireAndVerifyClientCert), "cfg.ClientAuth value that requires certificate chain verification"},
	} {
		if check.unsupported {
			return nil, boringSSLUnsupported(check.field)
		}
	}

	ctx := C.SSL_CTX_new(C.DTLS_method())
	if ctx == nil {
		return nil, errorFromBoringSSLErrors()
	}
	failCtx := func(err error) (*boringSSLConn, error) {
		C.SSL_CTX_free(ctx)
		return nil, err
	}
	C.SSL_CTX_set_min_proto_version(ctx, C.DTLS1_2_VERSION)
	C.SSL_CTX_set_max_proto_version(ctx, C.DTLS1_3_VERSION)
	curveNames := make([]string, 0, len(cfg.EllipticCurves))
	for _, curve := range cfg.EllipticCurves {
		switch curve {
		case dtlsElliptic.X25519, dtlsElliptic.P256, dtlsElliptic.P384:
			curveNames = append(curveNames, curve.String())
		default:
			return failCtx(fmt.Errorf("boringssl: unsupported cfg.EllipticCurve %s", curve.String()))
		}
	}
	curveList := "X25519MLKEM768:X25519:P-256:P-384"
	if len(curveNames) > 0 {
		curveList = strings.Join(curveNames, ":")
	}
	groups := C.CString(curveList)
	defer C.free(unsafe.Pointer(groups))
	if C.SSL_CTX_set1_groups_list(ctx, groups) != 1 {
		return failCtx(errorFromBoringSSLErrors())
	}
	C.SSL_CTX_set_options(ctx, C.uint32_t(C.SSL_OP_NO_TICKET|C.SSL_OP_NO_QUERY_MTU))
	verifyMode := C.int(C.SSL_VERIFY_NONE)
	if !isClient {
		switch cfg.ClientAuth {
		case dtls.NoClientCert:
			verifyMode = C.SSL_VERIFY_NONE
		case dtls.RequestClientCert:
			verifyMode = C.SSL_VERIFY_PEER
		case dtls.RequireAnyClientCert:
			verifyMode = C.SSL_VERIFY_PEER | C.SSL_VERIFY_FAIL_IF_NO_PEER_CERT
		default:
			verifyMode = C.SSL_VERIFY_NONE
		}
	}
	C.webrtc_ssl_ctx_set_verify(ctx, verifyMode)

	if len(cfg.CipherSuites) > 0 {
		cipherNames := make([]string, 0, len(cfg.CipherSuites))
		for _, id := range cfg.CipherSuites {
			name, ok := boringSSLCipherSuiteNames[id]
			if !ok {
				return failCtx(fmt.Errorf("boringssl: unsupported cfg.CipherSuite %#x", uint16(id)))
			}
			cipherNames = append(cipherNames, name)
		}
		cipherList := strings.Join(cipherNames, ":")
		ccipherList := C.CString(cipherList)
		defer C.free(unsafe.Pointer(ccipherList))
		if C.SSL_CTX_set_strict_cipher_list(ctx, ccipherList) != 1 {
			return failCtx(errorFromBoringSSLErrors())
		}
	}

	if len(cfg.Certificates) == 0 {
		return failCtx(errors.New("boringssl: no local certificates configured"))
	}
	if len(cfg.Certificates) > 1 {
		return failCtx(errors.New("boringssl: multiple local certificates are not supported"))
	}
	tlsCert := cfg.Certificates[0]
	if len(tlsCert.Certificate) == 0 {
		return failCtx(errors.New("boringssl: missing certificate data"))
	}
	if len(tlsCert.Certificate) > 1 {
		return failCtx(errors.New("boringssl: certificate chains are not supported"))
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsCert.Certificate[0]})
	if len(certPEM) == 0 {
		return failCtx(errors.New("boringssl: failed to encode certificate"))
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(tlsCert.PrivateKey)
	if err != nil {
		return failCtx(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if len(keyPEM) == 0 {
		return failCtx(errors.New("boringssl: failed to encode private key"))
	}
	certPEMBytes := C.CBytes(certPEM)
	defer C.free(certPEMBytes)
	certBio := C.BIO_new_mem_buf(certPEMBytes, C.long(len(certPEM)))
	if certBio == nil {
		return failCtx(errors.New("boringssl: failed to create cert BIO"))
	}
	defer C.BIO_free(certBio)
	x509Cert := C.PEM_read_bio_X509(certBio, nil, nil, nil)
	if x509Cert == nil {
		return failCtx(errorFromBoringSSLErrors())
	}
	defer C.X509_free(x509Cert)
	if C.SSL_CTX_use_certificate(ctx, x509Cert) != 1 {
		return failCtx(errorFromBoringSSLErrors())
	}
	keyPEMBytes := C.CBytes(keyPEM)
	defer C.free(keyPEMBytes)
	keyBio := C.BIO_new_mem_buf(keyPEMBytes, C.long(len(keyPEM)))
	if keyBio == nil {
		return failCtx(errors.New("boringssl: failed to create key BIO"))
	}
	defer C.BIO_free(keyBio)
	pkey := C.PEM_read_bio_PrivateKey(keyBio, nil, nil, nil)
	if pkey == nil {
		return failCtx(errorFromBoringSSLErrors())
	}
	defer C.EVP_PKEY_free(pkey)
	if C.SSL_CTX_use_PrivateKey(ctx, pkey) != 1 {
		return failCtx(errorFromBoringSSLErrors())
	}
	if C.SSL_CTX_check_private_key(ctx) != 1 {
		return failCtx(errorFromBoringSSLErrors())
	}

	srtpNames := make([]string, 0, len(cfg.SRTPProtectionProfiles))
	for _, p := range cfg.SRTPProtectionProfiles {
		name, ok := boringSSLSRTPProfileNames[p]
		if !ok {
			return failCtx(fmt.Errorf("boringssl: unsupported cfg.SRTPProtectionProfile %#x", uint16(p)))
		}
		srtpNames = append(srtpNames, name)
	}
	srtpList := strings.Join(srtpNames, ":")
	if srtpList == "" {
		return failCtx(errors.New("boringssl: no SRTP profiles configured"))
	}
	cnames := C.CString(srtpList)
	defer C.free(unsafe.Pointer(cnames))
	if C.SSL_CTX_set_srtp_profiles(ctx, cnames) != 1 {
		return failCtx(errorFromBoringSSLErrors())
	}

	ssl := C.SSL_new(ctx)
	if ssl == nil {
		return failCtx(errorFromBoringSSLErrors())
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1200
	}
	C.SSL_set_mtu(ssl, C.uint(mtu))
	C.SSL_set_mode(ssl, C.SSL_MODE_ENABLE_PARTIAL_WRITE|C.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER)

	readBio := C.BIO_new(C.BIO_s_mem())
	if readBio == nil {
		C.SSL_free(ssl)
		C.SSL_CTX_free(ctx)
		return nil, errors.New("boringssl: failed to create read BIO")
	}
	bioStreamMethodOnce.Do(func() {
		C.init_stream_method()
	})
	writeBio := C.BIO_new_stream()
	if writeBio == nil {
		C.BIO_free(readBio)
		C.SSL_free(ssl)
		C.SSL_CTX_free(ctx)
		return nil, errors.New("boringssl: failed to create write BIO")
	}

	bc := &boringSSLConn{
		Conn:            conn,
		ssl:             ssl,
		ctx:             ctx,
		readBio:         readBio,
		verify:          cfg.VerifyPeerCertificate,
		mtu:             mtu,
		injectedPackets: make(chan injectedPacket, 64),
	}
	bc.handle = cgo.NewHandle(bc)
	bc.handlePtr = C.malloc(C.size_t(unsafe.Sizeof(C.uintptr_t(0))))
	if bc.handlePtr == nil {
		bc.handle.Delete()
		C.BIO_free(writeBio)
		C.BIO_free(readBio)
		C.SSL_free(ssl)
		C.SSL_CTX_free(ctx)
		return nil, errors.New("boringssl: failed to allocate BIO callback handle")
	}
	*(*C.uintptr_t)(bc.handlePtr) = C.uintptr_t(bc.handle)
	C.BIO_set_data(writeBio, bc.handlePtr)

	C.SSL_set_bio(ssl, readBio, writeBio)

	if isClient {
		C.SSL_set_connect_state(ssl)
	} else {
		C.SSL_set_accept_state(ssl)
	}

	return bc, nil
}

func (c *boringSSLConn) InjectInboundPacket(packet []byte, _ net.Addr) error {
	if len(packet) == 0 {
		return nil
	}

	c.injectedMu.Lock()
	if c.handshakeDone {
		err := c.handshakeErr
		if err == nil {
			err = c.enqueueInjectedPacket(packet, nil)
		}
		c.injectedMu.Unlock()

		return err
	}

	processed := make(chan error, 1)
	if err := c.enqueueInjectedPacket(packet, processed); err != nil {
		c.injectedMu.Unlock()

		return err
	}
	c.injectedMu.Unlock()

	return <-processed
}

func (c *boringSSLConn) enqueueInjectedPacket(packet []byte, processed chan error) error {
	if len(packet) == 0 {
		return nil
	}

	injected := injectedPacket{
		packet:    append([]byte(nil), packet...),
		processed: processed,
	}
	// Publication and waking must be ordered with queue consumption and read
	// registration. Otherwise this packet can be consumed before its delayed
	// wakeup expires a different, later read.
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	select {
	case c.injectedPackets <- injected:
	default:
		select {
		case dropped := <-c.injectedPackets:
			dropped.finish(errors.New("boringssl: dropped injected packet"))
		default:
		}
		select {
		case c.injectedPackets <- injected:
		default:
			injected.finish(errors.New("boringssl: injected packet queue full"))

			return errors.New("boringssl: injected packet queue full")
		}
	}
	if wait := c.readWait; wait != nil && wait.waiting {
		wait.wakeDeadline = time.Now()
		_ = c.applyReadDeadlineLocked()
	}

	return nil
}

func (c *boringSSLConn) SetOutboundHandshakePacketInterceptor(hook func(datagrams [][]byte, rAddr net.Addr) bool) {
	c.packetHookMu.Lock()
	defer c.packetHookMu.Unlock()

	c.outboundHandshakeHook = hook
}

func (c *boringSSLConn) SetInboundHandshakePacketNotifier(notify func(packet []byte)) {
	c.packetHookMu.Lock()
	defer c.packetHookMu.Unlock()

	c.inboundHandshakeNotify = notify
}

func (c *boringSSLConn) setCloseNotifyHandler(handler func()) {
	c.closeNotifyMu.Lock()
	c.closeNotifyHandler = handler
	c.closeNotifyMu.Unlock()
}

func (c *boringSSLConn) Handshake() error {
	return c.HandshakeContext(context.Background())
}

func (c *boringSSLConn) HandshakeContext(ctx context.Context) (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.profile != 0 {
		return nil
	}
	if c.closed {
		return io.ErrClosedPipe
	}

	var pendingInjectedPacket chan error
	defer func() {
		if err != nil {
			finishInjectedPacket(&pendingInjectedPacket, err)
			c.finishHandshake(err)
		}
	}()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.clearLastWriteError()
		ret := C.SSL_do_handshake(c.ssl)
		if ret == 1 {
			finishInjectedPacket(&pendingInjectedPacket, nil)
			break
		}

		errCode := C.SSL_get_error(c.ssl, ret)
		switch errCode {
		case C.SSL_ERROR_WANT_READ:
			finishInjectedPacket(&pendingInjectedPacket, nil)
			var err error
			pendingInjectedPacket, err = c.readRecord(ctx, readDeadlineNone)
			if err != nil {
				return err
			}
		case C.SSL_ERROR_WANT_WRITE:
			if err := c.takeLastWriteError(); err != nil {
				return err
			}
			finishInjectedPacket(&pendingInjectedPacket, nil)
			continue
		case C.SSL_ERROR_ZERO_RETURN:
			finishInjectedPacket(&pendingInjectedPacket, io.EOF)
			return io.EOF
		default:
			if err := c.takeLastWriteError(); err != nil {
				finishInjectedPacket(&pendingInjectedPacket, err)
				return err
			}
			err := errorFromBoringSSLErrors()
			finishInjectedPacket(&pendingInjectedPacket, err)

			return err
		}
	}

	if c.verify != nil {
		var rawCerts [][]byte
		var certPtr *C.uint8_t
		var certLen C.size_t
		if C.webrtc_ssl_get_peer_cert_der(c.ssl, &certPtr, &certLen) == 1 {
			rawCerts = [][]byte{C.GoBytes(unsafe.Pointer(certPtr), C.int(certLen))}
			C.webrtc_ssl_free(unsafe.Pointer(certPtr))
		}
		if len(rawCerts) > 0 {
			// For the supported config subset, pion/dtls invokes VerifyPeerCertificate
			// with verifiedChains=nil and only when the peer actually sent a certificate.
			if err := c.verify(rawCerts, nil); err != nil {
				return err
			}
		}
	}

	var id C.ulong
	if C.webrtc_ssl_get_selected_srtp_profile(c.ssl, &id) != 1 {
		return ErrNoSRTPProtectionProfile
	}
	profile, ok := boringSSLSelectedSRTPProfiles[id]
	if !ok {
		return ErrNoSRTPProtectionProfile
	}
	// Snapshot the negotiated values before Close frees the SSL object.
	c.dtlsVersion = C.GoString(C.SSL_get_version(c.ssl))
	c.dtlsCipherSuite = C.GoString(C.SSL_CIPHER_standard_name(C.SSL_get_current_cipher(c.ssl)))
	c.dtlsGroup = C.GoString(C.SSL_get_group_name(C.SSL_get_group_id(c.ssl)))
	c.profile = profile
	c.finishHandshake(nil)

	return nil
}

func (c *boringSSLConn) readRecord(ctx context.Context, deadlineKind readDeadlineKind) (chan error, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	c.deadlineMu.Lock()
	if deadlineExceeded(c.userDeadlineLocked(deadlineKind)) {
		c.deadlineMu.Unlock()

		return nil, os.ErrDeadlineExceeded
	}
	if wait := c.readWait; wait != nil {
		c.deadlineMu.Unlock()
		// An application reader released mu while waiting for network input.
		// Let it reacquire mu and deliver that input before retrying SSL. Do not
		// publish another read's deadlines or block it from reaching the BIO.
		c.mu.Unlock()
		err := c.waitForReadOwner(ctx, deadlineKind, wait.done)
		c.mu.Lock()
		if c.closed || c.ssl == nil || c.readBio == nil {
			return nil, io.ErrClosedPipe
		}

		return nil, err
	}
	c.deadlineMu.Unlock()

	var tv C.struct_timeval
	var dtlsDeadline time.Time
	hasTimeout := C.DTLSv1_get_timeout(c.ssl, &tv) == 1
	if hasTimeout {
		timeout := time.Duration(tv.tv_sec)*time.Second + time.Duration(tv.tv_usec)*time.Microsecond
		dtlsDeadline = time.Now().Add(timeout)
	}
	ctxDeadline, _ := ctx.Deadline()
	bufSize := c.mtu
	if bufSize < 2048 {
		bufSize = 2048
	}
	buf := make([]byte, bufSize)

	c.deadlineMu.Lock()
	// Take the current deadline at registration: a concurrent setter may have
	// changed it while we queried the DTLS timer. Queue checking and marking
	// the raw read as waiting use the same lock as injection publication.
	opDeadline := c.userDeadlineLocked(deadlineKind)
	if deadlineExceeded(opDeadline) {
		c.deadlineMu.Unlock()

		return nil, os.ErrDeadlineExceeded
	}
	if packet, ok := c.takeInjectedPacketLocked(); ok {
		c.deadlineMu.Unlock()

		return c.writeInjectedPacket(packet)
	}
	wait := &boringSSLReadWait{
		done:             make(chan struct{}),
		deadlineKind:     deadlineKind,
		opDeadline:       opDeadline,
		internalDeadline: minNonZero(ctxDeadline, dtlsDeadline),
		waiting:          true,
	}
	c.readWait = wait
	_ = c.applyReadDeadlineLocked()
	c.deadlineMu.Unlock()

	var stopCtxCancel func() bool
	if ctx.Done() != nil {
		stopCtxCancel = context.AfterFunc(ctx, func() {
			c.deadlineMu.Lock()
			defer c.deadlineMu.Unlock()
			if c.readWait != wait || !wait.waiting {
				return
			}

			wait.internalDeadline = time.Now()
			_ = c.applyReadDeadlineLocked()
		})
	}
	defer func() {
		if stopCtxCancel != nil {
			stopCtxCancel()
		}
		// Keep ownership until the packet has reached the BIO (or its error
		// has been handled). A waiting SSL operation must retry SSL first.
		c.finishReadWait(wait)
	}()

	unlockSSLForRead := deadlineKind == readDeadlineUserRead
	if unlockSSLForRead {
		// Application data users, such as SCTP, expect net.Conn to be full-duplex.
		// Do not hold the SSL state lock while waiting for the next network packet.
		c.mu.Unlock()
	}
	n, err := c.Conn.Read(buf)
	c.deadlineMu.Lock()
	wait.waiting = false
	interrupted := !wait.wakeDeadline.IsZero()
	_ = c.applyReadDeadlineLocked()
	c.deadlineMu.Unlock()
	if unlockSSLForRead {
		c.mu.Lock()
		if c.closed || c.ssl == nil || c.readBio == nil {
			return nil, io.ErrClosedPipe
		}
	}
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if deadlineExceeded(ctxDeadline) {
				return nil, context.DeadlineExceeded
			}
			if c.isDeadlineExceeded(deadlineKind) {
				return nil, os.ErrDeadlineExceeded
			}
			if packet, injected := c.takeInjectedPacket(); injected {
				return c.writeInjectedPacket(packet)
			}
			if deadlineExceeded(dtlsDeadline) {
				C.DTLSv1_handle_timeout(c.ssl)
				if err := c.takeLastWriteError(); err != nil {
					return nil, err
				}
				return nil, nil
			}
			if interrupted {
				// This deadline was a notification, not an application timeout.
				// The packet may already have been consumed by handshake cleanup.
				return nil, nil
			}
		}
		return nil, err
	}

	if n > 0 {
		c.notifyInboundHandshakePacket(buf[:n])

		return nil, c.writeReadBIO(buf[:n])
	}

	return nil, nil
}

func (c *boringSSLConn) takeInjectedPacket() (injectedPacket, bool) {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()

	return c.takeInjectedPacketLocked()
}

func (c *boringSSLConn) takeInjectedPacketLocked() (injectedPacket, bool) {
	select {
	case packet := <-c.injectedPackets:
		return packet, true
	default:
		return injectedPacket{}, false
	}
}

func (c *boringSSLConn) writeInjectedPacket(packet injectedPacket) (chan error, error) {
	if err := c.writeReadBIO(packet.packet); err != nil {
		packet.finish(err)

		return nil, err
	}

	return packet.processed, nil
}

func finishInjectedPacket(processed *chan error, err error) {
	if *processed == nil {
		return
	}

	injectedPacket{processed: *processed}.finish(err)
	*processed = nil
}

func (p injectedPacket) finish(err error) {
	if p.processed == nil {
		return
	}

	p.processed <- err
	close(p.processed)
}

func (c *boringSSLConn) finishHandshake(err error) {
	if err != nil {
		c.writeMu.Lock()
		c.pendingHandshakeFlight = nil
		c.writeMu.Unlock()
	}
	c.injectedMu.Lock()
	defer c.injectedMu.Unlock()

	c.handshakeDone = true
	c.handshakeErr = err
	if err == nil {
		c.handshakeComplete.Store(true)
	}

	for {
		packet, ok := c.takeInjectedPacket()
		if !ok {
			return
		}

		// Another DTLS input may have ended the handshake before this embedded
		// packet was consumed. It can no longer require an SSL step.
		packet.finish(err)
	}
}

func (c *boringSSLConn) writeReadBIO(packet []byte) error {
	if len(packet) == 0 {
		return nil
	}
	if C.BIO_write(c.readBio, unsafe.Pointer(&packet[0]), C.int(len(packet))) <= 0 {
		return errorFromBoringSSLErrors()
	}

	return nil
}

func (c *boringSSLConn) notifyInboundHandshakePacket(packet []byte) {
	if c.handshakeComplete.Load() {
		return
	}

	c.packetHookMu.RLock()
	notify := c.inboundHandshakeNotify
	c.packetHookMu.RUnlock()
	if notify != nil {
		notify(packet)
	}
}

func (c *boringSSLConn) KeyingMaterialExporter() (srtp.KeyingMaterialExporter, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c, c.profile != 0
}

func (c *boringSSLConn) SelectedSRTPProtectionProfile() (dtls.SRTPProtectionProfile, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.profile, c.profile != 0
}

// NegotiatedDTLSParameters returns the version, IETF cipher suite and key
// exchange group of a completed BoringSSL handshake. Unavailable values
// are empty strings. The snapshot remains available after Close.
// Do not call synchronously from DTLSTransport.OnStateChange: the transport is locked.
func (pc *PeerConnection) NegotiatedDTLSParameters() (version, cipherSuite, group string) {
	t := pc.dtlsTransport
	t.lock.RLock()
	defer t.lock.RUnlock()
	// completeStart publishes conn only after the handshake succeeds.
	if c, ok := t.conn.(*boringSSLConn); ok {
		return c.dtlsVersion, c.dtlsCipherSuite, c.dtlsGroup
	}
	return "", "", ""
}

func (c *boringSSLConn) negotiatedVersion() int {
	return int(C.SSL_version(c.ssl))
}

func (c *boringSSLConn) negotiatedGroup() tls.CurveID {
	return tls.CurveID(C.SSL_get_group_id(c.ssl))
}

func (c *boringSSLConn) isDTLS13() bool {
	return C.SSL_version(c.ssl) == C.DTLS1_3_VERSION
}

// DTLSVersion reports the negotiated version after a successful handshake.
func (c *boringSSLConn) DTLSVersion() protocol.Version {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.profile == 0 {
		return protocol.Version{}
	}

	version := c.negotiatedVersion()
	return protocol.Version{Major: uint8(version >> 8), Minor: uint8(version)}
}

func (c *boringSSLConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	if length <= 0 {
		return nil, errors.New("boringssl: invalid keying material length")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, io.ErrClosedPipe
	}

	out := make([]byte, length)
	lbl := C.CString(label)
	defer C.free(unsafe.Pointer(lbl))

	var ctxPtr *C.uint8_t
	ctxLen := C.size_t(0)
	useCtx := C.int(0)
	if len(context) > 0 {
		ctxPtr = (*C.uint8_t)(unsafe.Pointer(&context[0]))
		ctxLen = C.size_t(len(context))
		useCtx = 1
	}

	ok := C.SSL_export_keying_material(
		c.ssl,
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
		C.size_t(len(out)),
		lbl,
		C.size_t(len(label)),
		ctxPtr,
		ctxLen,
		useCtx,
	)
	if ok != 1 {
		return nil, errorFromBoringSSLErrors()
	}

	return out, nil
}

func (c *boringSSLConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	if c.isDeadlineExceeded(readDeadlineUserRead) {
		return 0, os.ErrDeadlineExceeded
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}

	for {
		c.clearLastWriteError()
		if c.isDeadlineExceeded(readDeadlineUserRead) {
			return 0, os.ErrDeadlineExceeded
		}
		n := C.SSL_read(c.ssl, unsafe.Pointer(&p[0]), C.int(len(p)))
		if n > 0 {
			return int(n), nil
		}

		errCode := C.SSL_get_error(c.ssl, n)
		switch errCode {
		case C.SSL_ERROR_WANT_READ:
			if _, err := c.readRecord(context.Background(), readDeadlineUserRead); err != nil {
				return 0, err
			}
		case C.SSL_ERROR_WANT_WRITE:
			if err := c.takeLastWriteError(); err != nil {
				return 0, err
			}
			continue
		case C.SSL_ERROR_ZERO_RETURN:
			c.notifyCloseNotify()
			return 0, io.EOF
		default:
			if err := c.takeLastWriteError(); err != nil {
				return 0, err
			}
			return 0, errorFromBoringSSLErrors()
		}
	}
}

func (c *boringSSLConn) notifyCloseNotify() {
	c.closeNotifyOnce.Do(func() {
		c.closeNotifyMu.RLock()
		handler := c.closeNotifyHandler
		c.closeNotifyMu.RUnlock()
		if handler != nil {
			handler()
		}
	})
}

func (c *boringSSLConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.isDeadlineExceeded(readDeadlineUserWrite) {
		return 0, os.ErrDeadlineExceeded
	}
	// SSL_write retries must use the same operation's payload, even when a
	// WANT_READ lets another goroutine acquire mu to deliver network input.
	c.writeOpMu.Lock()
	defer c.writeOpMu.Unlock()
	if c.isDeadlineExceeded(readDeadlineUserWrite) {
		return 0, os.ErrDeadlineExceeded
	}
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}

	for {
		c.clearLastWriteError()
		if c.isDeadlineExceeded(readDeadlineUserWrite) {
			return 0, os.ErrDeadlineExceeded
		}
		n := C.SSL_write(c.ssl, unsafe.Pointer(&p[0]), C.int(len(p)))
		if n > 0 {
			return int(n), nil
		}

		errCode := C.SSL_get_error(c.ssl, n)
		switch errCode {
		case C.SSL_ERROR_WANT_READ:
			if _, err := c.readRecord(context.Background(), readDeadlineUserWrite); err != nil {
				return 0, err
			}
		case C.SSL_ERROR_WANT_WRITE:
			if err := c.takeLastWriteError(); err != nil {
				return 0, err
			}
			continue
		case C.SSL_ERROR_ZERO_RETURN:
			return 0, io.EOF
		default:
			if err := c.takeLastWriteError(); err != nil {
				return 0, err
			}
			return 0, errorFromBoringSSLErrors()
		}
	}
}

func (c *boringSSLConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		_ = c.SetReadDeadline(time.Now())
		if c.Conn != nil {
			closeErr = c.Conn.Close()
		}

		c.mu.Lock()
		defer c.mu.Unlock()

		c.closed = true
		c.finishHandshake(io.ErrClosedPipe)
		if c.ssl != nil {
			C.SSL_free(c.ssl)
			c.ssl = nil
		}
		if c.ctx != nil {
			C.SSL_CTX_free(c.ctx)
			c.ctx = nil
		}
		if c.handlePtr != nil {
			C.free(c.handlePtr)
			c.handlePtr = nil
		}
		if c.handle != 0 {
			c.handle.Delete()
			c.handle = 0
		}
	})

	return closeErr
}

func (c *boringSSLConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}

	return c.SetWriteDeadline(t)
}

func (c *boringSSLConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()

	c.readDeadline = t
	if wait := c.readWait; wait != nil && wait.deadlineKind == readDeadlineUserRead {
		wait.opDeadline = t
	}
	c.notifyDeadlineChangedLocked()

	return c.applyReadDeadlineLocked()
}

func (c *boringSSLConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()

	c.writeDeadline = t
	if wait := c.readWait; wait != nil && wait.deadlineKind == readDeadlineUserWrite {
		wait.opDeadline = t
	}
	c.notifyDeadlineChangedLocked()
	if err := c.applyWriteDeadlineLocked(); err != nil {
		return err
	}

	return c.applyReadDeadlineLocked()
}

//export go_boringssl_write_callback
func go_boringssl_write_callback(ctx unsafe.Pointer, buf *C.char, n C.int) C.int {
	if ctx == nil {
		return -1
	}
	handle := cgo.Handle(*(*C.uintptr_t)(ctx))
	conn, ok := handle.Value().(*boringSSLConn)
	if !ok {
		return -1
	}
	if n <= 0 {
		return 0
	}
	data := C.GoBytes(unsafe.Pointer(buf), n)

	conn.writeMu.Lock()
	defer conn.writeMu.Unlock()
	conn.lastWriteErr = nil
	written, err := conn.queueOrWritePacketLocked(data)
	if err != nil {
		conn.lastWriteErr = err
		return -1
	}
	return C.int(written)
}

//export go_boringssl_flush_callback
func go_boringssl_flush_callback(ctx unsafe.Pointer) C.int {
	if ctx == nil {
		return 0
	}
	handle := cgo.Handle(*(*C.uintptr_t)(ctx))
	conn, ok := handle.Value().(*boringSSLConn)
	if !ok {
		return 0
	}

	conn.writeMu.Lock()
	defer conn.writeMu.Unlock()
	if err := conn.flushPacketsLocked(); err != nil {
		conn.lastWriteErr = err

		return 0
	}

	return 1
}

//export go_boringssl_query_mtu_callback
func go_boringssl_query_mtu_callback(ctx unsafe.Pointer) C.int {
	if ctx == nil {
		return C.int(1200)
	}
	handle := cgo.Handle(*(*C.uintptr_t)(ctx))
	conn, ok := handle.Value().(*boringSSLConn)
	if !ok || conn == nil || conn.mtu <= 0 {
		return C.int(1200)
	}

	return C.int(conn.mtu)
}

func (c *boringSSLConn) queueOrWritePacketLocked(packet []byte) (int, error) {
	if hook := c.outboundHandshakeInterceptor(); hook != nil && !c.handshakeComplete.Load() {
		// BoringSSL writes individual datagrams, then flushes after the complete
		// flight. ICE replaces its retained flight on each interceptor call.
		c.pendingHandshakeFlight = append(c.pendingHandshakeFlight, append([]byte(nil), packet...))
		return len(packet), nil
	}

	return c.writePacketLocked(packet)
}

func (c *boringSSLConn) flushPacketsLocked() error {
	flight := c.pendingHandshakeFlight
	c.pendingHandshakeFlight = nil
	if len(flight) > 0 {
		if c.isDeadlineExceeded(readDeadlineUserWrite) {
			return os.ErrDeadlineExceeded
		}
		hook := c.outboundHandshakeInterceptor()
		if hook == nil || c.handshakeComplete.Load() || !hook(flight, nil) {
			for _, packet := range flight {
				if _, err := c.writePacketLocked(packet); err != nil {
					return err
				}
			}
		}
	}
	if flusher, ok := c.Conn.(interface{ Flush() error }); ok {
		return flusher.Flush()
	}

	return nil
}

func (c *boringSSLConn) outboundHandshakeInterceptor() func(datagrams [][]byte, rAddr net.Addr) bool {
	c.packetHookMu.RLock()
	defer c.packetHookMu.RUnlock()

	return c.outboundHandshakeHook
}

func (c *boringSSLConn) writePacketLocked(packet []byte) (int, error) {
	if c.isDeadlineExceeded(readDeadlineUserWrite) {
		return 0, os.ErrDeadlineExceeded
	}

	c.deadlineMu.Lock()
	c.activeWrite = true
	if err := c.applyWriteDeadlineLocked(); err != nil {
		c.activeWrite = false
		c.deadlineMu.Unlock()

		return 0, err
	}
	c.deadlineMu.Unlock()
	defer func() {
		c.deadlineMu.Lock()
		defer c.deadlineMu.Unlock()

		c.activeWrite = false
		if c.Conn != nil {
			_ = c.Conn.SetWriteDeadline(time.Time{})
		}
	}()

	n, err := c.Conn.Write(packet)
	if err == nil && n != len(packet) {
		err = io.ErrShortWrite
	}

	return n, err
}

func (c *boringSSLConn) finishReadWait(wait *boringSSLReadWait) {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()

	if c.readWait == wait {
		c.readWait = nil
		_ = c.applyReadDeadlineLocked()
	}
	close(wait.done)
}

// waitForReadOwner is called without mu. It does not change the active reader's
// deadline: a writer waiting for input has its own, independently updatable
// deadline. Owner completion means retry SSL, not immediately read another record.
func (c *boringSSLConn) waitForReadOwner(ctx context.Context, kind readDeadlineKind, done <-chan struct{}) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.deadlineMu.Lock()
		deadline := c.userDeadlineLocked(kind)
		if c.deadlineChanged == nil {
			c.deadlineChanged = make(chan struct{})
		}
		changed := c.deadlineChanged
		c.deadlineMu.Unlock()
		if deadlineExceeded(deadline) {
			return os.ErrDeadlineExceeded
		}
		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		select {
		case <-done:
			if timer != nil {
				timer.Stop()
			}
			return nil
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return ctx.Err()
		case <-changed:
		case <-timeout:
		}
		if timer != nil {
			timer.Stop()
		}
		// A deadline can be extended or cleared while its old timer fires.
		// Resnapshot it before deciding that this caller has timed out.
	}
}

func (c *boringSSLConn) notifyDeadlineChangedLocked() {
	if c.deadlineChanged != nil {
		close(c.deadlineChanged)
	}
	c.deadlineChanged = make(chan struct{})
}

func (c *boringSSLConn) userDeadlineLocked(kind readDeadlineKind) time.Time {
	switch kind {
	case readDeadlineUserRead:
		return c.readDeadline
	case readDeadlineUserWrite:
		return c.writeDeadline
	default:
		return time.Time{}
	}
}

func minNonZero(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.IsZero() {
			continue
		}
		if out.IsZero() || t.Before(out) {
			out = t
		}
	}

	return out
}

func deadlineExceeded(deadline time.Time) bool {
	return !deadline.IsZero() && !time.Now().Before(deadline)
}

func (c *boringSSLConn) applyReadDeadlineLocked() error {
	if c.Conn == nil {
		return nil
	}

	wait := c.readWait
	if wait == nil || !wait.waiting {
		return c.Conn.SetReadDeadline(time.Time{})
	}

	return c.Conn.SetReadDeadline(minNonZero(wait.opDeadline, wait.internalDeadline, wait.wakeDeadline))
}

func (c *boringSSLConn) applyWriteDeadlineLocked() error {
	if c.Conn == nil || !c.activeWrite {
		return nil
	}

	return c.Conn.SetWriteDeadline(c.writeDeadline)
}

func (c *boringSSLConn) isDeadlineExceeded(deadlineKind readDeadlineKind) bool {
	if deadlineKind == readDeadlineNone {
		return false
	}

	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()

	switch deadlineKind {
	case readDeadlineUserRead:
		return deadlineExceeded(c.readDeadline)
	case readDeadlineUserWrite:
		return deadlineExceeded(c.writeDeadline)
	default:
		return false
	}
}

func (c *boringSSLConn) clearLastWriteError() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.lastWriteErr = nil
}

func (c *boringSSLConn) takeLastWriteError() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	err := c.lastWriteErr
	c.lastWriteErr = nil

	return err
}

func boringSSLUnsupported(field string) error {
	return errors.New("boringssl: " + field + " is not supported")
}

func errorFromBoringSSLErrors() error {
	var errs []string
	for {
		err := C.ERR_get_error()
		if err == 0 {
			break
		}
		errs = append(errs, fmt.Sprintf("%s:%s",
			C.GoString(C.ERR_lib_error_string(err)),
			C.GoString(C.ERR_reason_error_string(err)),
		))
	}
	if len(errs) == 0 {
		return errors.New("boringssl: unknown error")
	}
	return errors.New("boringssl: " + strings.Join(errs, "; "))
}
