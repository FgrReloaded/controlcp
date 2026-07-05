// controlcp — tiny LAN clipboard sync agent.
//
// Every device runs this binary (or the Android app). Devices find each
// other via mDNS on the local network, connect over TCP, and exchange
// clipboard updates as JSON messages. Content is AES-GCM encrypted with a
// key derived from the shared --secret.
package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/grandcat/zeroconf"
	"golang.design/x/clipboard"
)

const mdnsService = "_controlcp._tcp"

type Msg struct {
	Type string `json:"type"` // "hello" | "clip"
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
	Auth string `json:"auth,omitempty"`
	// Clip payload: base64(nonce + AES-GCM(content)) when a secret is set,
	// otherwise base64(content).
	Content string `json:"content,omitempty"`
	Hash    string `json:"hash,omitempty"`
}

type Peer struct {
	id   string
	name string
	conn net.Conn
	enc  *json.Encoder
	wmu  sync.Mutex
}

func (p *Peer) send(m Msg) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return p.enc.Encode(m)
}

type App struct {
	id     string
	name   string
	secret string
	gcm    cipher.AEAD // nil when no secret

	mu       sync.Mutex
	peers    map[string]*Peer
	lastHash string // hash of last clipboard content seen or applied
}

func main() {
	hostname, _ := os.Hostname()
	name := flag.String("name", strings.Split(hostname, ".")[0], "device name shown to peers")
	port := flag.Int("port", 8891, "TCP listen port (0 = pick automatically)")
	secret := flag.String("secret", "", "shared secret; must be identical on all devices")
	peers := flag.String("peers", "", "comma-separated host:port list to connect to directly (works even when mDNS discovery is blocked)")
	flag.Parse()

	if err := clipboard.Init(); err != nil {
		log.Fatalf("clipboard unavailable: %v", err)
	}

	app := &App{
		id:     randHex(8),
		name:   *name,
		secret: *secret,
		peers:  map[string]*Peer{},
	}
	if *secret != "" {
		key := sha256.Sum256([]byte("controlcp-key:" + *secret))
		block, _ := aes.NewCipher(key[:])
		app.gcm, _ = cipher.NewGCM(block)
	} else {
		log.Printf("WARNING: no --secret set; any device on the network can join and traffic is unencrypted")
	}

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	log.Printf("%s (%s) listening on port %d", app.name, app.id, actualPort)

	mdns, err := zeroconf.Register(app.name+"-"+app.id, mdnsService, "local.", actualPort,
		[]string{"id=" + app.id}, nil)
	if err != nil {
		log.Fatalf("mdns register: %v", err)
	}
	defer mdns.Shutdown()

	go app.acceptLoop(ln)
	go app.browseLoop()
	if *peers != "" {
		go app.peerLoop(strings.Split(*peers, ","))
	}
	app.watchClipboard()
}

// --- clipboard ---

func (a *App) watchClipboard() {
	ch := clipboard.Watch(context.Background(), clipboard.FmtText)
	for data := range ch {
		text := string(data.Bytes)
		if text == "" {
			continue
		}
		h := hashOf(text)
		a.mu.Lock()
		if h == a.lastHash {
			a.mu.Unlock()
			continue
		}
		a.lastHash = h
		peers := make([]*Peer, 0, len(a.peers))
		for _, p := range a.peers {
			peers = append(peers, p)
		}
		a.mu.Unlock()

		if len(peers) == 0 {
			continue
		}
		payload, err := a.seal(text)
		if err != nil {
			log.Printf("encrypt: %v", err)
			continue
		}
		for _, p := range peers {
			if err := p.send(Msg{Type: "clip", Content: payload, Hash: h}); err != nil {
				log.Printf("send to %s failed: %v", p.name, err)
			}
		}
		log.Printf("sent clip (%d bytes) to %d peer(s)", len(text), len(peers))
	}
}

func (a *App) applyClip(from *Peer, m Msg) {
	text, err := a.open(m.Content)
	if err != nil {
		log.Printf("reject clip from %s: %v", from.name, err)
		return
	}
	h := hashOf(text)
	a.mu.Lock()
	if h == a.lastHash {
		a.mu.Unlock()
		return
	}
	a.lastHash = h
	a.mu.Unlock()
	clipboard.Write(clipboard.FmtText, []byte(text))
	log.Printf("received clip (%d bytes) from %s", len(text), from.name)
}

// --- networking ---

func (a *App) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatalf("accept: %v", err)
		}
		go a.handshakeIncoming(conn)
	}
}

func (a *App) handshakeIncoming(conn net.Conn) {
	dec := json.NewDecoder(conn)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var hello Msg
	if err := dec.Decode(&hello); err != nil || hello.Type != "hello" || !a.authOK(hello.Auth) {
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})
	p := &Peer{id: hello.ID, name: hello.Name, conn: conn, enc: json.NewEncoder(conn)}
	if err := p.send(Msg{Type: "hello", ID: a.id, Name: a.name, Auth: a.authToken()}); err != nil {
		conn.Close()
		return
	}
	a.addPeer(p, dec)
}

// dial connects to addr and returns the remote device ID on success.
// wantID may be empty (manual peers) to accept any authenticated device.
func (a *App) dial(addr, wantID string) string {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return ""
	}
	p := &Peer{conn: conn, enc: json.NewEncoder(conn)}
	if err := p.send(Msg{Type: "hello", ID: a.id, Name: a.name, Auth: a.authToken()}); err != nil {
		conn.Close()
		return ""
	}
	dec := json.NewDecoder(conn)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var hello Msg
	if err := dec.Decode(&hello); err != nil || hello.Type != "hello" ||
		(wantID != "" && hello.ID != wantID) || !a.authOK(hello.Auth) {
		conn.Close()
		return ""
	}
	conn.SetReadDeadline(time.Time{})
	p.id, p.name = hello.ID, hello.Name
	go a.addPeer(p, dec)
	return hello.ID
}

// peerLoop keeps direct connections to manually configured peers alive.
func (a *App) peerLoop(addrs []string) {
	lastID := map[string]string{} // addr -> device id seen there
	for {
		for _, addr := range addrs {
			addr = strings.TrimSpace(addr)
			if addr == "" {
				continue
			}
			if id := lastID[addr]; id != "" {
				a.mu.Lock()
				_, connected := a.peers[id]
				a.mu.Unlock()
				if connected {
					continue
				}
			}
			if id := a.dial(addr, ""); id != "" {
				lastID[addr] = id
			} else {
				log.Printf("peer %s unreachable, will retry", addr)
			}
		}
		time.Sleep(15 * time.Second)
	}
}

func (a *App) addPeer(p *Peer, dec *json.Decoder) {
	a.mu.Lock()
	if _, dup := a.peers[p.id]; dup || p.id == a.id {
		a.mu.Unlock()
		p.conn.Close()
		return
	}
	a.peers[p.id] = p
	a.mu.Unlock()
	log.Printf("connected: %s (%s)", p.name, p.conn.RemoteAddr())

	for {
		var m Msg
		if err := dec.Decode(&m); err != nil {
			break
		}
		if m.Type == "clip" {
			a.applyClip(p, m)
		}
	}
	p.conn.Close()
	a.mu.Lock()
	delete(a.peers, p.id)
	a.mu.Unlock()
	log.Printf("disconnected: %s", p.name)
}

func (a *App) browseLoop() {
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		resolver, err := zeroconf.NewResolver(nil)
		if err == nil {
			entries := make(chan *zeroconf.ServiceEntry, 16)
			go func() {
				for e := range entries {
					a.handleEntry(e)
				}
			}()
			resolver.Browse(ctx, mdnsService, "local.", entries)
		}
		<-ctx.Done()
		cancel()
		time.Sleep(10 * time.Second)
	}
}

func (a *App) handleEntry(e *zeroconf.ServiceEntry) {
	remoteID := ""
	for _, txt := range e.Text {
		if v, ok := strings.CutPrefix(txt, "id="); ok {
			remoteID = v
		}
	}
	// Only the device with the smaller ID dials, so each pair gets one connection.
	if remoteID == "" || remoteID == a.id || a.id > remoteID {
		return
	}
	a.mu.Lock()
	_, connected := a.peers[remoteID]
	a.mu.Unlock()
	if connected {
		return
	}
	for _, ip := range append(e.AddrIPv4, e.AddrIPv6...) {
		if a.dial(net.JoinHostPort(ip.String(), fmt.Sprint(e.Port)), remoteID) != "" {
			return
		}
	}
}

// --- auth & crypto ---

func (a *App) authToken() string {
	sum := sha256.Sum256([]byte("controlcp-auth:" + a.secret))
	return hex.EncodeToString(sum[:])
}

func (a *App) authOK(token string) bool {
	return subtle.ConstantTimeCompare([]byte(token), []byte(a.authToken())) == 1
}

func (a *App) seal(text string) (string, error) {
	if a.gcm == nil {
		return base64.StdEncoding.EncodeToString([]byte(text)), nil
	}
	nonce := make([]byte, a.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := a.gcm.Seal(nonce, nonce, []byte(text), nil)
	return base64.StdEncoding.EncodeToString(out), nil
}

func (a *App) open(payload string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return "", err
	}
	if a.gcm == nil {
		return string(raw), nil
	}
	ns := a.gcm.NonceSize()
	if len(raw) < ns {
		return "", fmt.Errorf("payload too short")
	}
	plain, err := a.gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
