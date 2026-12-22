package sdk_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	fy "github.com/cyberspacesec/gxx/fingerYaml"
	"github.com/cyberspacesec/gxx/sdk"
)

// replayServer 模拟一个 TCP 服务：连接建立后先发送 banner（可为空），收到任意数据后回写 reply，
// 再半关闭并读完对端数据，使客户端完整收到应答与 FIN。HTTP 探活、TLS 握手与其他规则的探测
// 收到同样的应答，用来确认它们不会被误判为本服务。
func replayServer(t *testing.T, banner, reply []byte) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("无法监听本机端口: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if len(banner) > 0 {
					if _, err := conn.Write(banner); err != nil {
						return
					}
				}
				buffer := make([]byte, 4096)
				if _, err := conn.Read(buffer); err != nil {
					return
				}
				if _, err := conn.Write(reply); err != nil {
					return
				}
				_ = conn.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener.Addr().String()
}

// sshDisconnect 构造未加密的 SSH_MSG_DISCONNECT 报文（Twisted Conch 对不支持的版本发送）。
func sshDisconnect(reason string) []byte {
	payload := []byte{1}
	payload = binary.BigEndian.AppendUint32(payload, 8)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(reason)))
	payload = append(payload, reason...)
	payload = binary.BigEndian.AppendUint32(payload, 0)
	padding := 8 - (len(payload)+5)%8
	if padding < 4 {
		padding += 8
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	return append(packet, make([]byte, padding)...)
}

// smbNegotiateResponse 按 Dionaea smbfields.py 的字段构造 NT LM 0.12 协商应答（扩展安全，带 ServerGUID）。
func smbNegotiateResponse(guid []byte) []byte {
	message := []byte("\xffSMB\x72")
	message = append(message, 0, 0, 0, 0, 0x98)
	message = binary.LittleEndian.AppendUint16(message, 0xc801)
	message = append(message, make([]byte, 18)...)
	message = append(message, 0x0d, 0x0a)
	message = append(message, 17)
	message = binary.LittleEndian.AppendUint16(message, 0)
	message = append(message, 3)
	message = binary.LittleEndian.AppendUint16(message, 1)
	message = binary.LittleEndian.AppendUint16(message, 1)
	message = binary.LittleEndian.AppendUint32(message, 4096)
	message = binary.LittleEndian.AppendUint32(message, 65536)
	message = binary.LittleEndian.AppendUint32(message, 0)
	message = binary.LittleEndian.AppendUint32(message, 0x8000e3fd)
	message = append(message, make([]byte, 8)...)
	message = append(message, 0xc4, 0xff, 0)
	message = binary.LittleEndian.AppendUint16(message, uint16(len(guid)))
	message = append(message, guid...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(message))), message...)
}

// adbConnect 构造 ADB 的 CNXN 报文。
func adbConnect(banner string) []byte {
	sum := uint32(0)
	for _, b := range []byte(banner) {
		sum += uint32(b)
	}
	header := binary.LittleEndian.AppendUint32(nil, 0x4e584e43)
	for _, value := range []uint32{0x01000000, 4096, uint32(len(banner)), sum, 0x4e584e43 ^ 0xffffffff} {
		header = binary.LittleEndian.AppendUint32(header, value)
	}
	return append(header, banner...)
}

// redisInfo 构造 INFO 的批量字符串应答。
func redisInfo(lines ...string) []byte {
	body := strings.Join(lines, "\r\n") + "\r\n"
	return []byte(fmt.Sprintf("$%d\r\n%s\r\n", len(body), body))
}

const tankReport = "IN-TANK INVENTORY\n\nTANK PRODUCT             VOLUME TC VOLUME   ULLAGE   HEIGHT    WATER     TEMP\n" +
	"  1  SUPER                 4211      4191     5789    41.48      0.00    56.92\n" +
	"  2  UNLEAD                6024      5996     3976    55.93      0.00    57.13\n"

var (
	dionaeaServerGUID = []byte{0x0b, 0xff, 0x65, 0x38, 0x54, 0x7e, 0x6c, 0x42, 0xa4, 0x3e, 0x12, 0xd2, 0x11, 0x97, 0x16, 0x44}
	otherServerGUID   = []byte{0x5a, 0x1c, 0x93, 0x0e, 0x27, 0xb4, 0x4f, 0x8a, 0x9d, 0x61, 0x03, 0xe8, 0x72, 0xc5, 0x3b, 0x10}
	adbhoneyDeviceID  = "device::http://ro.product.name =starltexx;ro.product.model=SM-G960F;ro.product.device=starlte;features=cmd,stat_v2,shell_v2"
)

// 蜜罐 TCP 样本：阳性样本按各项目源码对规则探测报文的应答构造，阴性样本为相似的真实服务或同类实现。
// 扫描目标就是服务端口，HTTP 探活失败后只执行 TCP 规则；rule 为空表示不应命中任何规则。
var honeypotTCPSamples = []struct {
	name, rule    string
	banner, reply []byte
}{
	{"cowrie", "cowrie", []byte("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"), []byte("Invalid SSH identification string.\n")},
	{"cowrie-legacy", "cowrie", []byte("SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\r\n"), []byte("Protocol major versions differ.\n")},
	{"openssh-8-and-later", "", []byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"), []byte("Invalid SSH identification string.\r\n")},
	{"openssh-7", "", []byte("SSH-2.0-OpenSSH_7.4\r\n"), []byte("Protocol mismatch.\n")},
	{"kippo", "kippo", []byte("SSH-2.0-OpenSSH_5.1p1 Debian-5\r\n"), sshDisconnect("bad version 1337")},
	{"twisted-conch", "", []byte("SSH-2.0-Twisted\r\n"), sshDisconnect("bad version 1337")},
	{"dionaea-ftp", "dionaea-ftp", []byte("220 DiskStation FTP server ready.\r\n"), []byte("500 Syntax error: USER requires an argument\r\n530 Please login with USER and PASS.\r\n")},
	{"twisted-ftp", "", []byte("220 FTP server ready\r\n"), []byte("500 Syntax error: USER requires an argument\r\n211-Features:\r\n MDTM\r\n REST STREAM\r\n SIZE\r\n211 End\r\n")},
	{"dionaea-smb", "dionaea-smb", nil, smbNegotiateResponse(dionaeaServerGUID)},
	{"other-smb", "", nil, smbNegotiateResponse(otherServerGUID)},
	{"mailoney-t-pot", "mailoney", []byte("220 mx ESMTP Exim 4.97 Mon, 21 Dec 2026 10:00:00 -0700\n"), []byte("502 Error: command \"HELP\" not implemented\n")},
	{"mailoney", "mailoney", []byte("220 mx ESMTP Service Ready\n"), []byte("502 5.5.2 Error: command not recognized\n")},
	{"postfix", "", []byte("220 mx ESMTP Postfix\r\n"), []byte("502 5.5.2 Error: command not recognized\r\n")},
	{"gaspot-2015", "gaspot", nil, []byte("\nI20100\n12/21/2026 10:00\n\n    FUEL COOP\n\n\n\n" + tankReport)},
	{"gaspot", "gaspot", nil, []byte("\x01\nI20100\n12/21/2026 10:00\n\n    FUEL COOP\n\n\n" + tankReport + "\x03")},
	{"conpot-guardian-ast", "", nil, []byte("\nI20100\n12/21/2026 10:00\n\nFUEL COOP\n\n\n\n" + tankReport)},
	{"adbhoney", "adbhoney", nil, adbConnect(adbhoneyDeviceID)},
	{"android-device", "", nil, adbConnect("device::ro.product.name=starltexx;ro.product.model=SM-G960F;ro.product.device=starlte;features=cmd,stat_v2,shell_v2")},
	{"redishoneypot", "redishoneypot", nil, redisInfo("redis_version:6.0.10", "redis_git_sha1:00000000", "redis_git_dirty:0", "redis_build_id:5e44a839a3d17a99",
		"redis_mode:standalone", "os:Darwin 20.3.0 x86_64", "arch_bits:64", "process_id:89810", "run_id:41be2f14e917b27b95ab0fe58f90d9521661dcd1", "tcp_port:6379")},
	{"redis", "", nil, redisInfo("# Server", "redis_version:7.2.4", "redis_git_sha1:00000000", "redis_git_dirty:0", "redis_build_id:9c5f2a1d0e3b7a64",
		"redis_mode:standalone", "os:Linux 6.8.0 x86_64", "arch_bits:64", "process_id:1", "run_id:7d0b6a4e2f9c18e3b5a70d6c4e1f2a9b8c3d5e7f", "tcp_port:6379")},
}

// 内置库的 TCP 规则直接连接扫描目标；目标是普通 Web 服务时，每个探测报文都以换行结束，
// HTTP 服务立即返回 400，规则不需要等到 read-timeout。
func TestBuiltinTCPProbesGetImmediateHTTPReply(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	rules, err := fy.GetEmbeddedFingerYaml()
	if err != nil {
		t.Fatal(err)
	}
	probes := 0
	for _, rule := range rules {
		for _, sub := range rule.Rules {
			request := sub.Value.Request
			if request.Type != "tcp" {
				continue
			}
			if request.Host != "" {
				t.Fatalf("%s 的 TCP 规则应连接扫描目标本身: host=%q", rule.Id, request.Host)
			}
			data := []byte(request.Data)
			if strings.EqualFold(request.DataType, "hex") {
				if data, err = hex.DecodeString(request.Data); err != nil {
					t.Fatalf("%s 的十六进制探测报文无效: %v", rule.Id, err)
				}
			}
			probes++
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write(data); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 64)
			n, err := io.ReadAtLeast(conn, reply, len("HTTP/1.1 400"))
			_ = conn.Close()
			if err != nil || !bytes.HasPrefix(reply[:n], []byte("HTTP/1.1 400")) {
				t.Fatalf("%s 的探测报文没有让 HTTP 服务立即应答: %q %v", rule.Id, reply[:n], err)
			}
		}
	}
	if probes == 0 {
		t.Fatal("内置库没有 TCP 规则")
	}
}

func TestHoneypotTCPReplay(t *testing.T) {
	e, err := sdk.NewEngine(context.Background(), sdk.WithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, sample := range honeypotTCPSamples {
		t.Run(sample.name, func(t *testing.T) {
			address := replayServer(t, sample.banner, sample.reply)
			result, err := e.Scan(context.Background(), address)
			if sample.rule == "" {
				// 不是 HTTP 服务，也没有规则命中：返回入口请求的错误。
				if result != nil || !errors.Is(err, sdk.ErrScanFailed) {
					t.Fatalf("不应命中任何规则: %+v %v", result, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var matched []string
			for _, match := range result.Matches {
				matched = append(matched, match.Info.ID)
			}
			if !slices.Equal(matched, []string{sample.rule}) {
				t.Fatalf("命中 %v，期望 %s", matched, sample.rule)
			}
		})
	}
}
