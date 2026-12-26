package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"myssh"

	"go.uber.org/zap"
	_ "modernc.org/sqlite"
)

var (
	db *sql.DB
	// dbMu 串行化写操作并保护 db 句柄本身；读操作用 RLock 允许并发，
	// 避免 GetProfiles 这类全表扫描把其它读端点也排队挡住。
	dbMu sync.RWMutex
	// encKey 是敏感列的 AES-256-GCM 密钥，InitDB 时从 key 文件加载或首次生成。
	encKey []byte
)

func generateUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%12x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ==================== 敏感字段加密（AES-256-GCM） ====================
//
// SSH 密码、私钥、各类 PSK 等凭据此前全部明文入库——拿到 db 文件即拿到全部
// 凭据。现在落库前统一加密：AES-256-GCM，密钥存放在与 db 同目录的 .key 文件
// （首次运行生成，0600）。
//
// 存储格式为 "enc:v1:<base64(nonce|ciphertext)>"：读取时据此识别密文；无前缀
// 的值按历史**明文**原样放行——旧库无须一次性迁移，明文在下一次保存时自然被
// 加密覆盖。解析失败（key 文件丢失/不匹配）时返回空串并告警：宁可表现为"连接
// 缺凭据"这个显性故障，也不把密文当明文写进运行配置。
//
// 边界声明：这是"静态密钥同目录存放"的钝化方案，防的是 db 文件被拷走/误传时
// 凭据直接裸奔；密钥与 db 同机共存挡不住拿到整台机器的攻击者。真正的威胁模型
// 收益是导出/备份/同步场景——没有 .key 文件的 db 备份不再是凭据库。

// encFieldPrefix 标记密文值。明文密码恰好以此开头的概率可忽略，且明文永远不会
// 被主动加上该前缀写入。
const encFieldPrefix = "enc:v1:"

// loadOrCreateEncKey 加载静态密钥；文件不存在时生成 32 字节新密钥并落盘。
// key 文件损坏（存在但内容非法）时返回错误而不是静默重建——DB 里可能已有
// 用旧密钥加密的数据，换新密钥会让它们全部解不开，这个决定必须由人来做。
func loadOrCreateEncKey(dbPath string) error {
	keyPath := strings.TrimSuffix(dbPath, filepath.Ext(dbPath)) + ".key"
	if data, err := os.ReadFile(keyPath); err == nil {
		key, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if derr != nil || len(key) != 32 {
			return fmt.Errorf("key file %s is corrupt (len=%d): regenerate it only if the db has no encrypted rows", keyPath, len(key))
		}
		encKey = key
		return nil
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
		return err
	}
	// Windows 上 Chmod 无意义，失败忽略（与 db 文件同一策略）。
	_ = os.Chmod(keyPath, 0o600)
	encKey = key
	zap.L().Sugar().Infof("[DB] 🔑 Generated new credential encryption key: %s", keyPath)
	return nil
}

func encryptField(plain string) string {
	if plain == "" || encKey == nil || strings.HasPrefix(plain, encFieldPrefix) {
		return plain
	}
	gcm, err := newGCM()
	if err != nil {
		zap.L().Sugar().Warnf("[DB] ⚠️ credential encryption unavailable, storing plaintext: %v", err)
		return plain
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		zap.L().Sugar().Warnf("[DB] ⚠️ nonce generation failed, storing plaintext: %v", err)
		return plain
	}
	ct := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return encFieldPrefix + base64.StdEncoding.EncodeToString(ct)
}

func decryptField(val string) string {
	if !strings.HasPrefix(val, encFieldPrefix) {
		return val // 空值或历史明文
	}
	if encKey == nil {
		zap.L().Sugar().Warnf("[DB] ⚠️ encrypted credential found but no key loaded; returning empty")
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(val, encFieldPrefix))
	if err != nil {
		zap.L().Sugar().Warnf("[DB] ⚠️ credential ciphertext malformed; returning empty: %v", err)
		return ""
	}
	gcm, err := newGCM()
	if err != nil {
		zap.L().Sugar().Warnf("[DB] ⚠️ credential decryption unavailable; returning empty: %v", err)
		return ""
	}
	if len(raw) < gcm.NonceSize() {
		zap.L().Sugar().Warnf("[DB] ⚠️ credential ciphertext too short; returning empty")
		return ""
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		zap.L().Sugar().Warnf("[DB] ⚠️ credential decryption failed (key file lost or mismatched?); returning empty")
		return ""
	}
	return string(plain)
}

func newGCM() (cipher.AEAD, error) {
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sensitiveCredentialFields 列出落库时加密、API 响应时脱敏的凭据列。
// 公钥类字段（udpCustomPublicKey/icmpCustomPublicKey/dnsTunnelPublicKey）与
// 指纹类字段是可公开素材，不在其中。
var sensitiveCredentialFields = []func(*Profile) *string{
	func(p *Profile) *string { return &p.Pass },
	func(p *Profile) *string { return &p.PrivateKey },
	func(p *Profile) *string { return &p.KeyPass },
	func(p *Profile) *string { return &p.ProxyAuthToken },
	func(p *Profile) *string { return &p.ProxyAuthPass },
	func(p *Profile) *string { return &p.KcpPassword },
	func(p *Profile) *string { return &p.UdpCustomPsk },
	func(p *Profile) *string { return &p.IcmpCustomPsk },
	func(p *Profile) *string { return &p.DnsTunnelPsk },
}

// encryptSensitiveFields 就地加密凭据字段。调用方传入的是 Profile 值拷贝
// （AddProfile/UpdateProfile 的参数均为值传递），不影响调用方持有的原值。
func encryptSensitiveFields(p *Profile) {
	for _, f := range sensitiveCredentialFields {
		*f(p) = encryptField(*f(p))
	}
}

// decryptSensitiveFields 就地解密凭据字段（读路径）。
func decryptSensitiveFields(p *Profile) {
	for _, f := range sensitiveCredentialFields {
		*f(p) = decryptField(*f(p))
	}
}

// redactSensitiveFields 清空凭据字段，用于 API 响应脱敏：GET /nodes 不再返回
// 明文凭据。编辑场景由 PUT 的「凭据留空 = 不变更」语义承接（见
// mergeRedactedCredentials）；需要完整凭据的导出走 /nodes/export（JWT 保护 +
// 前端明文确认弹窗）。
func redactSensitiveFields(p *Profile) {
	for _, f := range sensitiveCredentialFields {
		*f(p) = ""
	}
}

// credentialClearSentinel 是「显式清空某凭据」的哨兵值：留空已被占用为
// "不变更"，清空需要可区分的协议值（前端暂未提供入口，协议先立住）。
const credentialClearSentinel = "__clear__"

// mergeRedactedCredentials 按 API 凭据语义合并更新：留空 = 沿用库中旧值
// （GET /nodes 已脱敏，编辑回显拿不到明文，留空提交不能把凭据清掉）；
// 哨兵值 = 显式清空。按 sensitiveCredentialFields 统一遍历，新增凭据列时
// 不会漏掉 PUT 的合并逻辑。TOFU 回写等持有完整明文的调用方传全值，合并
// 对其是空操作。
func mergeRedactedCredentials(updated *Profile, existing *Profile) {
	for _, f := range sensitiveCredentialFields {
		if *f(updated) == credentialClearSentinel {
			*f(updated) = ""
		} else if *f(updated) == "" {
			*f(updated) = *f(existing)
		}
	}
}

type Profile struct {
	TcpBufferKB                    int    `json:"tcpBufferKB"`
	UdpMaxSessions                 int    `json:"udpMaxSessions"`
	UdpIdleTimeoutSec              int    `json:"udpIdleTimeoutSec"`
	EcmpRaceCount                  int    `json:"ecmpRaceCount"`
	ID                             string `json:"id"`
	Name                           string `json:"name"`
	SshAddr                        string `json:"sshAddr"`
	User                           string `json:"user"`
	Pass                           string `json:"pass"`
	AuthType                       string `json:"authType"`
	PrivateKey                     string `json:"privateKey"`
	KeyPass                        string `json:"keyPass"`
	TunnelType                     string `json:"tunnelType"`
	TunnelTLSEnabled               bool   `json:"tunnelTLSEnabled"`
	ProxyAddr                      string `json:"proxyAddr"`
	CustomHost                     string `json:"customHost"`
	ServerName                     string `json:"serverName"`
	CustomPath                     string `json:"customPath"`
	ProxyAuthRequired              bool   `json:"proxyAuthRequired"`
	ProxyAuthToken                 string `json:"proxyAuthToken"`
	ProxyAuthUser                  string `json:"proxyAuthUser"`
	ProxyAuthPass                  string `json:"proxyAuthPass"`
	HttpPayload                    string `json:"httpPayload"`
	UdpgwVersion                   string `json:"udpgwVersion"`
	UdpgwAddr                      string `json:"udpgwAddr"`
	DisableStatusCheck             bool   `json:"disableStatusCheck"`
	VerifyFingerprint              bool   `json:"verifyFingerprint"`
	ServerFingerprint              string `json:"serverFingerprint"`
	VerifyCertFingerprint          bool   `json:"verifyCertFingerprint"`
	ServerCertFingerprint          string `json:"serverCertFingerprint"`
	Alpn                           string `json:"alpn"`
	BindInterface                  string `json:"bindInterface"`
	DnsTunnelDomain                string `json:"dnsTunnelDomain"`
	DnsTunnelServers               string `json:"dnsTunnelServers"`
	DnsTunnelType                  string `json:"dnsTunnelType"`
	KcpPassword                    string `json:"kcpPassword"`
	KcpCrypt                       string `json:"kcpCrypt"`
	KcpMode                        string `json:"kcpMode"`
	KcpDataShards                  int    `json:"kcpDataShards"`
	KcpParityShards                int    `json:"kcpParityShards"`
	KcpSndWnd                      int    `json:"kcpSndWnd"`
	KcpRcvWnd                      int    `json:"kcpRcvWnd"`
	KcpMtu                         int    `json:"kcpMtu"`
	KcpNoComp                      bool   `json:"kcpNoComp"`
	KcpSmuxVer                     int    `json:"kcpSmuxVer"`
	KcpKeepAlive                   int    `json:"kcpKeepAlive"`
	UdpCustomPsk                   string `json:"udpCustomPsk"`
	UdpCustomMagic                 string `json:"udpCustomMagic"`
	UdpCustomPublicKey             string `json:"udpCustomPublicKey"`
	UdpCustomPaths                 int    `json:"udpCustomPaths"`
	UdpCustomSockets               int    `json:"udpCustomSockets"`
	UdpCustomSendWindow            int    `json:"udpCustomSendWindow"`
	DnsTunnelPublicKey             string `json:"dnsTunnelPublicKey"`
	DnsTunnelEDNS0                 bool   `json:"dnsTunnelEDNS0"`
	DnsTunnelPsk                   string `json:"dnsTunnelPsk"`
	DnsTunnelMarker                string `json:"dnsTunnelMarker"`
	XhttpChunkSizeKB               int    `json:"xhttpChunkSizeKB"`
	XhttpStreamMode                string `json:"xhttpStreamMode"`
	XhttpPadding                   string `json:"xhttpPadding"`
	XhttpWindowSizeMB              int    `json:"xhttpWindowSizeMB"`
	XhttpMaxConns                  int    `json:"xhttpMaxConns"`
	XhttpMaxConcurrentPollRequests int    `json:"xhttpMaxConcurrentPollRequests"`
	HeartbeatIntervalMs            int    `json:"heartbeatIntervalMs"`
	IcmpCustomPsk                  string `json:"icmpCustomPsk"`
	IcmpCustomMagic                string `json:"icmpCustomMagic"`
	IcmpCustomPublicKey            string `json:"icmpCustomPublicKey"`
	IcmpCustomMtuMode              string `json:"icmpCustomMtuMode"`
	IcmpCustomMaxPayload           int    `json:"icmpCustomMaxPayload"`
	IcmpCustomPaceMS               int    `json:"icmpCustomPaceMS"`
	IcmpCustomIdRange              string `json:"icmpCustomIdRange"`
	MasqueAlpn                     string `json:"masqueAlpn"`
	PaddingMinBytes                int    `json:"paddingMinBytes"`
	UdpCustomMaxPkt                int    `json:"udpCustomMaxPkt"`
	UdpCustomMtuProbe              string `json:"udpCustomMtuProbe"`
	DnsOverride                    bool   `json:"dnsOverride"`
	RemoteDns                      string `json:"remoteDns"`
	LocalDns                       string `json:"localDns"`
	RoutingOverride                bool   `json:"routingOverride"`
	GeositeDirect                  string `json:"geositeDirect"`
	GeoipDirect                    string `json:"geoipDirect"`
	TotalTx                        int64  `json:"totalTx"`
	TotalRx                        int64  `json:"totalRx"`
}

type Settings struct {
	LocalAddr       string   `json:"local_addr"`
	DnsAddr         string   `json:"dns_addr"`
	LocalDnsServer  string   `json:"local_dns_server"`
	RemoteDnsServer string   `json:"remote_dns_server"`
	GeoSiteFilePath string   `json:"geosite_filepath"`
	GeoIPFilePath   string   `json:"geoip_filepath"`
	DirectSiteTags  []string `json:"direct_site_tags"`
	DirectIPTags    []string `json:"direct_ip_tags"`
	UdpgwAddr       string   `json:"udpgw_addr"`
	UdpgwVersion    string   `json:"udpgw_version"`
	TproxyEnabled   bool     `json:"tproxy_enabled"`
	TproxyAddr      string   `json:"tproxy_addr"`
	TproxyMark      int      `json:"tproxy_mark"`
	TproxyTable     int      `json:"tproxy_table"`
	TproxyMode      string   `json:"tproxy_mode"`
}

func InitDB(dbPath string) error {
	dbMu.Lock()
	defer dbMu.Unlock()

	if db != nil {
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		return err
	}

	var err error
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		return err
	}
	// 数据库包含（加密后的）凭据：收紧文件权限（0600）；Windows 忽略失败。
	if err := os.Chmod(dbPath, 0o600); err != nil {
		zap.L().Sugar().Warnf("[DB] ⚠️ Failed to tighten db file permissions: %v", err)
	}
	// 敏感列加密密钥：必须在任何读写发生前就绪。
	if err := loadOrCreateEncKey(dbPath); err != nil {
		return fmt.Errorf("load credential encryption key: %w", err)
	}

	_, err = db.Exec(`
	CREATE TABLE IF NOT EXISTS profiles (
		id TEXT PRIMARY KEY,
		name TEXT, sshAddr TEXT, user TEXT, pass TEXT, authType TEXT, privateKey TEXT, keyPass TEXT,
		tunnelType TEXT, proxyAddr TEXT, customHost TEXT, serverName TEXT, customPath TEXT,
		proxyAuthRequired BOOLEAN, proxyAuthToken TEXT, proxyAuthUser TEXT, proxyAuthPass TEXT, httpPayload TEXT,
		udpgwVersion TEXT, udpgwAddr TEXT, disableStatusCheck BOOLEAN, verifyFingerprint BOOLEAN,
		serverFingerprint TEXT, verifyCertFingerprint BOOLEAN, serverCertFingerprint TEXT, alpn TEXT,
		bindInterface TEXT,
		dnsOverride BOOLEAN, remoteDns TEXT, localDns TEXT, 
		routingOverride BOOLEAN, geositeDirect TEXT, geoipDirect TEXT,
		totalTx INTEGER, totalRx INTEGER,
		dnsTunnelDomain TEXT DEFAULT '', dnsTunnelServers TEXT DEFAULT '', dnsTunnelType TEXT DEFAULT '',
		kcpPassword TEXT DEFAULT '', kcpCrypt TEXT DEFAULT 'aes', kcpMode TEXT DEFAULT 'fast',
		kcpDataShards INTEGER DEFAULT 10, kcpParityShards INTEGER DEFAULT 3,
		kcpSndWnd INTEGER DEFAULT 128, kcpRcvWnd INTEGER DEFAULT 512, kcpMtu INTEGER DEFAULT 1350,
		kcpNoComp BOOLEAN DEFAULT 0, kcpSmuxVer INTEGER DEFAULT 2, kcpKeepAlive INTEGER DEFAULT 10,
		udpCustomPsk TEXT DEFAULT '', udpCustomMagic TEXT DEFAULT 'UDPC',
		udpCustomPublicKey TEXT DEFAULT '', udpCustomPaths INTEGER DEFAULT 32,
		udpCustomSockets INTEGER DEFAULT 1, udpCustomSendWindow INTEGER DEFAULT 0,
		dnsTunnelPublicKey TEXT DEFAULT '', dnsTunnelEDNS0 BOOLEAN DEFAULT 0,
		xhttpChunkSizeKB INTEGER DEFAULT 256, xhttpStreamMode TEXT DEFAULT '', xhttpPadding TEXT DEFAULT '', xhttpWindowSizeMB INTEGER DEFAULT 0, xhttpMaxConns INTEGER DEFAULT 0, xhttpMaxConcurrentPollRequests INTEGER DEFAULT 0, heartbeatIntervalMs INTEGER DEFAULT 25000,
		icmpCustomPsk TEXT DEFAULT '', icmpCustomMagic TEXT DEFAULT '', icmpCustomPublicKey TEXT DEFAULT '',
		icmpCustomMtuMode TEXT DEFAULT '', icmpCustomMaxPayload INTEGER DEFAULT 0,
		icmpCustomPaceMS INTEGER DEFAULT 0, icmpCustomIdRange TEXT DEFAULT '',
		tunnelTLSEnabled BOOLEAN, dnsTunnelPsk TEXT DEFAULT '', dnsTunnelMarker TEXT DEFAULT '',
		masqueAlpn TEXT DEFAULT '', paddingMinBytes INTEGER DEFAULT 0,
		udpCustomMaxPkt INTEGER DEFAULT 0, udpCustomMtuProbe TEXT DEFAULT '',
		ecmpRaceCount INTEGER DEFAULT 0
	);
	CREATE TABLE IF NOT EXISTS settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		local_addr TEXT,
		dns_addr TEXT,
		local_dns_server TEXT,
		remote_dns_server TEXT,
		geosite_filepath TEXT,
		geoip_filepath TEXT,
		direct_site_tags TEXT,
		direct_ip_tags TEXT,
		udpgw_addr TEXT,
		udpgw_version TEXT,
		tproxy_enabled BOOLEAN DEFAULT 0,
		tproxy_addr TEXT DEFAULT '127.0.0.1:12345',
		tproxy_mark INTEGER DEFAULT 255,
		tproxy_table INTEGER DEFAULT 100,
		tproxy_mode TEXT DEFAULT 'all'
	);
	INSERT OR IGNORE INTO settings (id, local_addr, dns_addr, local_dns_server, remote_dns_server, geosite_filepath, geoip_filepath, direct_site_tags, direct_ip_tags, udpgw_addr, udpgw_version)
	VALUES (1, '127.0.0.1:1080', '127.0.0.1:5353', '223.5.5.5:53', '8.8.8.8:53', 'geosite.dat', 'geoip.dat', 'cn', 'cn', '127.0.0.1:7300', 'badvpn');
	`)

	// Perform migrations for existing DB
	migrations := []string{
		"ALTER TABLE profiles ADD COLUMN tcpBufferKB INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN udpMaxSessions INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN udpIdleTimeoutSec INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN ecmpRaceCount INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN dnsOverride BOOLEAN DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN remoteDns TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN localDns TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN routingOverride BOOLEAN DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN geositeDirect TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN geoipDirect TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN totalTx INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN totalRx INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN dnsTunnelDomain TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN dnsTunnelServers TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN dnsTunnelType TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN kcpPassword TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN kcpCrypt TEXT DEFAULT 'aes';",
		"ALTER TABLE profiles ADD COLUMN kcpMode TEXT DEFAULT 'fast';",
		"ALTER TABLE profiles ADD COLUMN kcpSndWnd INTEGER DEFAULT 128;",
		"ALTER TABLE profiles ADD COLUMN kcpRcvWnd INTEGER DEFAULT 512;",
		"ALTER TABLE profiles ADD COLUMN kcpMtu INTEGER DEFAULT 1350;",
		"ALTER TABLE profiles ADD COLUMN kcpNoComp BOOLEAN DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN kcpSmuxVer INTEGER DEFAULT 2;",
		"ALTER TABLE profiles ADD COLUMN kcpKeepAlive INTEGER DEFAULT 10;",
		"ALTER TABLE profiles ADD COLUMN kcpDataShards INTEGER DEFAULT 10;",
		"ALTER TABLE profiles ADD COLUMN kcpParityShards INTEGER DEFAULT 3;",
		"ALTER TABLE profiles ADD COLUMN udpCustomPsk TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN udpCustomMagic TEXT DEFAULT 'UDPC';",
		"ALTER TABLE profiles ADD COLUMN udpCustomPublicKey TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN udpCustomPaths INTEGER DEFAULT 32;",
		"ALTER TABLE profiles ADD COLUMN udpCustomSockets INTEGER DEFAULT 1;",
		"ALTER TABLE profiles ADD COLUMN udpCustomSendWindow INTEGER DEFAULT 0;",
		// udp_custom 7625787 起 SendWindow=0 表示自适应窗口（协商 recovery 时 64 起步、
		// 可扩到 512），不再等价于旧的固定 256；旧的 256 只出现在历史库的默认值里。
		"UPDATE profiles SET udpCustomSendWindow = 0 WHERE udpCustomSendWindow = 256;",
		"ALTER TABLE profiles ADD COLUMN dnsTunnelPublicKey TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN dnsTunnelEDNS0 BOOLEAN DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN xhttpChunkSizeKB INTEGER DEFAULT 256;",
		"ALTER TABLE profiles ADD COLUMN heartbeatIntervalMs INTEGER DEFAULT 25000;",
		"ALTER TABLE profiles ADD COLUMN xhttpStreamMode TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN xhttpPadding TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN xhttpWindowSizeMB INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN xhttpMaxConns INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN icmpCustomPsk TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN icmpCustomMagic TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN icmpCustomPublicKey TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN icmpCustomMtuMode TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN icmpCustomMaxPayload INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN icmpCustomPaceMS INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN icmpCustomIdRange TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN tunnelTLSEnabled BOOLEAN;",
		"ALTER TABLE profiles ADD COLUMN dnsTunnelPsk TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN dnsTunnelMarker TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN masqueAlpn TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN paddingMinBytes INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN udpCustomMaxPkt INTEGER DEFAULT 0;",
		"ALTER TABLE profiles ADD COLUMN udpCustomMtuProbe TEXT DEFAULT '';",
		"ALTER TABLE profiles ADD COLUMN xhttpMaxConcurrentPollRequests INTEGER DEFAULT 0;",
		"ALTER TABLE settings ADD COLUMN udpgw_addr TEXT DEFAULT '127.0.0.1:7300';",
		"ALTER TABLE settings ADD COLUMN udpgw_version TEXT DEFAULT 'badvpn';",
		"ALTER TABLE settings ADD COLUMN geosite_filepath TEXT DEFAULT 'geosite.dat';",
		"ALTER TABLE settings ADD COLUMN geoip_filepath TEXT DEFAULT 'geoip.dat';",
		"ALTER TABLE settings ADD COLUMN direct_site_tags TEXT DEFAULT 'cn';",
		"ALTER TABLE settings ADD COLUMN direct_ip_tags TEXT DEFAULT 'cn';",
		"ALTER TABLE settings ADD COLUMN tproxy_enabled BOOLEAN DEFAULT 0;",
		"ALTER TABLE settings ADD COLUMN tproxy_addr TEXT DEFAULT '127.0.0.1:12345';",
		"ALTER TABLE settings ADD COLUMN tproxy_mark INTEGER DEFAULT 255;",
		"ALTER TABLE settings ADD COLUMN tproxy_table INTEGER DEFAULT 100;",
		"ALTER TABLE settings ADD COLUMN tproxy_mode TEXT DEFAULT 'all';",
	}
	for _, query := range migrations {
		db.Exec(query) // Ignore errors (column already exists)
	}

	return err
}

func GetProfiles() ([]Profile, error) {
	dbMu.RLock()
	defer dbMu.RUnlock()

	rows, err := db.Query("SELECT id, name, sshAddr, user, pass, authType, privateKey, keyPass, tunnelType, proxyAddr, customHost, serverName, customPath, proxyAuthRequired, proxyAuthToken, proxyAuthUser, proxyAuthPass, httpPayload, udpgwVersion, udpgwAddr, disableStatusCheck, verifyFingerprint, serverFingerprint, verifyCertFingerprint, serverCertFingerprint, alpn, bindInterface, dnsOverride, remoteDns, localDns, routingOverride, geositeDirect, geoipDirect, totalTx, totalRx, dnsTunnelDomain, dnsTunnelServers, dnsTunnelType, kcpPassword, kcpCrypt, kcpMode, kcpSndWnd, kcpRcvWnd, kcpMtu, kcpNoComp, kcpSmuxVer, kcpKeepAlive, kcpDataShards, kcpParityShards, udpCustomPsk, udpCustomMagic, udpCustomPublicKey, udpCustomPaths, udpCustomSockets, udpCustomSendWindow, dnsTunnelPublicKey, dnsTunnelEDNS0, xhttpChunkSizeKB, xhttpStreamMode, xhttpPadding, xhttpWindowSizeMB, xhttpMaxConns, xhttpMaxConcurrentPollRequests, heartbeatIntervalMs, icmpCustomPsk, icmpCustomMagic, icmpCustomPublicKey, icmpCustomMtuMode, icmpCustomMaxPayload, icmpCustomPaceMS, icmpCustomIdRange, tunnelTLSEnabled, dnsTunnelPsk, dnsTunnelMarker, masqueAlpn, paddingMinBytes, udpCustomMaxPkt, udpCustomMtuProbe, tcpBufferKB, udpMaxSessions, udpIdleTimeoutSec, ecmpRaceCount FROM profiles")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	// 初始化为空切片：nil 会被序列化成 JSON null，前端 Array.isArray 判断会失败。
	profiles := []Profile{}
	for rows.Next() {
		var p Profile
		var tlsNull sql.NullBool
		if err := rows.Scan(&p.ID, &p.Name, &p.SshAddr, &p.User, &p.Pass, &p.AuthType, &p.PrivateKey, &p.KeyPass, &p.TunnelType, &p.ProxyAddr, &p.CustomHost, &p.ServerName, &p.CustomPath, &p.ProxyAuthRequired, &p.ProxyAuthToken, &p.ProxyAuthUser, &p.ProxyAuthPass, &p.HttpPayload, &p.UdpgwVersion, &p.UdpgwAddr, &p.DisableStatusCheck, &p.VerifyFingerprint, &p.ServerFingerprint, &p.VerifyCertFingerprint, &p.ServerCertFingerprint, &p.Alpn, &p.BindInterface, &p.DnsOverride, &p.RemoteDns, &p.LocalDns, &p.RoutingOverride, &p.GeositeDirect, &p.GeoipDirect, &p.TotalTx, &p.TotalRx, &p.DnsTunnelDomain, &p.DnsTunnelServers, &p.DnsTunnelType, &p.KcpPassword, &p.KcpCrypt, &p.KcpMode, &p.KcpSndWnd, &p.KcpRcvWnd, &p.KcpMtu, &p.KcpNoComp, &p.KcpSmuxVer, &p.KcpKeepAlive, &p.KcpDataShards, &p.KcpParityShards, &p.UdpCustomPsk, &p.UdpCustomMagic, &p.UdpCustomPublicKey, &p.UdpCustomPaths, &p.UdpCustomSockets, &p.UdpCustomSendWindow, &p.DnsTunnelPublicKey, &p.DnsTunnelEDNS0, &p.XhttpChunkSizeKB, &p.XhttpStreamMode, &p.XhttpPadding, &p.XhttpWindowSizeMB, &p.XhttpMaxConns, &p.XhttpMaxConcurrentPollRequests, &p.HeartbeatIntervalMs, &p.IcmpCustomPsk, &p.IcmpCustomMagic, &p.IcmpCustomPublicKey, &p.IcmpCustomMtuMode, &p.IcmpCustomMaxPayload, &p.IcmpCustomPaceMS, &p.IcmpCustomIdRange, &tlsNull, &p.DnsTunnelPsk, &p.DnsTunnelMarker, &p.MasqueAlpn, &p.PaddingMinBytes, &p.UdpCustomMaxPkt, &p.UdpCustomMtuProbe, &p.TcpBufferKB, &p.UdpMaxSessions, &p.UdpIdleTimeoutSec, &p.EcmpRaceCount); err != nil {
			return nil, err
		}
		p.TunnelTLSEnabled = tlsNull.Bool
		decryptSensitiveFields(&p)
		profiles = append(profiles, p)
	}
	return profiles, nil
}

func GetProfile(id string) (*Profile, error) {
	dbMu.RLock()
	defer dbMu.RUnlock()

	var p Profile
	var tlsNull sql.NullBool
	err := db.QueryRow("SELECT id, name, sshAddr, user, pass, authType, privateKey, keyPass, tunnelType, proxyAddr, customHost, serverName, customPath, proxyAuthRequired, proxyAuthToken, proxyAuthUser, proxyAuthPass, httpPayload, udpgwVersion, udpgwAddr, disableStatusCheck, verifyFingerprint, serverFingerprint, verifyCertFingerprint, serverCertFingerprint, alpn, bindInterface, dnsOverride, remoteDns, localDns, routingOverride, geositeDirect, geoipDirect, totalTx, totalRx, dnsTunnelDomain, dnsTunnelServers, dnsTunnelType, kcpPassword, kcpCrypt, kcpMode, kcpSndWnd, kcpRcvWnd, kcpMtu, kcpNoComp, kcpSmuxVer, kcpKeepAlive, kcpDataShards, kcpParityShards, udpCustomPsk, udpCustomMagic, udpCustomPublicKey, udpCustomPaths, udpCustomSockets, udpCustomSendWindow, dnsTunnelPublicKey, dnsTunnelEDNS0, xhttpChunkSizeKB, xhttpStreamMode, xhttpPadding, xhttpWindowSizeMB, xhttpMaxConns, xhttpMaxConcurrentPollRequests, heartbeatIntervalMs, icmpCustomPsk, icmpCustomMagic, icmpCustomPublicKey, icmpCustomMtuMode, icmpCustomMaxPayload, icmpCustomPaceMS, icmpCustomIdRange, tunnelTLSEnabled, dnsTunnelPsk, dnsTunnelMarker, masqueAlpn, paddingMinBytes, udpCustomMaxPkt, udpCustomMtuProbe, tcpBufferKB, udpMaxSessions, udpIdleTimeoutSec, ecmpRaceCount FROM profiles WHERE id = ?", id).
		Scan(&p.ID, &p.Name, &p.SshAddr, &p.User, &p.Pass, &p.AuthType, &p.PrivateKey, &p.KeyPass, &p.TunnelType, &p.ProxyAddr, &p.CustomHost, &p.ServerName, &p.CustomPath, &p.ProxyAuthRequired, &p.ProxyAuthToken, &p.ProxyAuthUser, &p.ProxyAuthPass, &p.HttpPayload, &p.UdpgwVersion, &p.UdpgwAddr, &p.DisableStatusCheck, &p.VerifyFingerprint, &p.ServerFingerprint, &p.VerifyCertFingerprint, &p.ServerCertFingerprint, &p.Alpn, &p.BindInterface, &p.DnsOverride, &p.RemoteDns, &p.LocalDns, &p.RoutingOverride, &p.GeositeDirect, &p.GeoipDirect, &p.TotalTx, &p.TotalRx, &p.DnsTunnelDomain, &p.DnsTunnelServers, &p.DnsTunnelType, &p.KcpPassword, &p.KcpCrypt, &p.KcpMode, &p.KcpSndWnd, &p.KcpRcvWnd, &p.KcpMtu, &p.KcpNoComp, &p.KcpSmuxVer, &p.KcpKeepAlive, &p.KcpDataShards, &p.KcpParityShards, &p.UdpCustomPsk, &p.UdpCustomMagic, &p.UdpCustomPublicKey, &p.UdpCustomPaths, &p.UdpCustomSockets, &p.UdpCustomSendWindow, &p.DnsTunnelPublicKey, &p.DnsTunnelEDNS0, &p.XhttpChunkSizeKB, &p.XhttpStreamMode, &p.XhttpPadding, &p.XhttpWindowSizeMB, &p.XhttpMaxConns, &p.XhttpMaxConcurrentPollRequests, &p.HeartbeatIntervalMs, &p.IcmpCustomPsk, &p.IcmpCustomMagic, &p.IcmpCustomPublicKey, &p.IcmpCustomMtuMode, &p.IcmpCustomMaxPayload, &p.IcmpCustomPaceMS, &p.IcmpCustomIdRange, &tlsNull, &p.DnsTunnelPsk, &p.DnsTunnelMarker, &p.MasqueAlpn, &p.PaddingMinBytes, &p.UdpCustomMaxPkt, &p.UdpCustomMtuProbe, &p.TcpBufferKB, &p.UdpMaxSessions, &p.UdpIdleTimeoutSec, &p.EcmpRaceCount)
	if err != nil {
		return nil, err
	}
	p.TunnelTLSEnabled = tlsNull.Bool
	decryptSensitiveFields(&p)
	return &p, nil
}

func AddProfile(p Profile) (string, error) {
	dbMu.Lock()
	defer dbMu.Unlock()

	if p.ID == "" {
		p.ID = generateUUID()
	}
	encryptSensitiveFields(&p)

	_, err := db.Exec("INSERT INTO profiles (id, name, sshAddr, user, pass, authType, privateKey, keyPass, tunnelType, proxyAddr, customHost, serverName, customPath, proxyAuthRequired, proxyAuthToken, proxyAuthUser, proxyAuthPass, httpPayload, udpgwVersion, udpgwAddr, disableStatusCheck, verifyFingerprint, serverFingerprint, verifyCertFingerprint, serverCertFingerprint, alpn, bindInterface, dnsOverride, remoteDns, localDns, routingOverride, geositeDirect, geoipDirect, totalTx, totalRx, dnsTunnelDomain, dnsTunnelServers, dnsTunnelType, kcpPassword, kcpCrypt, kcpMode, kcpSndWnd, kcpRcvWnd, kcpMtu, kcpNoComp, kcpSmuxVer, kcpKeepAlive, kcpDataShards, kcpParityShards, udpCustomPsk, udpCustomMagic, udpCustomPublicKey, udpCustomPaths, udpCustomSockets, udpCustomSendWindow, dnsTunnelPublicKey, dnsTunnelEDNS0, xhttpChunkSizeKB, xhttpStreamMode, xhttpPadding, xhttpWindowSizeMB, xhttpMaxConns, xhttpMaxConcurrentPollRequests, heartbeatIntervalMs, icmpCustomPsk, icmpCustomMagic, icmpCustomPublicKey, icmpCustomMtuMode, icmpCustomMaxPayload, icmpCustomPaceMS, icmpCustomIdRange, tunnelTLSEnabled, dnsTunnelPsk, dnsTunnelMarker, masqueAlpn, paddingMinBytes, udpCustomMaxPkt, udpCustomMtuProbe, tcpBufferKB, udpMaxSessions, udpIdleTimeoutSec, ecmpRaceCount) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		p.ID, p.Name, p.SshAddr, p.User, p.Pass, p.AuthType, p.PrivateKey, p.KeyPass, p.TunnelType, p.ProxyAddr, p.CustomHost, p.ServerName, p.CustomPath, p.ProxyAuthRequired, p.ProxyAuthToken, p.ProxyAuthUser, p.ProxyAuthPass, p.HttpPayload, p.UdpgwVersion, p.UdpgwAddr, p.DisableStatusCheck, p.VerifyFingerprint, p.ServerFingerprint, p.VerifyCertFingerprint, p.ServerCertFingerprint, p.Alpn, p.BindInterface, p.DnsOverride, p.RemoteDns, p.LocalDns, p.RoutingOverride, p.GeositeDirect, p.GeoipDirect, p.TotalTx, p.TotalRx, p.DnsTunnelDomain, p.DnsTunnelServers, p.DnsTunnelType, p.KcpPassword, p.KcpCrypt, p.KcpMode, p.KcpSndWnd, p.KcpRcvWnd, p.KcpMtu, p.KcpNoComp, p.KcpSmuxVer, p.KcpKeepAlive, p.KcpDataShards, p.KcpParityShards, p.UdpCustomPsk, p.UdpCustomMagic, p.UdpCustomPublicKey, p.UdpCustomPaths, p.UdpCustomSockets, p.UdpCustomSendWindow, p.DnsTunnelPublicKey, p.DnsTunnelEDNS0, p.XhttpChunkSizeKB, p.XhttpStreamMode, p.XhttpPadding, p.XhttpWindowSizeMB, p.XhttpMaxConns, p.XhttpMaxConcurrentPollRequests, p.HeartbeatIntervalMs, p.IcmpCustomPsk, p.IcmpCustomMagic, p.IcmpCustomPublicKey, p.IcmpCustomMtuMode, p.IcmpCustomMaxPayload, p.IcmpCustomPaceMS, p.IcmpCustomIdRange, p.TunnelTLSEnabled, p.DnsTunnelPsk, p.DnsTunnelMarker, p.MasqueAlpn, p.PaddingMinBytes, p.UdpCustomMaxPkt, p.UdpCustomMtuProbe, p.TcpBufferKB, p.UdpMaxSessions, p.UdpIdleTimeoutSec, p.EcmpRaceCount)
	if err != nil {
		return "", err
	}
	return p.ID, nil
}

func UpdateProfile(id string, p Profile) error {
	dbMu.Lock()
	defer dbMu.Unlock()

	encryptSensitiveFields(&p)
	_, err := db.Exec("UPDATE profiles SET name=?, sshAddr=?, user=?, pass=?, authType=?, privateKey=?, keyPass=?, tunnelType=?, proxyAddr=?, customHost=?, serverName=?, customPath=?, proxyAuthRequired=?, proxyAuthToken=?, proxyAuthUser=?, proxyAuthPass=?, httpPayload=?, udpgwVersion=?, udpgwAddr=?, disableStatusCheck=?, verifyFingerprint=?, serverFingerprint=?, verifyCertFingerprint=?, serverCertFingerprint=?, alpn=?, bindInterface=?, dnsOverride=?, remoteDns=?, localDns=?, routingOverride=?, geositeDirect=?, geoipDirect=?, totalTx=?, totalRx=?, dnsTunnelDomain=?, dnsTunnelServers=?, dnsTunnelType=?, kcpPassword=?, kcpCrypt=?, kcpMode=?, kcpSndWnd=?, kcpRcvWnd=?, kcpMtu=?, kcpNoComp=?, kcpSmuxVer=?, kcpKeepAlive=?, kcpDataShards=?, kcpParityShards=?, udpCustomPsk=?, udpCustomMagic=?, udpCustomPublicKey=?, udpCustomPaths=?, udpCustomSockets=?, udpCustomSendWindow=?, dnsTunnelPublicKey=?, dnsTunnelEDNS0=?, xhttpChunkSizeKB=?, xhttpStreamMode=?, xhttpPadding=?, xhttpWindowSizeMB=?, xhttpMaxConns=?, xhttpMaxConcurrentPollRequests=?, heartbeatIntervalMs=?, icmpCustomPsk=?, icmpCustomMagic=?, icmpCustomPublicKey=?, icmpCustomMtuMode=?, icmpCustomMaxPayload=?, icmpCustomPaceMS=?, icmpCustomIdRange=?, tunnelTLSEnabled=?, dnsTunnelPsk=?, dnsTunnelMarker=?, masqueAlpn=?, paddingMinBytes=?, udpCustomMaxPkt=?, udpCustomMtuProbe=?, tcpBufferKB=?, udpMaxSessions=?, udpIdleTimeoutSec=?, ecmpRaceCount=? WHERE id=?",
		p.Name, p.SshAddr, p.User, p.Pass, p.AuthType, p.PrivateKey, p.KeyPass, p.TunnelType, p.ProxyAddr, p.CustomHost, p.ServerName, p.CustomPath, p.ProxyAuthRequired, p.ProxyAuthToken, p.ProxyAuthUser, p.ProxyAuthPass, p.HttpPayload, p.UdpgwVersion, p.UdpgwAddr, p.DisableStatusCheck, p.VerifyFingerprint, p.ServerFingerprint, p.VerifyCertFingerprint, p.ServerCertFingerprint, p.Alpn, p.BindInterface, p.DnsOverride, p.RemoteDns, p.LocalDns, p.RoutingOverride, p.GeositeDirect, p.GeoipDirect, p.TotalTx, p.TotalRx, p.DnsTunnelDomain, p.DnsTunnelServers, p.DnsTunnelType, p.KcpPassword, p.KcpCrypt, p.KcpMode, p.KcpSndWnd, p.KcpRcvWnd, p.KcpMtu, p.KcpNoComp, p.KcpSmuxVer, p.KcpKeepAlive, p.KcpDataShards, p.KcpParityShards, p.UdpCustomPsk, p.UdpCustomMagic, p.UdpCustomPublicKey, p.UdpCustomPaths, p.UdpCustomSockets, p.UdpCustomSendWindow, p.DnsTunnelPublicKey, p.DnsTunnelEDNS0, p.XhttpChunkSizeKB, p.XhttpStreamMode, p.XhttpPadding, p.XhttpWindowSizeMB, p.XhttpMaxConns, p.XhttpMaxConcurrentPollRequests, p.HeartbeatIntervalMs, p.IcmpCustomPsk, p.IcmpCustomMagic, p.IcmpCustomPublicKey, p.IcmpCustomMtuMode, p.IcmpCustomMaxPayload, p.IcmpCustomPaceMS, p.IcmpCustomIdRange, p.TunnelTLSEnabled, p.DnsTunnelPsk, p.DnsTunnelMarker, p.MasqueAlpn, p.PaddingMinBytes, p.UdpCustomMaxPkt, p.UdpCustomMtuProbe, p.TcpBufferKB, p.UdpMaxSessions, p.UdpIdleTimeoutSec, p.EcmpRaceCount, id)
	return err
}

func DeleteProfile(id string) error {
	dbMu.Lock()
	defer dbMu.Unlock()

	_, err := db.Exec("DELETE FROM profiles WHERE id=?", id)
	return err
}

func GetSettings() (*Settings, error) {
	dbMu.RLock()
	defer dbMu.RUnlock()

	var s Settings
	var directSiteTags, directIPTags string
	err := db.QueryRow("SELECT local_addr, dns_addr, local_dns_server, remote_dns_server, geosite_filepath, geoip_filepath, direct_site_tags, direct_ip_tags, udpgw_addr, udpgw_version, tproxy_enabled, tproxy_addr, tproxy_mark, tproxy_table, tproxy_mode FROM settings WHERE id = 1").
		Scan(&s.LocalAddr, &s.DnsAddr, &s.LocalDnsServer, &s.RemoteDnsServer, &s.GeoSiteFilePath, &s.GeoIPFilePath, &directSiteTags, &directIPTags, &s.UdpgwAddr, &s.UdpgwVersion, &s.TproxyEnabled, &s.TproxyAddr, &s.TproxyMark, &s.TproxyTable, &s.TproxyMode)
	if err != nil {
		return nil, err
	}
	s.DirectSiteTags = filterEmptyTags(strings.Split(directSiteTags, ","))
	s.DirectIPTags = filterEmptyTags(strings.Split(directIPTags, ","))
	return &s, nil
}

// filterEmptyTags 过滤 CSV 拆分产生的空元素（空串/纯空白），避免把空 tag
// 送进路由匹配。
func filterEmptyTags(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// checkHostPort 校验 "host:port" 形态的地址配置：空值放行（运行时用默认），
// 非空则必须带合法端口（1-65535）。
func checkHostPort(field, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	_, port, err := net.SplitHostPort(value)
	if err != nil {
		return fmt.Errorf("%s must be host:port (got %q)", field, value)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("%s has an invalid port %q", field, port)
	}
	return nil
}

// validateSettings 在落库前校验设置项的格式与枚举值——错误配置推迟到
// 启动代理时才报错的话，排查成本会高得多。
func validateSettings(s *Settings) error {
	for field, value := range map[string]string{
		"local_addr":        s.LocalAddr,
		"dns_addr":          s.DnsAddr,
		"local_dns_server":  s.LocalDnsServer,
		"remote_dns_server": s.RemoteDnsServer,
		"udpgw_addr":        s.UdpgwAddr,
		"tproxy_addr":       s.TproxyAddr,
	} {
		if err := checkHostPort(field, value); err != nil {
			return err
		}
	}
	if s.TproxyMark < 0 {
		return fmt.Errorf("tproxy_mark must be non-negative")
	}
	if s.TproxyTable < 0 {
		return fmt.Errorf("tproxy_table must be non-negative")
	}
	switch strings.ToLower(strings.TrimSpace(s.TproxyMode)) {
	case "", "all", "lan", "local":
	default:
		return fmt.Errorf("tproxy_mode must be all, lan, or local (got %q)", s.TproxyMode)
	}
	switch strings.ToLower(strings.TrimSpace(s.UdpgwVersion)) {
	case "", "badvpn", "tun2proxy":
	default:
		return fmt.Errorf("udpgw_version must be badvpn or tun2proxy (got %q)", s.UdpgwVersion)
	}
	return nil
}

func UpdateSettings(s Settings) error {
	if err := validateSettings(&s); err != nil {
		return err
	}
	dbMu.Lock()
	defer dbMu.Unlock()

	directSiteTags := strings.Join(s.DirectSiteTags, ",")
	directIPTags := strings.Join(s.DirectIPTags, ",")
	_, err := db.Exec("UPDATE settings SET local_addr=?, dns_addr=?, local_dns_server=?, remote_dns_server=?, geosite_filepath=?, geoip_filepath=?, direct_site_tags=?, direct_ip_tags=?, udpgw_addr=?, udpgw_version=?, tproxy_enabled=?, tproxy_addr=?, tproxy_mark=?, tproxy_table=?, tproxy_mode=? WHERE id=1",
		s.LocalAddr, s.DnsAddr, s.LocalDnsServer, s.RemoteDnsServer, s.GeoSiteFilePath, s.GeoIPFilePath, directSiteTags, directIPTags, s.UdpgwAddr, s.UdpgwVersion, s.TproxyEnabled, s.TproxyAddr, s.TproxyMark, s.TproxyTable, s.TproxyMode)
	return err
}

// buildProxyConfig 组装 ProxyConfig（含隧道类型归一化与 DNS 服务器拆分）。
// 返回结构体而非 JSON，使 /start 能先装配、后统一序列化，与 BuildGlobalConfig 对称。
func (p *Profile) buildProxyConfig(s *Settings) *myssh.ProxyConfig {
	tunnelType := p.TunnelType
	if tunnelType == "" {
		tunnelType = "raw"
	}
	if tunnelType == "vaydns" || tunnelType == "dns" {
		tunnelType = "dns_custom"
	}

	udpgwAddr := s.UdpgwAddr
	udpgwVersion := s.UdpgwVersion
	dnsAddr := s.DnsAddr
	if p.DnsOverride {
		udpgwAddr = p.UdpgwAddr
		udpgwVersion = p.UdpgwVersion
		if p.LocalDns != "" {
			dnsAddr = p.LocalDns
		}
	}

	var dnsServers []string
	if p.DnsTunnelServers != "" {
		for _, srv := range strings.Split(p.DnsTunnelServers, ",") {
			srv = strings.TrimSpace(srv)
			if srv != "" {
				dnsServers = append(dnsServers, srv)
			}
		}
	}

	return &myssh.ProxyConfig{
		LocalAddr:                    s.LocalAddr,
		SshAddr:                      p.SshAddr,
		User:                         p.User,
		AuthType:                     p.AuthType,
		PrivateKey:                   p.PrivateKey,
		PrivateKeyPassphrase:         p.KeyPass,
		Pass:                         p.Pass,
		VerifySSHFingerprint:         p.VerifyFingerprint,
		ServerSSHFingerprint:         p.ServerFingerprint,
		TunnelType:                   tunnelType,
		ProxyAddr:                    p.ProxyAddr,
		ProxyAuthRequired:            p.ProxyAuthRequired,
		ProxyAuthToken:               p.ProxyAuthToken,
		ProxyAuthUser:                p.ProxyAuthUser,
		ProxyAuthPass:                p.ProxyAuthPass,
		CustomHost:                   p.CustomHost,
		ServerName:                   p.ServerName,
		HttpPayload:                  p.HttpPayload,
		CustomPath:                   p.CustomPath,
		UdpgwAddr:                    udpgwAddr,
		DisableStatusCheck:           p.DisableStatusCheck,
		Alpn:                         p.Alpn,
		VerifyCertificateFingerprint: p.VerifyCertFingerprint,
		ServerCertificateFingerprint: p.ServerCertFingerprint,
		DnsAddr:                      dnsAddr,
		UdpgwVersion:                 udpgwVersion,
		BindInterface:                p.BindInterface,
		TcpBufferKB:                  p.TcpBufferKB, UdpMaxSessions: p.UdpMaxSessions, UdpIdleTimeoutSec: p.UdpIdleTimeoutSec, EcmpRaceCount: p.EcmpRaceCount,
		TproxyEnabled:                  s.TproxyEnabled,
		TproxyAddr:                     s.TproxyAddr,
		TproxyMark:                     s.TproxyMark,
		TproxyTable:                    s.TproxyTable,
		TproxyMode:                     s.TproxyMode,
		DnsTunnelDomain:                p.DnsTunnelDomain,
		DnsTunnelServers:               dnsServers,
		DnsTunnelType:                  p.DnsTunnelType,
		DnsTunnelPublicKey:             p.DnsTunnelPublicKey,
		DnsTunnelEDNS0:                 p.DnsTunnelEDNS0,
		DnsTunnelPsk:                   p.DnsTunnelPsk,
		DnsTunnelMarker:                p.DnsTunnelMarker,
		KcpPassword:                    p.KcpPassword,
		KcpCrypt:                       p.KcpCrypt,
		KcpMode:                        p.KcpMode,
		KcpSndWnd:                      p.KcpSndWnd,
		KcpRcvWnd:                      p.KcpRcvWnd,
		KcpMtu:                         p.KcpMtu,
		KcpNoComp:                      p.KcpNoComp,
		KcpSmuxVer:                     p.KcpSmuxVer,
		KcpKeepAlive:                   p.KcpKeepAlive,
		KcpDataShards:                  p.KcpDataShards,
		KcpParityShards:                p.KcpParityShards,
		UdpCustomPsk:                   p.UdpCustomPsk,
		UdpCustomMagic:                 p.UdpCustomMagic,
		UdpCustomPublicKey:             p.UdpCustomPublicKey,
		UdpCustomPaths:                 p.UdpCustomPaths,
		UdpCustomSockets:               p.UdpCustomSockets,
		UdpCustomSendWindow:            p.UdpCustomSendWindow,
		XhttpChunkSizeKB:               p.XhttpChunkSizeKB,
		XhttpStreamMode:                p.XhttpStreamMode,
		XhttpPadding:                   p.XhttpPadding,
		XhttpWindowSizeMB:              p.XhttpWindowSizeMB,
		XhttpMaxConns:                  p.XhttpMaxConns,
		XhttpMaxConcurrentPollRequests: p.XhttpMaxConcurrentPollRequests,
		HeartbeatIntervalMs:            p.HeartbeatIntervalMs,
		IcmpCustomPsk:                  p.IcmpCustomPsk,
		IcmpCustomMagic:                p.IcmpCustomMagic,
		IcmpCustomPublicKey:            p.IcmpCustomPublicKey,
		IcmpCustomMtuMode:              p.IcmpCustomMtuMode,
		IcmpCustomMaxPayload:           p.IcmpCustomMaxPayload,
		IcmpCustomPaceMS:               p.IcmpCustomPaceMS,
		IcmpCustomIdRange:              p.IcmpCustomIdRange,
		TunnelTLSEnabled:               p.TunnelTLSEnabled,
		MasqueAlpn:                     p.MasqueAlpn,
		PaddingMinBytes:                p.PaddingMinBytes,
		UdpCustomMaxPkt:                p.UdpCustomMaxPkt,
		UdpCustomMtuProbe:              p.UdpCustomMtuProbe,
	}
}

func (p *Profile) ToProxyConfig(s *Settings) (string, error) {
	b, err := json.Marshal(p.buildProxyConfig(s))
	return string(b), err
}

func BuildProxyConfig(profileID string) (*myssh.ProxyConfig, error) {
	p, err := GetProfile(profileID)
	if err != nil {
		return nil, err
	}
	s, err := GetSettings()
	if err != nil {
		return nil, err
	}
	return p.buildProxyConfig(s), nil
}

func BuildProxyConfigJSON(profileID string) (string, error) {
	p, err := GetProfile(profileID)
	if err != nil {
		return "", err
	}
	s, err := GetSettings()
	if err != nil {
		return "", err
	}
	return p.ToProxyConfig(s)
}

// BuildGlobalConfig 组装全局配置（DNS/Geo 分流）。返回结构体而非 JSON，
// 让 /start 能就地修正规则文件路径后只序列化一次，省掉 marshal→unmarshal→
// marshal 的往返。
func BuildGlobalConfig(profileID string) (*myssh.GlobalConfig, error) {
	p, err := GetProfile(profileID)
	if err != nil {
		return nil, err
	}
	s, err := GetSettings()
	if err != nil {
		return nil, err
	}

	remoteDns := s.RemoteDnsServer
	localDns := s.LocalDnsServer
	if p.DnsOverride {
		remoteDns = p.RemoteDns
		localDns = p.LocalDns
	}

	geositeDirect := s.DirectSiteTags
	geoipDirect := s.DirectIPTags
	if p.RoutingOverride {
		// 与 GetSettings 的 filterEmptyTags 保持一致：节点级覆盖也可能含空 tag。
		geositeDirect = filterEmptyTags(strings.Split(p.GeositeDirect, ","))
		geoipDirect = filterEmptyTags(strings.Split(p.GeoipDirect, ","))
	}

	return &myssh.GlobalConfig{
		LocalDnsServer:  localDns,
		RemoteDnsServer: remoteDns,
		GeoSiteFilePath: s.GeoSiteFilePath,
		GeoIPFilePath:   s.GeoIPFilePath,
		DirectSiteTags:  geositeDirect,
		DirectIPTags:    geoipDirect,
	}, nil
}
