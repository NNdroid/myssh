package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"go.uber.org/zap"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myssh"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

//go:embed html/*
var webFS embed.FS

var (
	webServer *http.Server
	// webServerMu 保护 webServer：Start/Stop 可由宿主在不同线程调用，
	// 无锁读写是数据竞争。
	webServerMu sync.Mutex

	proxyRunning     bool
	proxyRunningNode string // Now a string to hold UUID
	// proxyMu 只保护上面两个状态字段的短临界区（/status、dashboard 等
	// 高频读端点），绝不跨越 Start/Stop 这类长阻塞操作。
	proxyMu sync.Mutex
	// proxyOpMu 串行化 /start 与 /stop 两个操作本体：Start 里有 SSH 拨号、
	// 规则修复甚至 geo 下载，可能长时间阻塞。旧实现让 /start 全程持 proxyMu，
	// 一旦卡住 /stop、/status、dashboard 全部跟着挂起。启停互斥由本锁保证，
	// 状态可见性由 proxyMu 保证。
	proxyOpMu sync.Mutex

	wg sync.WaitGroup
)

const TAG = "[WebApp]"

// logOffsetMaxKeys 是增量读取偏移表的键数上限（键为任意客户端可控的
// ?client= 参数），防长驻进程被撑爆内存。
const logOffsetMaxKeys = 256

type logCache struct {
	mu          sync.RWMutex
	content     []byte
	offsets     map[string]int64 // 增量读取偏移，按客户端隔离，避免多标签页互抢
	lastFetch   time.Time
	cacheExpiry time.Duration
}

var (
	logCacheManager *logCache
	jwtSecret       []byte
)

func init() {
	logCacheManager = &logCache{
		cacheExpiry: 1 * time.Second,
		offsets:     make(map[string]int64),
	}
	// 每次启动时生成随机的 JWT 密钥。这意味着重启服务端后，所有已登录的
	// Web 客户端需重新登录，安全性极高。
	jwtSecret = make([]byte, 32)
	rand.Read(jwtSecret)
}

func (lc *logCache) getLogContentCached(logPath string) ([]byte, error) {
	lc.mu.RLock()
	if time.Since(lc.lastFetch) < lc.cacheExpiry && len(lc.content) > 0 {
		defer lc.mu.RUnlock()
		return lc.content, nil
	}
	lc.mu.RUnlock()

	data, err := os.ReadFile(logPath)
	if err != nil {
		return nil, err
	}

	lc.mu.Lock()
	lc.content = data
	lc.lastFetch = time.Now()
	lc.mu.Unlock()

	return data, nil
}

func (lc *logCache) getLogIncrementalCached(clientID string, logPath string) ([]byte, error) {
	file, err := os.Open(logPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	lc.mu.RLock()
	lastOffset := lc.offsets[clientID]
	lc.mu.RUnlock()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}

	// 文件被清空/轮转（size < lastOffset）时从头重读，而不是永远返回空。
	if lastOffset > info.Size() {
		lastOffset = 0
	}
	if info.Size() == lastOffset {
		return []byte{}, nil
	}

	if _, err := file.Seek(lastOffset, io.SeekStart); err != nil {
		return nil, err
	}
	buf := make([]byte, info.Size()-lastOffset)
	// 单次 Read 可能短读，必须 ReadFull，否则偏移照样推进导致丢日志。
	if _, err := io.ReadFull(file, buf); err != nil {
		return nil, err
	}

	lc.mu.Lock()
	lc.offsets[clientID] = info.Size()
	// offsets 以 client 查询参数为键，任意调用方可注入无限新键把 map 撑大。
	// 越过上限时整体重置：代价只是各客户端下一次增量轮询从头读一遍日志，
	// 无正确性影响（读取路径对 lastOffset > 文件大小已有回退）。
	if len(lc.offsets) > logOffsetMaxKeys {
		lc.offsets = map[string]int64{clientID: info.Size()}
	}
	// 注意：不要更新 lastFetch。lastFetch 只服务于 getLogContentCached 的整段
	// 缓存；增量读取每次轮询（2s/客户端）都会到这里，若顺手刷新 lastFetch，
	// 会把"整段内容"缓存判定成刚取过，导致整段读取拿到过期数据。
	lc.mu.Unlock()

	return buf, nil
}

func (lc *logCache) resetCache() {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.content = []byte{}
	lc.offsets = make(map[string]int64)
	lc.lastFetch = time.Time{}
}

// pathExists 判断路径是否存在。
func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// resolveRuleFilePath 就地解析规则文件路径：相对路径先尝试 workDir 下的
// 候选位置，命中则改写为绝对路径；最终路径不存在时记录一条告警。行为与
// 旧实现（在 /start 里先 unmarshal、改路径、再 marshal）一致，只是省掉了
// JSON 往返。
func resolveRuleFilePath(workDir string, path *string) {
	if *path == "" {
		return
	}
	if !filepath.IsAbs(*path) {
		if candidate := filepath.Join(workDir, *path); pathExists(candidate) {
			*path = candidate
		}
	}
	if !pathExists(*path) {
		zap.L().Sugar().Infof("%s [WebServer] ❌ Rule file not found at %s", TAG, *path)
	}
}

func StartWebServer(bind string, port int, logPath string, workDir string, webUser, webPass string) {
	webServerMu.Lock()
	if webServer != nil {
		webServerMu.Unlock()
		zap.L().Sugar().Infof("%s [WebServer] Web admin panel is already running, please do not start again", TAG)
		return
	}
	webServerMu.Unlock()

	// Ensure workDir exists
	if err := os.MkdirAll(workDir, 0755); err != nil {
		zap.L().Sugar().Infof("%s [WebServer] ❌ Failed to create work directory: %v", TAG, err)
		return
	}

	// Download rule files to workDir
	if err := myssh.DownloadRuleFiles(workDir); err != nil {
		zap.L().Sugar().Infof("%s [WebServer] ⚠️ Failed to download rule files: %v (Using existing or skipping)", TAG, err)
	}

	// Initialize Database
	if err := InitDB(filepath.Join(workDir, "mysshd.db")); err != nil {
		zap.L().Sugar().Infof("%s [WebServer] ❌ Failed to initialize database: %v", TAG, err)
		return
	}

	gin.SetMode(gin.ReleaseMode)
	router := gin.New()
	router.Use(gin.Recovery())
	// 不信任任何代理头：gin 默认信任 0.0.0.0/0，ClientIP() 会取 X-Forwarded-For
	// 最左值，登录限流（按 IP 分桶）可被攻击者每次请求换一个伪造 XFF 头绕过。
	// 置 nil 后 ClientIP() 恒为真实 TCP 对端地址。若部署在可信反代之后需要还原
	// 真实客户端 IP，请显式配置可信网段而非回退到默认值。
	if err := router.SetTrustedProxies(nil); err != nil {
		zap.L().Sugar().Warnf("%s [WebServer] SetTrustedProxies failed: %v", TAG, err)
	}

	// 安全响应头：CSP 收紧到同源（index.html 无内联脚本/样式，script.js 的
	// 动态样式全部走 CSSOM，不受 style-src 限制），防点击劫持与 MIME 嗅探。
	router.Use(func(c *gin.Context) {
		c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'")
		c.Header("X-Frame-Options", "DENY")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Referrer-Policy", "no-referrer")
		c.Next()
	})

	// Parse the HTML template
	tmpl, err := template.ParseFS(webFS, "html/index.html")
	if err != nil {
		zap.L().Sugar().Fatalf("Failed to parse template: %v", err)
	}
	router.SetHTMLTemplate(tmpl)

	// Serve static files from the embedded FS
	staticFS, _ := fs.Sub(webFS, "html/static")
	router.StaticFS("/static", http.FS(staticFS))

	// Create an authorized group
	authorized := router.Group("/")

	authEnabled := webUser != "" && webPass != ""

	// 公开的鉴权状态端点：前端据此决定是否强制登录弹层。
	router.GET("/api/v1/auth-status", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"enabled": authEnabled})
	})

	// Unprotected route for the single-page application
	router.GET("/", func(c *gin.Context) {
		c.HTML(http.StatusOK, "index.html", gin.H{
			"Timestamp": time.Now().Unix(),
		})
	})

	if authEnabled {
		if webUser == "admin" && webPass == "admin" {
			zap.L().Sugar().Infof("%s [WebServer] ⚠️ Using default admin/admin credentials — set --user/--pass before exposing this panel on a network.", TAG)
		}
		zap.L().Sugar().Infof("%s [WebServer] 🔒 JWT Authentication is ENABLED for the web panel.", TAG)

		// 开放的登录接口 (发放 JWT)。独立限流：5 次/分钟，爆破成本远高于
		// 全局的 10 req/s。
		router.POST("/api/v1/login", rateLimitMiddleware(5, time.Minute), func(c *gin.Context) {
			var req struct {
				Username string `json:"username"`
				Password string `json:"password"`
			}
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
				return
			}
			if subtle.ConstantTimeCompare([]byte(req.Username), []byte(webUser)) == 1 &&
				subtle.ConstantTimeCompare([]byte(req.Password), []byte(webPass)) == 1 {
				token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
					"user": req.Username,
					"exp":  time.Now().Add(24 * time.Hour).Unix(),
				})
				tokenString, err := token.SignedString(jwtSecret)
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
					return
				}
				c.JSON(http.StatusOK, gin.H{"token": tokenString})
			} else {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
			}
		})

		// JWT 拦截中间件
		authorized.Use(func(c *gin.Context) {
			authHeader := c.GetHeader("Authorization")
			if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
				c.Abort()
				return
			}
			tokenString := strings.TrimPrefix(authHeader, "Bearer ")
			token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
				return jwtSecret, nil
			}, jwt.WithValidMethods([]string{"HS256"}))
			if err != nil || !token.Valid {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
				c.Abort()
				return
			}
			c.Next()
		})
	}

	// Protect all API routes
	apiV1 := authorized.Group("/api/v1")
	apiV1.Use(rateLimitMiddleware(10, time.Second))
	{
		// --- Dashboard Stats ---
		apiV1.GET("/dashboard-stats", func(c *gin.Context) {
			trafficStats := myssh.GetTrafficStats()
			sysStats := myssh.GetSysStats()
			domainActivityJSON := myssh.GetDomainActivityJSON()
			var topDomains []myssh.DomainActivity
			if err := json.Unmarshal([]byte(domainActivityJSON), &topDomains); err != nil {
				// 静默吞掉会让前端拿到 top_domains: null 而无任何排查线索。
				zap.L().Sugar().Warnf("%s [WebServer] Failed to parse domain activity: %v (raw: %s)", TAG, err, domainActivityJSON)
			}

			tpStatus := myssh.GetTProxyStatus()
			proxyMu.Lock()
			currentRunning := proxyRunning
			currentNode := proxyRunningNode
			proxyMu.Unlock()

			c.JSON(http.StatusOK, gin.H{
				"sys_cpu":          fmt.Sprintf("%.1f%%", sysStats.CpuPercent),
				"sys_mem":          fmt.Sprintf("%.0f/%.0f MB", sysStats.MemAllocMB, sysStats.MemSysMB),
				"sys_goroutine":    sysStats.Goroutines,
				"tx_rate":          trafficStats.TxRate,
				"rx_rate":          trafficStats.RxRate,
				"tx_total":         trafficStats.TxTotal,
				"rx_total":         trafficStats.RxTotal,
				"active_conns":     trafficStats.ActiveConns,
				"total_conns":      trafficStats.TotalConns,
				"top_domains":      topDomains,
				"running":          currentRunning,
				"running_node":     currentNode,
				"engine_state":     myssh.NewSshTProxy().GetState(),
				"last_error":       myssh.NewSshTProxy().GetLastError(),
				"tproxy_supported": tpStatus.Supported,
				"tproxy_running":   tpStatus.Running,
			})
		})

		// --- Node Management ---
		apiV1.GET("/nodes", func(c *gin.Context) {
			profiles, err := GetProfiles()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get node list: " + err.Error()})
				return
			}
			// 响应脱敏：列表不再返回明文凭据（SSH 密码/私钥/PSK 等）。编辑由
			// PUT 的「凭据留空 = 不变更」承接；完整凭据只走 /nodes/export。
			for i := range profiles {
				redactSensitiveFields(&profiles[i])
			}
			c.JSON(http.StatusOK, profiles)
		})
		apiV1.POST("/nodes", func(c *gin.Context) {
			var profile Profile
			if err := c.ShouldBindJSON(&profile); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid node data: " + err.Error()})
				return
			}
			if profile.EcmpRaceCount < 0 || profile.EcmpRaceCount > 16 {
				c.JSON(http.StatusBadRequest, gin.H{"error": "ecmpRaceCount must be between 0 and 16"})
				return
			}
			id, err := AddProfile(profile)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to add node: " + err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{"message": "Node added", "id": id})
		})
		apiV1.PUT("/nodes/:id", func(c *gin.Context) {
			id := c.Param("id")
			var profile Profile
			if err := c.ShouldBindJSON(&profile); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid node data: " + err.Error()})
				return
			}
			// 凭据语义（与响应脱敏配套）：留空 = 沿用库中旧值，否则一次
			// 「编辑→保存」就会把凭据清掉；哨兵值 = 显式清空。节点不存在时
			// GetProfile 报错，随后的 UpdateProfile 同样会失败，无需分支处理。
			if existing, err := GetProfile(id); err == nil {
				mergeRedactedCredentials(&profile, existing)
			}
			if profile.EcmpRaceCount < 0 || profile.EcmpRaceCount > 16 {
				c.JSON(http.StatusBadRequest, gin.H{"error": "ecmpRaceCount must be between 0 and 16"})
				return
			}
			if err := UpdateProfile(id, profile); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update node: " + err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{"message": "Node updated"})
		})
		apiV1.DELETE("/nodes/:id", func(c *gin.Context) {
			id := c.Param("id")
			if err := DeleteProfile(id); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete node: " + err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{"message": "Node deleted"})
		})

		// --- Import/Export ---
		apiV1.GET("/nodes/export", func(c *gin.Context) {
			profiles, err := GetProfiles()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Export failed: " + err.Error()})
				return
			}
			c.Header("Content-Disposition", "attachment; filename=myssh_profiles.json")
			c.Header("Content-Type", "application/json")
			c.JSON(http.StatusOK, profiles)
		})
		apiV1.POST("/nodes/import", func(c *gin.Context) {
			file, _, err := c.Request.FormFile("file")
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "File upload failed: " + err.Error()})
				return
			}
			defer file.Close()

			data, err := io.ReadAll(file)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read file: " + err.Error()})
				return
			}

			var profiles []Profile
			if err := json.Unmarshal(data, &profiles); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON format: " + err.Error()})
				return
			}

			var importedCount int
			for _, p := range profiles {
				if p.EcmpRaceCount < 0 || p.EcmpRaceCount > 16 {
					continue
				}
				if _, err := AddProfile(p); err == nil {
					importedCount++
				}
			}
			c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("Successfully imported %d nodes", importedCount)})
		})

		// --- Settings Management ---
		apiV1.GET("/settings", func(c *gin.Context) {
			settings, err := GetSettings()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get settings: " + err.Error()})
				return
			}
			c.JSON(http.StatusOK, settings)
		})
		apiV1.POST("/settings", func(c *gin.Context) {
			var settings Settings
			if err := c.ShouldBindJSON(&settings); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid settings data: " + err.Error()})
				return
			}
			if err := UpdateSettings(settings); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update settings: " + err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{"message": "Settings updated"})
		})

		// --- Proxy Control ---
		apiV1.POST("/start", func(c *gin.Context) {
			// 只串行化启停操作本身（SSH 拨号/规则修复可能长时间阻塞），
			// /status、dashboard 等高频读端点只碰 proxyMu，不会被拖住。
			proxyOpMu.Lock()
			defer proxyOpMu.Unlock()

			proxyMu.Lock()
			if proxyRunning {
				proxyMu.Unlock()
				c.JSON(http.StatusConflict, gin.H{"error": "Proxy is already running"})
				return
			}
			proxyMu.Unlock()

			var req struct {
				NodeID string `json:"node_id"`
			}
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request: " + err.Error()})
				return
			}

			gConfig, err := BuildGlobalConfig(req.NodeID)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to build global config: " + err.Error()})
				return
			}
			// 相对路径的规则文件先到 workDir 下解析，找不到再用原路径，确保 Web
			// 环境也能加载 geosite/geoip。直接改结构体，避免 marshal→unmarshal→
			// marshal 往返。
			resolveRuleFilePath(workDir, &gConfig.GeoSiteFilePath)
			resolveRuleFilePath(workDir, &gConfig.GeoIPFilePath)
			globalConfigJson, _ := json.Marshal(gConfig)

			// NewSshTProxy 是无状态门面（引擎状态全在包级），但仍应只建一次、
			// 同一个实例先后 LoadGlobalConfig + Start。
			proxy := myssh.NewSshTProxy()
			proxy.LoadGlobalConfig(string(globalConfigJson))

			proxyConfig, err := BuildProxyConfig(req.NodeID)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to build proxy config: " + err.Error()})
				return
			}
			proxyConfigJson, _ := json.Marshal(proxyConfig)

			if proxy.Start(string(proxyConfigJson)) == 0 {
				proxyMu.Lock()
				proxyRunning = true
				proxyRunningNode = req.NodeID
				proxyMu.Unlock()
				c.JSON(http.StatusOK, gin.H{"message": "Proxy started"})

				// TOFU pin 回写：未开启指纹校验且尚未 pin 的 profile，在首次
				// 连接成功后把 sshd 的实际主机指纹记下来——后续连接由
				// checkSSHHostKey 强制比对，主机密钥变更会被拒绝。
				go func() {
					prof, err := GetProfile(req.NodeID)
					if err != nil || prof.VerifyFingerprint || strings.TrimSpace(prof.ServerFingerprint) != "" {
						return
					}
					// 必须与隧道同出口：绑了网卡的节点如果从默认出口探测，拿到的是
					// 另一台机器的主机密钥（DNS 重绑定等场景下尤为隐蔽），TOFU 会把
					// 错密钥 pin 下来，随后被 checkSSHHostKey 当成主机密钥变更拒绝。
					if fp, fpErr := myssh.GetSSHFingerprint(prof.SshAddr, prof.BindInterface); fpErr == nil && fp != "" {
						prof.ServerFingerprint = fp
						if err := UpdateProfile(req.NodeID, *prof); err == nil {
							zap.L().Sugar().Infof("%s [WebServer] 🔒 TOFU: pinned SSH host key fingerprint for node %s — enable 'Verify SSH Fingerprint' to enforce it", TAG, req.NodeID)
						}
					}
				}()
			} else {
				proxyMu.Lock()
				proxyRunning = false
				proxyMu.Unlock()
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to start proxy"})
			}
		})
		apiV1.POST("/stop", func(c *gin.Context) {
			proxyOpMu.Lock()
			defer proxyOpMu.Unlock()

			myssh.NewSshTProxy().Stop()
			proxyMu.Lock()
			proxyRunning = false
			proxyRunningNode = ""
			proxyMu.Unlock()
			c.JSON(http.StatusOK, gin.H{"message": "Proxy stopped"})
		})
		apiV1.GET("/status", func(c *gin.Context) {
			proxyMu.Lock()
			defer proxyMu.Unlock()
			c.JSON(http.StatusOK, gin.H{
				"running":      proxyRunning,
				"running_node": proxyRunningNode,
			})
		})

		apiV1.POST("/loglevel", func(c *gin.Context) {
			var req struct {
				Level string `json:"level"`
			}
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
				return
			}

			switch strings.ToLower(req.Level) {
			case "debug", "info", "warn", "warning", "error":
			default:
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid log level"})
				return
			}

			// 仅动态调整级别；不要重开 logger（InitLogger 会以 O_TRUNC 重建文件，清空历史日志）。
			myssh.SetLogLevel(req.Level)

			c.JSON(http.StatusOK, gin.H{"message": "Log level updated to " + req.Level})
		})

		// --- Log Management ---
		apiV1.GET("/log-raw", func(c *gin.Context) {
			mode := c.DefaultQuery("mode", "full")
			clientID := c.Query("client")
			if clientID == "" {
				clientID = c.ClientIP()
			}
			var data []byte
			var err error

			if mode == "incremental" {
				data, err = logCacheManager.getLogIncrementalCached(clientID, logPath)
			} else {
				data, err = logCacheManager.getLogContentCached(logPath)
			}

			if err != nil {
				c.String(http.StatusInternalServerError, "Failed to read log file: %v", err)
				return
			}
			c.Data(http.StatusOK, "text/plain; charset=utf-8", data)
		})
		apiV1.POST("/log-clear", func(c *gin.Context) {
			// 通过重开 logger 来清空：InitLogger 以 O_TRUNC 重建文件并把写句柄归零。
			// 若只从外部截断文件，zap 已打开的句柄偏移不会重置，后续写入会产生
			// 一段 NUL 空洞（日志视图显示乱码）。
			myssh.InitLogger(logPath, myssh.GetLogLevel())

			logCacheManager.resetCache()
			c.JSON(http.StatusOK, gin.H{"message": "Logs cleared"})
		})

		registerExtraAPIRoutes(apiV1, logPath, workDir)
	}

	router.NoRoute(func(c *gin.Context) {
		// API 路径必须返回 JSON 404，不能兜底成 index.html——那会把前端的路由拼写
		// 错误伪装成 200 响应，导致 res.json() 抛错且难以排查。
		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
			return
		}
		// Redirect all other requests to the root to let the single-page app handle routing
		c.HTML(http.StatusOK, "index.html", gin.H{
			"Timestamp": time.Now().Unix(),
		})
	})

	addr := fmt.Sprintf("%s:%d", bind, port)

	webServerMu.Lock()
	webServer = &http.Server{
		Addr:    addr,
		Handler: router,
	}
	srv := webServer
	webServerMu.Unlock()

	zap.L().Sugar().Infof("%s [WebServer] 🌐 Web admin panel started: http://%s/", TAG, addr)

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			zap.L().Sugar().Infof("%s [WebServer] Web service exited abnormally: %v", TAG, err)
		}
	}()
}

func StopWebServer() {
	webServerMu.Lock()
	srv := webServer
	webServer = nil
	webServerMu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := srv.Shutdown(ctx); err != nil {
			zap.L().Sugar().Infof("%s [WebServer] ❌ Web service shutdown exception: %v", TAG, err)
		} else {
			zap.L().Sugar().Infof("%s [WebServer] 🛑 Web admin panel safely stopped", TAG)
		}
	}
}

// --- 限流中间件 ---
const (
	rateLimiterIdleTTL   = 10 * time.Minute
	rateLimiterSweepSize = 1024
)

// rateLimitMiddleware 按客户端 IP 做令牌桶限流：maxTokens 为桶容量（突发
// 上限），period 为补充周期（每 period 补满 maxTokens 个令牌）。
func rateLimitMiddleware(maxTokens float64, period time.Duration) gin.HandlerFunc {
	limiters := make(map[string]*rateLimiter)
	var mu sync.Mutex

	return func(c *gin.Context) {
		mu.Lock()
		ip := c.ClientIP()
		limiter, exists := limiters[ip]
		if !exists {
			limiter = newRateLimiter(maxTokens, period)
			limiters[ip] = limiter
		}
		// 周期性淘汰长时间未活跃的 IP，防止 map 无限增长。
		if len(limiters) > rateLimiterSweepSize {
			now := time.Now()
			for k, v := range limiters {
				if now.Sub(time.Unix(0, v.lastSeen.Load())) > rateLimiterIdleTTL {
					delete(limiters, k)
				}
			}
		}
		mu.Unlock()

		if !limiter.allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "Too many requests"})
			c.Abort()
			return
		}
		c.Next()
	}
}

type rateLimiter struct {
	tokens     float64
	maxTokens  float64
	lastTime   time.Time
	mu         sync.Mutex
	refillRate float64
	lastSeen   atomic.Int64
}

func newRateLimiter(maxTokens float64, period time.Duration) *rateLimiter {
	rl := &rateLimiter{
		tokens:     maxTokens,
		maxTokens:  maxTokens,
		lastTime:   time.Now(),
		refillRate: maxTokens / period.Seconds(),
	}
	rl.lastSeen.Store(time.Now().UnixNano())
	return rl
}

func (rl *rateLimiter) allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(rl.lastTime).Seconds()
	rl.tokens = min(rl.maxTokens, rl.tokens+elapsed*rl.refillRate)
	rl.lastTime = now
	rl.lastSeen.Store(now.UnixNano())

	if rl.tokens >= 1 {
		rl.tokens--
		return true
	}
	return false
}

func main() {
	bind := flag.String("bind", "0.0.0.0", "Address for the web server to listen on (use 127.0.0.1 to restrict to localhost)")
	port := flag.Int("port", 8080, "Port for the web server")
	logPath := flag.String("log", "mysshd.log", "Path to the log file")
	workDir := flag.String("workDir", "./", "Directory for working files and database")
	logLevel := flag.String("level", "debug", "Log level (debug, info, warn, error)")
	webUser := flag.String("user", "admin", "Web admin username (optional)")
	webPass := flag.String("pass", "admin", "Web admin password (optional)")
	flag.Parse()

	// Initialize the myssh logger first
	myssh.InitLogger(*logPath, *logLevel)

	zap.L().Sugar().Infof("%s Starting web server on %s:%d", TAG, *bind, *port)

	StartWebServer(*bind, *port, *logPath, *workDir, *webUser, *webPass)

	wg.Wait()
}
