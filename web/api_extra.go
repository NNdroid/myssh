package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"myssh"

	"github.com/gin-gonic/gin"
)

func startNodeByID(workDir, nodeID string) error {
	gConfig, err := BuildGlobalConfig(nodeID)
	if err != nil {
		return fmt.Errorf("failed to build global config: %w", err)
	}
	resolveRuleFilePath(workDir, &gConfig.GeoSiteFilePath)
	resolveRuleFilePath(workDir, &gConfig.GeoIPFilePath)
	globalConfigJson, _ := json.Marshal(gConfig)

	proxy := myssh.NewSshTProxy()
	proxy.LoadGlobalConfig(string(globalConfigJson))

	proxyConfig, err := BuildProxyConfig(nodeID)
	if err != nil {
		return fmt.Errorf("failed to build proxy config: %w", err)
	}
	proxyConfigJson, _ := json.Marshal(proxyConfig)

	if code := proxy.Start(string(proxyConfigJson)); code != 0 {
		lastErr := proxy.GetLastError()
		if lastErr != "" {
			return fmt.Errorf("failed to start proxy (code=%d): %s", code, lastErr)
		}
		return fmt.Errorf("failed to start proxy (code=%d)", code)
	}
	return nil
}

func registerExtraAPIRoutes(apiV1 *gin.RouterGroup, logPath, workDir string) {
	// --- Fast Switch Node ---
	apiV1.POST("/switch", func(c *gin.Context) {
		proxyOpMu.Lock()
		defer proxyOpMu.Unlock()

		var req struct {
			NodeID string `json:"node_id"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.NodeID) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "node_id is required"})
			return
		}

		myssh.NewSshTProxy().Stop()
		proxyMu.Lock()
		proxyRunning = false
		proxyRunningNode = ""
		proxyMu.Unlock()

		if err := startNodeByID(workDir, req.NodeID); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		proxyMu.Lock()
		proxyRunning = true
		proxyRunningNode = req.NodeID
		proxyMu.Unlock()
		c.JSON(http.StatusOK, gin.H{"message": "Switched node", "node_id": req.NodeID})
	})

	// --- Duplicate Node ---
	apiV1.POST("/nodes/:id/duplicate", func(c *gin.Context) {
		orig, err := GetProfile(c.Param("id"))
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Node not found"})
			return
		}
		copyProf := *orig
		copyProf.ID = ""
		copyProf.Name = orig.Name + " (Copy)"
		copyProf.TotalTx = 0
		copyProf.TotalRx = 0
		id, err := AddProfile(copyProf)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to duplicate node: " + err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "Node duplicated", "id": id})
	})

	// --- Batch Latency Ping ---
	apiV1.POST("/nodes/ping", func(c *gin.Context) {
		var req struct {
			NodeIDs   []string `json:"node_ids"`
			TargetURL string   `json:"target_url"`
			TimeoutMs int      `json:"timeout_ms"`
			BatchID   string   `json:"batch_id"`
		}
		_ = c.ShouldBindJSON(&req)
		if req.TimeoutMs <= 0 {
			req.TimeoutMs = 8000
		}
		if strings.TrimSpace(req.TargetURL) == "" {
			req.TargetURL = "http://cp.cloudflare.com/generate_204"
		}
		if strings.TrimSpace(req.BatchID) == "" {
			req.BatchID = fmt.Sprintf("web-%d", time.Now().UnixNano())
		}

		profiles, err := GetProfiles()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		settings, err := GetSettings()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}

		wanted := make(map[string]struct{}, len(req.NodeIDs))
		for _, id := range req.NodeIDs {
			wanted[id] = struct{}{}
		}

		var pingReqs []myssh.PingRequest
		for i := range profiles {
			p := &profiles[i]
			if len(wanted) > 0 {
				if _, ok := wanted[p.ID]; !ok {
					continue
				}
			}
			cfg := p.buildProxyConfig(settings)
			pingReqs = append(pingReqs, myssh.PingRequest{Id: p.ID, Config: *cfg})
		}

		if len(pingReqs) == 0 {
			c.JSON(http.StatusOK, gin.H{"batch_id": req.BatchID, "results": []myssh.PingResult{}})
			return
		}

		encoded, _ := json.Marshal(pingReqs)
		raw := myssh.NewSshTProxy().PingNodesWithBatchId(string(encoded), req.TargetURL, req.TimeoutMs, req.BatchID)
		var results []myssh.PingResult
		_ = json.Unmarshal([]byte(raw), &results)
		c.JSON(http.StatusOK, gin.H{"batch_id": req.BatchID, "results": results})
	})

	apiV1.POST("/nodes/ping/cancel", func(c *gin.Context) {
		var req struct {
			BatchID string `json:"batch_id"`
		}
		_ = c.ShouldBindJSON(&req)
		if strings.TrimSpace(req.BatchID) != "" {
			myssh.NewSshTProxy().CancelPingBatch(req.BatchID)
		} else {
			myssh.NewSshTProxy().CancelPing()
		}
		c.JSON(http.StatusOK, gin.H{"message": "Ping canceled"})
	})

	// --- Node Speed Test ---
	apiV1.POST("/nodes/:id/speedtest", func(c *gin.Context) {
		var req struct {
			DownURL   string `json:"down_url"`
			UpURL     string `json:"up_url"`
			UpBytes   int64  `json:"up_bytes"`
			TimeoutMs int    `json:"timeout_ms"`
		}
		_ = c.ShouldBindJSON(&req)
		if strings.TrimSpace(req.DownURL) == "" {
			req.DownURL = "https://speed.cloudflare.com/__down?bytes=10000000"
		}
		if req.TimeoutMs <= 0 {
			req.TimeoutMs = 20000
		}

		cfgJSON, err := BuildProxyConfigJSON(c.Param("id"))
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Node not found: " + err.Error()})
			return
		}
		raw := myssh.NewSshTProxy().SpeedTest(cfgJSON, req.DownURL, req.UpURL, req.UpBytes, req.TimeoutMs)
		c.Data(http.StatusOK, "application/json; charset=utf-8", []byte(raw))
	})

	// --- SSH / TLS Fingerprint Probes ---
	apiV1.POST("/probe/ssh-fingerprint", func(c *gin.Context) {
		var req struct {
			SshAddr       string `json:"ssh_addr"`
			BindInterface string `json:"bind_interface"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.SshAddr) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "ssh_addr is required"})
			return
		}
		fp, err := myssh.GetSSHFingerprint(strings.TrimSpace(req.SshAddr), strings.TrimSpace(req.BindInterface))
		if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"fingerprint": fp})
	})

	apiV1.POST("/probe/cert-fingerprint", func(c *gin.Context) {
		var req struct {
			Target        string `json:"target"`
			UseQUIC       bool   `json:"use_quic"`
			ServerName    string `json:"server_name"`
			BindInterface string `json:"bind_interface"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Target) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target is required"})
			return
		}
		info, err := myssh.NewSshTProxy().FetchCertInfo(strings.TrimSpace(req.Target), req.UseQUIC, strings.TrimSpace(req.ServerName), strings.TrimSpace(req.BindInterface))
		if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
			return
		}
		fp := ""
		if info != nil && len(info.Raw) > 0 {
			sum := sha256.Sum256(info.Raw)
			parts := make([]string, len(sum))
			for i, b := range sum {
				parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
			}
			fp = strings.Join(parts, ":")
		}
		if fp == "" {
			if directFP, derr := myssh.GetTLSCertFingerprint(strings.TrimSpace(req.Target), strings.TrimSpace(req.ServerName), strings.TrimSpace(req.BindInterface)); derr == nil {
				fp = directFP
			}
		}
		c.JSON(http.StatusOK, gin.H{"fingerprint": fp, "info": info})
	})

	// --- TProxy Status & Rule Templates ---
	apiV1.GET("/tproxy/status", func(c *gin.Context) {
		c.JSON(http.StatusOK, myssh.GetTProxyStatus())
	})

	apiV1.POST("/tproxy/rules", func(c *gin.Context) {
		var req struct {
			TproxyAddr  string `json:"tproxy_addr"`
			TproxyMark  int    `json:"tproxy_mark"`
			TproxyTable int    `json:"tproxy_table"`
			TproxyMode  string `json:"tproxy_mode"`
		}
		_ = c.ShouldBindJSON(&req)
		if s, err := GetSettings(); err == nil {
			if strings.TrimSpace(req.TproxyAddr) == "" {
				req.TproxyAddr = s.TproxyAddr
			}
			if req.TproxyMark == 0 {
				req.TproxyMark = s.TproxyMark
			}
			if req.TproxyTable == 0 {
				req.TproxyTable = s.TproxyTable
			}
			if strings.TrimSpace(req.TproxyMode) == "" {
				req.TproxyMode = s.TproxyMode
			}
		}
		rules, err := myssh.BuildTProxyRules(myssh.ProxyConfig{
			TproxyAddr:  req.TproxyAddr,
			TproxyMark:  req.TproxyMark,
			TproxyTable: req.TproxyTable,
			TproxyMode:  req.TproxyMode,
		})
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, rules)
	})

	// --- Geo Rules Update & Tags ---
	apiV1.POST("/rules/update", func(c *gin.Context) {
		if err := myssh.DownloadRuleFiles(workDir); err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "Geo rules updated", "updated_at": time.Now().Format(time.RFC3339)})
	})

	apiV1.GET("/rules/tags", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"geosite": json.RawMessage(myssh.NewSshTProxy().GetGeoSiteTagsJSON()),
			"geoip":   json.RawMessage(myssh.NewSshTProxy().GetGeoIPTagsJSON()),
		})
	})

	// --- Connections & Diagnostics ---
	apiV1.GET("/connections", func(c *gin.Context) {
		raw := myssh.NewSshTProxy().GetActiveConnectionsJSON()
		if strings.TrimSpace(raw) == "" {
			raw = "[]"
		}
		c.Data(http.StatusOK, "application/json; charset=utf-8", []byte(raw))
	})

	apiV1.GET("/diagnostics", func(c *gin.Context) {
		proxy := myssh.NewSshTProxy()
		var ipv6State any
		_ = json.Unmarshal([]byte(proxy.GetIPv6EgressState()), &ipv6State)
		c.JSON(http.StatusOK, gin.H{
			"state":          proxy.GetState(),
			"running":        proxy.IsRunning(),
			"last_error":     proxy.GetLastError(),
			"dropped_events": proxy.GetDroppedEventCount(),
			"ipv6_egress":    ipv6State,
			"tproxy":         myssh.GetTProxyStatus(),
		})
	})

	// --- Log Download ---
	apiV1.GET("/log-download", func(c *gin.Context) {
		data, err := os.ReadFile(logPath)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read log file: " + err.Error()})
			return
		}
		c.Header("Content-Disposition", `attachment; filename="myssh.log"`)
		c.Data(http.StatusOK, "text/plain; charset=utf-8", data)
	})
}
