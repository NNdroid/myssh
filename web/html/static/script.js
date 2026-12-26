document.addEventListener('DOMContentLoaded', () => {
    // --- i18n Dictionary ---
    let translations = {};

    // 智能检测语言逻辑
    const detectLanguage = () => {
        const savedLang = localStorage.getItem('lang');
        if (savedLang) return savedLang;
        const browserLang = navigator.language || navigator.userLanguage;
        if (browserLang.toLowerCase().startsWith('zh')) return 'zh-CN';
        return 'en';
    };

    let currentLang = detectLanguage();
    if (!localStorage.getItem('lang')) {
        localStorage.setItem('lang', currentLang);
    }

    const i18n = {
        t: (key, ...args) => {
            let translation = translations[currentLang]?.[key] || translations['en']?.[key] || key;
            if (args.length > 0) {
                args.forEach((arg, index) => {
                    translation = translation.replace(`{${index}}`, arg);
                });
            }
            return translation;
        },
        setLang: (lang) => {
            currentLang = lang;
            localStorage.setItem('lang', lang);
            i18n.updateUI();
        },
        updateUI: () => {
            document.querySelectorAll('[data-i18n]').forEach(el => {
                const key = el.dataset.i18n;
                el.textContent = i18n.t(key);
            });
            document.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
                const key = el.dataset.i18nPlaceholder;
                el.placeholder = i18n.t(key);
            });
            render.status();
            render.nodes();
        }
    };

    // --- Theme Management (Auto / Light / Dark) ---
    const theme = {
        get: () => localStorage.getItem('theme') || 'auto',
        set: (mode) => {
            localStorage.setItem('theme', mode);
            theme.apply(mode);
        },
        apply: (mode) => {
            if (mode === 'light' || mode === 'dark') {
                document.documentElement.setAttribute('data-theme', mode);
            } else {
                // Auto mode: remove data-theme attribute so CSS @media (prefers-color-scheme) kicks in naturally
                document.documentElement.removeAttribute('data-theme');
            }
            const selector = el('theme-selector');
            if (selector && selector.value !== mode) {
                selector.value = mode;
            }
            if (typeof render !== 'undefined' && render.trafficChart) {
                requestAnimationFrame(() => render.trafficChart());
            }
        },
        init: () => {
            const saved = theme.get();
            theme.apply(saved);

            const selector = el('theme-selector');
            if (selector) {
                selector.value = saved;
                selector.addEventListener('change', (e) => theme.set(e.target.value));
            }

            // 监听系统深浅色偏好动态变化
            if (window.matchMedia) {
                window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
                    if (theme.get() === 'auto') {
                        theme.apply('auto');
                    }
                });
            }
        }
    };

    // --- Toast System ---
    const showToast = (message, type = 'info') => {
        const container = document.getElementById('toast-container');
        if (!container) return;
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        
        const textSpan = document.createElement('span');
        textSpan.textContent = message;
        toast.appendChild(textSpan);

        const closeBtn = document.createElement('span');
        closeBtn.className = 'toast-close';
        closeBtn.innerHTML = '&times;';
        closeBtn.onclick = () => {
            clearTimeout(timeoutId);
            toast.classList.add('fade-out');
            toast.addEventListener('transitionend', () => toast.remove());
        };
        toast.appendChild(closeBtn);

        container.appendChild(toast);
        requestAnimationFrame(() => {
            toast.style.opacity = '1';
        });
        
        const timeoutId = setTimeout(() => {
            if (toast.parentElement) {
                toast.classList.add('fade-out');
                toast.addEventListener('transitionend', () => toast.remove());
            }
        }, 5000);
    };

    // --- Global State & Elements ---
    let state = {
        nodes: [],
        settings: {},
        status: { running: false, running_node: "", engine_state: "idle", last_error: "", tproxy_running: false, tproxy_supported: false },
        logs: { content: '', pending: '', lastFetchFull: true, paused: false, search: '', filterLevel: 'all' },
        trafficHistory: [],
        pings: {},
        pingingBatchId: null,
        speedtests: {},
        tproxyRules: null,
        rulesEngine: 'nft',
        currentNodeId: null,
        selectedNodeId: null,
        controlsLocked: false,
        nodeFilter: '',
    };

    const TRAFFIC_HISTORY_MAX = 60;

    // 日志视图最多保留的字符数：超出后从最早的一整行开始丢弃，
    // 防止长时间运行后 DOM 无限增长拖垮渲染。
    const LOG_RENDER_MAX_CHARS = 256 * 1024;

    const el = (id) => document.getElementById(id);
    const setVis = (selector, isVisible) => {
        document.querySelectorAll(selector).forEach(element => {
            element.style.display = isVisible ? '' : 'none';
        });
    };

    // 智能字节格式化：自动在 B/KB/MB/GB/TB 间换算
    const formatBytesSmart = (bytes, perSec = false) => {
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let v = Math.abs(Number(bytes) || 0);
        let i = 0;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
        const num = i === 0 ? String(Math.round(v)) : v.toFixed(2);
        return `${num} ${units[i]}${perSec ? '/s' : ''}`;
    };

    // --- Control Locking ---
    const setControlsLocked = (locked) => {
        state.controlsLocked = locked;
        document.querySelectorAll('button:not([data-panel])').forEach(button => {
            button.disabled = locked;
        });
        const startBtn = el('start-btn');
        if (startBtn) {
            startBtn.textContent = locked ? i18n.t('btn_starting') : i18n.t('btn_start_proxy');
        }
    };

    // --- API Helper ---
    const getHeaders = (isFormData = false) => {
        const headers = {};
        const token = localStorage.getItem('jwt_token');
        if (token) headers['Authorization'] = `Bearer ${token}`;
        if (!isFormData) headers['Content-Type'] = 'application/json';
        return headers;
    };

    const handleAuthError = (res) => {
        if (res.status === 401) {
            localStorage.removeItem('jwt_token');
            const loginEl = el('login-overlay');
            loginEl.style.display = 'flex';
            loginEl.classList.add('active');
            el('main-ui').style.display = 'none';
            throw new Error('Unauthorized');
        }
        return res;
    };

    const api = {
        get: (endpoint) => fetch(`/api/v1${endpoint}`, { headers: getHeaders() }).then(handleAuthError).then(res => res.json()).catch(e => { console.error(e); return {}; }),
        post: (endpoint, body) => fetch(`/api/v1${endpoint}`, { method: 'POST', headers: getHeaders(), body: JSON.stringify(body) }).then(handleAuthError).then(res => res.json()).catch(e => { console.error(e); return { error: e.message }; }),
        put: (endpoint, body) => fetch(`/api/v1${endpoint}`, { method: 'PUT', headers: getHeaders(), body: JSON.stringify(body) }).then(handleAuthError).then(res => res.json()).catch(e => { console.error(e); return { error: e.message }; }),
        delete: (endpoint) => fetch(`/api/v1${endpoint}`, { method: 'DELETE', headers: getHeaders() }).then(handleAuthError).then(res => res.json()).catch(e => { console.error(e); return { error: e.message }; }),
    };

    // --- 日志渲染：按行着色 + 增量追加 ---
    // 只把新增的行接进 DOM，而不是每 2 秒重序列化整个缓冲区（最多 256KB）。
    // 同时按日志级别着色（错误红 / 告警黄 / 调试暗绿），一眼扫出问题。
    let logPrevLevel = 'info';
    const LOG_LEVELS = new Set(['debug', 'info', 'warn', 'error', 'dpanic', 'panic', 'fatal']);

    // 识别一行日志的级别。标准 zap console 格式是 tab 分隔：时间 \t 级别 \t caller \t 消息。
    const logLevelOf = (line) => {
        const fields = line.split('\t');
        if (fields.length >= 2) {
            const lv = fields[1].trim().toLowerCase();
            if (LOG_LEVELS.has(lv)) { logPrevLevel = lv; return lv; }
        }
        if (line[0] === '{') { // JSON 格式（防御性）
            const m = line.match(/"level":"(\w+)"/);
            if (m && LOG_LEVELS.has(m[1])) { logPrevLevel = m[1]; return logPrevLevel; }
        }
        const bm = line.match(/\[(DEBUG|INFO|WARN|WARNING|ERROR)\]/); // 某些 SDK 用 [ERROR]/[WARN]
        if (bm) {
            logPrevLevel = bm[1].toLowerCase() === 'warning' ? 'warn' : bm[1].toLowerCase();
            return logPrevLevel;
        }
        return logPrevLevel; // 续行（如多行堆栈）继承上一行颜色
    };

    const applyLogFilterToLine = (div) => {
        const search = (state.logs.search || '').trim().toLowerCase();
        const levelFilter = state.logs.filterLevel || 'all';
        const lineLevel = (div.dataset.level || 'info').toLowerCase();
        const matchLevel = levelFilter === 'all' || lineLevel === levelFilter || (levelFilter === 'warn' && lineLevel === 'warning') || (levelFilter === 'error' && (lineLevel === 'fatal' || lineLevel === 'panic' || lineLevel === 'dpanic'));
        const matchText = !search || div.textContent.toLowerCase().includes(search);
        div.classList.toggle('log-hidden', !(matchLevel && matchText));
    };

    const applyLogFiltersAll = () => {
        const logPre = el('logs');
        if (!logPre) return;
        for (const div of logPre.children) applyLogFilterToLine(div);
    };

    const makeLogLine = (text) => {
        const div = document.createElement('div');
        const lv = logLevelOf(text);
        div.className = 'log-line log-' + lv;
        div.dataset.level = lv;
        div.textContent = text;
        applyLogFilterToLine(div);
        return div;
    };

    // 把增量文本接入终端：先接到上一行"未完成行"的尾部，再按 \n 切分成完整行。
    // 末尾始终保留一个（可能为空的）当前行槽位：空槽位高度为 0 不可见，但保证
    // 下一段增量续写到新行，而不是误拼到上一完整行上。
    const appendLogDelta = (logPre, text) => {
        let combined = text;
        const last = logPre.lastElementChild;
        if (last) {
            combined = last.textContent + text;
            last.remove();
        }
        const segs = combined.split('\n');
        const tail = segs.pop();
        const frag = document.createDocumentFragment();
        for (const line of segs) frag.appendChild(makeLogLine(line));
        frag.appendChild(makeLogLine(tail));
        logPre.appendChild(frag);
    };

    // --- Render Functions ---
    const render = {
        status: () => {
            const ind = el('status-indicator');
            const txt = el('status-text');
            const nodeTxt = el('status-node');
            const stateBadge = el('status-state-badge');
            const tpBadge = el('status-tproxy-badge');
            const errTxt = el('status-error');
            const startBtn = el('start-btn');
            const stopBtn = el('stop-btn');

            if (stateBadge) {
                const st = state.status.engine_state || (state.status.running ? 'connected' : 'idle');
                stateBadge.textContent = st;
                stateBadge.className = 'badge ' + (st === 'connected' ? 'ok' : st === 'error' ? 'err' : st === 'connecting' ? 'warn' : '');
            }
            if (tpBadge) {
                if (state.status.tproxy_running) {
                    tpBadge.classList.remove('btn-hidden');
                    tpBadge.className = 'badge running';
                    tpBadge.textContent = 'TProxy ON';
                } else if (state.status.tproxy_supported) {
                    tpBadge.classList.remove('btn-hidden');
                    tpBadge.className = 'badge';
                    tpBadge.textContent = 'TProxy OFF';
                } else {
                    tpBadge.classList.add('btn-hidden');
                }
            }
            if (errTxt) {
                if (state.status.last_error) {
                    errTxt.textContent = state.status.last_error;
                    errTxt.classList.remove('btn-hidden');
                } else {
                    errTxt.textContent = '';
                    errTxt.classList.add('btn-hidden');
                }
            }

            if (state.status.running) {
                ind?.classList.add('connected');
                if (txt) txt.textContent = i18n.t('status_connected');
                const runningNode = state.nodes.find(n => n.id === state.status.running_node);
                if (nodeTxt) nodeTxt.textContent = runningNode ? `${i18n.t('status_node_prefix')}: ${runningNode.name}` : '-';
                if (startBtn) startBtn.style.display = 'none';
                if (stopBtn) stopBtn.style.display = 'inline-flex';
            } else {
                ind?.classList.remove('connected');
                if (txt) txt.textContent = i18n.t('status_disconnected');
                if (nodeTxt) nodeTxt.textContent = '-';
                if (startBtn) startBtn.style.display = 'inline-flex';
                if (stopBtn) stopBtn.style.display = 'none';
            }
        },
        trafficChart: () => {
            const canvas = el('traffic-chart');
            if (!canvas) return;
            const rect = canvas.parentElement.getBoundingClientRect();
            if (rect.width === 0 || rect.height === 0) return;
            const dpr = window.devicePixelRatio || 1;
            canvas.width = Math.round(rect.width * dpr);
            canvas.height = Math.round(rect.height * dpr);
            const ctx = canvas.getContext('2d');
            ctx.scale(dpr, dpr);
            const w = rect.width;
            const h = rect.height;
            const padL = 58, padR = 10, padT = 10, padB = 22;
            const plotW = Math.max(10, w - padL - padR);
            const plotH = Math.max(10, h - padT - padB);

            const cs = getComputedStyle(document.documentElement);
            const gridColor = cs.getPropertyValue('--chart-grid').trim() || 'rgba(148,163,184,0.15)';
            const textColor = cs.getPropertyValue('--text-muted').trim() || '#94a3b8';
            const txColor = cs.getPropertyValue('--chart-tx').trim() || '#3b82f6';
            const rxColor = cs.getPropertyValue('--chart-rx').trim() || '#10b981';

            ctx.clearRect(0, 0, w, h);
            const data = state.trafficHistory;
            let maxVal = 1024;
            for (const p of data) {
                if (p.tx > maxVal) maxVal = p.tx;
                if (p.rx > maxVal) maxVal = p.rx;
            }
            maxVal *= 1.15;

            ctx.strokeStyle = gridColor;
            ctx.lineWidth = 1;
            ctx.fillStyle = textColor;
            ctx.font = '10px ui-monospace, Menlo, monospace';
            ctx.textAlign = 'right';
            ctx.textBaseline = 'middle';
            for (let i = 0; i <= 3; i++) {
                const y = padT + (plotH * i) / 3;
                ctx.beginPath();
                ctx.moveTo(padL, y);
                ctx.lineTo(w - padR, y);
                ctx.stroke();
                const val = maxVal * (1 - i / 3);
                ctx.fillText(formatBytesSmart(val, true), padL - 6, y);
            }

            const drawSeries = (key, color) => {
                if (data.length < 2) return;
                ctx.beginPath();
                data.forEach((pt, idx) => {
                    const x = padL + (plotW * idx) / (TRAFFIC_HISTORY_MAX - 1);
                    const y = padT + plotH - (Math.max(0, pt[key]) / maxVal) * plotH;
                    if (idx === 0) ctx.moveTo(x, y);
                    else ctx.lineTo(x, y);
                });
                ctx.strokeStyle = color;
                ctx.lineWidth = 2;
                ctx.lineJoin = 'round';
                ctx.stroke();

                const lastX = padL + (plotW * (data.length - 1)) / (TRAFFIC_HISTORY_MAX - 1);
                ctx.lineTo(lastX, padT + plotH);
                ctx.lineTo(padL, padT + plotH);
                ctx.closePath();
                ctx.globalAlpha = 0.14;
                ctx.fillStyle = color;
                ctx.fill();
                ctx.globalAlpha = 1;
            };
            drawSeries('rx', rxColor);
            drawSeries('tx', txColor);
        },
        tproxyRules: () => {
            const r = state.tproxyRules;
            const setupEl = el('tproxy-rules-setup');
            const cleanEl = el('tproxy-rules-cleanup');
            const noteEl = el('tproxy-rules-note');
            if (!setupEl || !cleanEl) return;
            if (!r) {
                setupEl.textContent = '-';
                cleanEl.textContent = '-';
                if (noteEl) noteEl.textContent = '';
                return;
            }
            if (noteEl) noteEl.textContent = r.routingNote || '';
            if (state.rulesEngine === 'ipt') {
                setupEl.textContent = r.iptSetup || '';
                cleanEl.textContent = r.iptCleanup || '';
            } else {
                setupEl.textContent = r.nftSetup || '';
                cleanEl.textContent = r.nftCleanup || '';
            }
        },
        nodes: () => {
            const list = el('node-list');
            if (!list) return;
            list.innerHTML = '';

            // 过滤 + 排序：命中过滤关键字的留下；运行中的节点置顶，其余按名称排序。
            const kw = (state.nodeFilter || '').trim().toLowerCase();
            const nodes = state.nodes
                .filter(n => !kw ||
                    (n.name || '').toLowerCase().includes(kw) ||
                    (n.sshAddr || '').toLowerCase().includes(kw) ||
                    (n.tunnelType || '').toLowerCase().includes(kw))
                .slice()
                .sort((a, b) => {
                    const ra = state.status.running && state.status.running_node === a.id ? 1 : 0;
                    const rb = state.status.running && state.status.running_node === b.id ? 1 : 0;
                    if (ra !== rb) return rb - ra;
                    return (a.name || '').localeCompare(b.name || '');
                });

            if (nodes.length === 0) {
                const emptyDiv = document.createElement('div');
                emptyDiv.style.gridColumn = '1/-1';
                emptyDiv.style.textAlign = 'center';
                emptyDiv.style.padding = '40px 0';
                emptyDiv.style.color = 'var(--text-muted)';
                emptyDiv.textContent = kw ? i18n.t('text_no_match') : i18n.t('text_no_nodes');
                list.appendChild(emptyDiv);
                return;
            }

            nodes.forEach(node => {
                const isRunning = state.status.running && state.status.running_node === node.id;
                const isSelected = state.selectedNodeId === node.id;

                const nodeCard = document.createElement('div');
                nodeCard.className = `card node-item ${isRunning ? 'running' : ''} ${isSelected ? 'selected' : ''}`;
                nodeCard.dataset.id = node.id;

                const nodeHeader = document.createElement('div');
                nodeHeader.className = 'node-header';

                const nodeTitle = document.createElement('h3');
                nodeTitle.className = 'node-title';
                nodeTitle.textContent = node.name;

                const badgesWrapper = document.createElement('div');
                badgesWrapper.className = 'node-badges';

                if (isRunning) {
                    const runBadge = document.createElement('span');
                    runBadge.className = 'badge running';
                    runBadge.textContent = i18n.t('badge_running') || 'Running';
                    badgesWrapper.appendChild(runBadge);
                }

                const ping = state.pings[node.id];
                if (ping) {
                    const pBadge = document.createElement('span');
                    if (ping.ok) {
                        const ms = ping.latencyMs;
                        pBadge.className = 'badge ' + (ms < 150 ? 'ok' : ms < 400 ? 'warn' : 'err');
                        pBadge.textContent = `${ms} ms`;
                        pBadge.title = ping.reusedSession ? 'Reused session' : `Handshake ${ping.handshakeMs} ms + HTTP ${ping.httpMs} ms`;
                    } else {
                        pBadge.className = 'badge err';
                        pBadge.textContent = ping.errorType || 'ERR';
                        pBadge.title = ping.error || 'Ping failed';
                    }
                    badgesWrapper.appendChild(pBadge);
                }

                if (node.ecmpRaceCount >= 2 && ['raw', 'http', 'websocket', 'h2', 'grpc', 'xhttp'].includes(node.tunnelType || 'raw')) {
                    const ecmpBadge = document.createElement('span');
                    ecmpBadge.className = 'badge accent';
                    ecmpBadge.textContent = `ECMP×${node.ecmpRaceCount}`;
                    badgesWrapper.appendChild(ecmpBadge);
                }

                const typeBadge = document.createElement('span');
                typeBadge.className = 'badge';
                typeBadge.textContent = (node.tunnelType || 'RAW').toUpperCase();
                badgesWrapper.appendChild(typeBadge);

                nodeHeader.appendChild(nodeTitle);
                nodeHeader.appendChild(badgesWrapper);

                const infoAddr = document.createElement('div');
                infoAddr.className = 'node-info-row';
                const addrLabel = document.createElement('span');
                addrLabel.textContent = i18n.t('label_ssh_addr');
                const addrVal = document.createElement('span');
                addrVal.textContent = node.sshAddr;
                infoAddr.appendChild(addrLabel);
                infoAddr.appendChild(addrVal);

                const infoUser = document.createElement('div');
                infoUser.className = 'node-info-row';
                const userLabel = document.createElement('span');
                userLabel.textContent = i18n.t('label_ssh_user');
                const userVal = document.createElement('span');
                userVal.textContent = node.user;
                infoUser.appendChild(userLabel);
                infoUser.appendChild(userVal);

                const infoTraffic = document.createElement('div');
                infoTraffic.className = 'node-info-row';
                const trafLabel = document.createElement('span');
                trafLabel.textContent = `${i18n.t('stat.total_tx')} / ${i18n.t('stat.total_rx')}`;
                const trafVal = document.createElement('span');
                trafVal.textContent = `↑${formatBytesSmart(node.totalTx || 0)} ↓${formatBytesSmart(node.totalRx || 0)}`;
                infoTraffic.appendChild(trafLabel);
                infoTraffic.appendChild(trafVal);

                const stRes = state.speedtests[node.id];
                if (stRes) {
                    const infoSpeed = document.createElement('div');
                    infoSpeed.className = 'node-info-row';
                    const spLabel = document.createElement('span');
                    spLabel.textContent = i18n.t('label_speedtest') || 'Speedtest';
                    const spVal = document.createElement('span');
                    spVal.textContent = stRes.error ? `ERR: ${stRes.error}` : `↓${Number(stRes.downMbps || 0).toFixed(1)} Mbps${stRes.upMbps ? ` ↑${Number(stRes.upMbps).toFixed(1)} Mbps` : ''}`;
                    infoSpeed.appendChild(spLabel);
                    infoSpeed.appendChild(spVal);
                    nodeCard.appendChild(infoSpeed);
                }

                const actions = document.createElement('div');
                actions.className = 'node-actions';

                if (!isRunning) {
                    const startBtn = document.createElement('button');
                    startBtn.className = 'btn btn-sm accent';
                    startBtn.dataset.action = state.status.running ? 'switch' : 'start';
                    startBtn.dataset.id = node.id;
                    startBtn.textContent = state.status.running ? (i18n.t('btn_switch') || 'Switch') : (i18n.t('btn_start') || 'Start');
                    actions.appendChild(startBtn);
                }

                const pingBtn = document.createElement('button');
                pingBtn.className = 'btn btn-sm';
                pingBtn.dataset.action = 'ping';
                pingBtn.dataset.id = node.id;
                pingBtn.textContent = i18n.t('btn_ping') || 'Ping';

                const speedBtn = document.createElement('button');
                speedBtn.className = 'btn btn-sm';
                speedBtn.dataset.action = 'speedtest';
                speedBtn.dataset.id = node.id;
                speedBtn.textContent = i18n.t('btn_speed') || 'Speed';

                const dupBtn = document.createElement('button');
                dupBtn.className = 'btn btn-sm';
                dupBtn.dataset.action = 'duplicate';
                dupBtn.dataset.id = node.id;
                dupBtn.textContent = i18n.t('btn_copy') || 'Copy';

                const editBtn = document.createElement('button');
                editBtn.className = 'btn btn-sm';
                editBtn.dataset.action = 'edit';
                editBtn.dataset.id = node.id;
                editBtn.textContent = i18n.t('title_edit_node');

                const delBtn = document.createElement('button');
                delBtn.className = 'btn btn-sm danger';
                delBtn.dataset.action = 'delete';
                delBtn.dataset.id = node.id;
                delBtn.textContent = i18n.t('btn_delete');

                actions.appendChild(pingBtn);
                actions.appendChild(speedBtn);
                actions.appendChild(dupBtn);
                actions.appendChild(editBtn);
                actions.appendChild(delBtn);

                nodeCard.appendChild(nodeHeader);
                nodeCard.appendChild(infoAddr);
                nodeCard.appendChild(infoUser);
                nodeCard.appendChild(infoTraffic);
                nodeCard.appendChild(actions);

                list.appendChild(nodeCard);
            });
        },
        settings: () => {
            const form = el('settings-form');
            if (form) {
                for (const key in state.settings) {
                    const input = form.elements[key];
                    if (input) {
                        if (Array.isArray(state.settings[key])) {
                            input.value = state.settings[key].join(', ');
                        } else if (input.type === 'checkbox') {
                            input.checked = !!state.settings[key];
                        } else {
                            input.value = state.settings[key] ?? '';
                        }
                    }
                }
            }
            const tpForm = el('tproxy-form');
            if (tpForm) {
                for (const key of ['tproxy_enabled', 'tproxy_addr', 'tproxy_mark', 'tproxy_table', 'tproxy_mode']) {
                    const input = tpForm.elements[key];
                    if (!input) continue;
                    if (input.type === 'checkbox') input.checked = !!state.settings[key];
                    else if (state.settings[key] !== undefined && state.settings[key] !== '') input.value = state.settings[key];
                }
            }
        },
        logs: (isIncremental = false) => {
            const logPre = el('logs');
            if (!logPre) return;
            const delta = state.logs.pending;
            state.logs.pending = '';
            if (isIncremental) {
                state.logs.content += delta;
            } else {
                state.logs.content = delta;
                logPre.textContent = '';
                logPrevLevel = 'info';
            }
            if (delta) appendLogDelta(logPre, delta);
            // 超出上限后从最早的一整行开始丢弃，防止长时间运行后 DOM 无限增长拖垮渲染。
            while (state.logs.content.length > LOG_RENDER_MAX_CHARS) {
                const nl = state.logs.content.indexOf('\n');
                if (nl < 0) {
                    state.logs.content = '';
                    logPre.textContent = '';
                    break;
                }
                state.logs.content = state.logs.content.slice(nl + 1);
                if (logPre.firstElementChild) logPre.firstElementChild.remove();
            }
            // 仅当未暂停且用户停留在底部附近时自动滚动
            if (!state.logs.paused) {
                const nearBottom = logPre.scrollHeight - logPre.scrollTop - logPre.clientHeight < 48;
                if (nearBottom) {
                    logPre.scrollTop = logPre.scrollHeight;
                }
            }
        }
    };

    // --- Modal Management ---
    const modal = {
        open: (node = null) => {
            const form = el('node-form');
            form.reset();
            state.currentNodeId = node ? node.id : null;
            el('modal-title').textContent = node ? i18n.t('title_edit_node') : i18n.t('title_add_node');

            if (node) {
                for (const key in node) {
                    const input = form.elements[key];
                    if (input) {
                        if (input.type === 'checkbox') input.checked = !!node[key];
                        else input.value = node[key] ?? '';
                    }
                }
                // TLS 开关：显式字段优先；新增节点默认开启
                const tlsToggle = el('tunnelTLSEnabled');
                if (tlsToggle) {
                    if (node.tunnelTLSEnabled != null) tlsToggle.checked = !!node.tunnelTLSEnabled;
                    else tlsToggle.checked = true;
                }
            }
            modal.updateVisibility();
            const nodeModal = el('node-modal');
            nodeModal.style.display = 'flex';
            nodeModal.classList.add('active');
        },
        close: () => {
            const nodeModal = el('node-modal');
            nodeModal.classList.remove('active');
            setTimeout(() => { nodeModal.style.display = 'none'; }, 250);
        },
        updateVisibility: () => {
            const authType = el('authType').value;
            setVis('[data-auth="password"]', authType === 'password');
            setVis('[data-auth="key"]', authType === 'key');

            const tunnelType = el('tunnelType').value;
            const isHttp = tunnelType === 'http';
            const isBase = tunnelType === 'base';
            const isDns = tunnelType === 'dns_custom' || tunnelType === 'dns' || tunnelType === 'vaydns';
            const isKcp = tunnelType === 'kcp';
            const isUdpCustom = tunnelType === 'udp_custom';
            const isIcmpCustom = tunnelType === 'icmp_custom';
            const isXhttp = tunnelType === 'xhttp';
            const isGrpc = tunnelType === 'grpc';
            const isRaw = tunnelType === 'raw';
            const isH2SDK = ['h2', 'grpc', 'h3', 'webtransport', 'masque'].includes(tunnelType);
            const isWebsocket = tunnelType === 'websocket';
            // 合并型隧道（raw/websocket/h2/grpc/xhttp）的 TLS 由开关决定；
            // 其余类型要么固定 TLS（h3/masque/webtransport/quic），要么无 TLS。
            const tlsCapable = isRaw || isWebsocket || tunnelType === 'h2' || isGrpc || isXhttp;
            const tlsOn = tlsCapable && el('tunnelTLSEnabled')?.checked;
            const isWss = isWebsocket; // websocket 家族的代理认证都是 user/pass 形态
            const isCustomPathSupported = ['websocket', 'h2', 'grpc', 'h3', 'webtransport', 'masque', 'xhttp', 'ws', 'wss'].includes(tunnelType);

            setVis('[data-visibility-key="proxyAddr"]', !isBase && !isDns);
            setVis('[data-visibility-key="tunnelTLS"]', tlsCapable);
            setVis('[data-visibility-key="kcpFields"]', isKcp);
            setVis('[data-visibility-key="udpCustomFields"]', isUdpCustom);
            setVis('[data-visibility-key="icmpCustomFields"]', isIcmpCustom);
            setVis('[data-visibility-key="dnsTunnelFields"]', isDns);
            setVis('[data-visibility-key="xhttpSDKFields"]', isXhttp);
            setVis('[data-visibility-key="h2SDKFields"]', isH2SDK);
            setVis('[data-visibility-key="masqueFields"]', tunnelType === 'masque');
            setVis('[data-visibility-key="customHost"]', !isBase && !isDns && !isKcp && !isUdpCustom && !isIcmpCustom && !isRaw && tunnelType !== 'quic');
            setVis('[data-visibility-key="serverName"]', ['h3', 'masque', 'webtransport', 'quic'].includes(tunnelType) || tlsOn);
            setVis('[data-visibility-key="httpPayload"]', isHttp);

            const showCustomPath = isCustomPathSupported;
            setVis('[data-visibility-key="customPath"]', showCustomPath);

            const proxyAuth = el('proxyAuthRequired').checked;
            const supportsProxyAuth = ['raw', 'websocket', 'h2', 'grpc', 'h3', 'wt', 'masque', 'xhttp', 'http'].includes(tunnelType);
            setVis('[data-visibility-key="proxyAuthToken"]', proxyAuth && supportsProxyAuth && !isWss && !isHttp);
            setVis('[data-visibility-key="proxyAuthUserPass"]', proxyAuth && supportsProxyAuth && (isWss || isHttp));

            setVis('[data-visibility-key="dnsOverrideFields"]', el('dnsOverride').checked);
            setVis('[data-visibility-key="routingOverrideFields"]', el('routingOverride').checked);

            setVis('[data-visibility-key="serverFingerprint"]', el('verifyFingerprint').checked);

            const supportsCertFingerprint = ['quic', 'h3', 'webtransport', 'masque'].includes(tunnelType) || tlsOn;
            setVis('[data-visibility-key="verifyCertFingerprint"]', supportsCertFingerprint);
            setVis('[data-visibility-key="serverCertFingerprint"]', supportsCertFingerprint && el('verifyCertFingerprint').checked);

            setVis('[data-visibility-key="alpn"]', isXhttp);
            setVis('[data-visibility-key="ecmpRaceCount"]', tlsCapable || isHttp);
        }
    };

    // --- iOS Confirm Helper ---
    const asyncConfirm = (message) => {
        return new Promise((resolve) => {
            const overlay = el('ios-confirm-overlay');
            const msgEl = el('ios-confirm-message');
            const cancelBtn = el('ios-confirm-cancel');
            const okBtn = el('ios-confirm-ok');

            if (!overlay || !msgEl) {
                resolve(confirm(message));
                return;
            }

            msgEl.textContent = message;
            overlay.classList.add('active');

            const cleanup = (result) => {
                overlay.classList.remove('active');
                cancelBtn.removeEventListener('click', onCancel);
                okBtn.removeEventListener('click', onOk);
                resolve(result);
            };

            const onCancel = () => cleanup(false);
            const onOk = () => cleanup(true);

            cancelBtn.addEventListener('click', onCancel);
            okBtn.addEventListener('click', onOk);
        });
    };

    // --- Event Handlers ---
    const handlers = {
        loginSubmit: async (e) => {
            e.preventDefault();
            const res = await fetch('/api/v1/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: el('login-user').value, password: el('login-pass').value })
            });
            if (res.ok) {
                const data = await res.json().catch(() => ({}));
                if (!data.token) {
                    showToast(i18n.t('alert_login_failed'), 'error');
                    return;
                }
                localStorage.setItem('jwt_token', data.token);
                await actions.start();
                const loginEl = el('login-overlay');
                loginEl.style.display = 'none';
                loginEl.classList.remove('active');
                el('main-ui').style.display = 'block';
                showToast(i18n.t('alert_login_success'), 'success');
            } else {
                showToast(i18n.t('alert_login_failed'), 'error');
            }
        },
        navigate: (e) => {
            const tab = e.target.closest('.nav-tab');
            if (tab) {
                document.querySelectorAll('.panel-section, .nav-tab').forEach(item => item.classList.remove('active'));
                const targetPanel = el(tab.dataset.panel + '-panel');
                if (targetPanel) targetPanel.classList.add('active');
                tab.classList.add('active');
                if (tab.dataset.panel === 'dashboard') {
                    requestAnimationFrame(() => render.trafficChart());
                } else if (tab.dataset.panel === 'tproxy') {
                    actions.fetchDiagnostics().catch(() => {});
                    actions.fetchTProxyRules().catch(() => {});
                }
                // 记住停留的面板，刷新/重开后回到原位
                try { localStorage.setItem('active_tab', tab.dataset.panel); } catch (_) {}
            }
        },
        saveSettings: async (e) => {
            e.preventDefault();
            const form = el('settings-form');
            const formData = new FormData(form);
            const newSettings = { ...state.settings };
            for (const [key, value] of formData.entries()) {
                newSettings[key] = (key === 'direct_site_tags' || key === 'direct_ip_tags') ? value.split(',').map(s => s.trim()).filter(Boolean) : value;
            }
            const res = await api.post('/settings', newSettings);
            if (res.message) {
                showToast(i18n.t('alert_settings_saved'), 'success');
                state.settings = newSettings;
            } else {
                showToast(`${i18n.t('alert_save_failed')}: ${res.error}`, 'error');
            }
        },
        saveTProxySettings: async (e) => {
            e.preventDefault();
            const form = el('tproxy-form');
            if (!form) return;
            const newSettings = {
                ...state.settings,
                tproxy_enabled: !!form.elements['tproxy_enabled'].checked,
                tproxy_addr: (form.elements['tproxy_addr'].value || '').trim(),
                tproxy_mode: form.elements['tproxy_mode'].value || 'all',
                tproxy_mark: Number.parseInt(form.elements['tproxy_mark'].value || '255', 10) || 0,
                tproxy_table: Number.parseInt(form.elements['tproxy_table'].value || '100', 10) || 0,
            };
            const res = await api.post('/settings', newSettings);
            if (res.message) {
                showToast(i18n.t('alert_settings_saved'), 'success');
                state.settings = newSettings;
                await actions.fetchTProxyRules();
                await actions.fetchDiagnostics();
            } else {
                showToast(`${i18n.t('alert_save_failed')}: ${res.error}`, 'error');
            }
        },
        nodeListClick: async (e) => {
            if (state.controlsLocked) return;
            const button = e.target.closest('button');
            if (!button) {
                const nodeItem = e.target.closest('.node-item');
                if (nodeItem) {
                    state.selectedNodeId = nodeItem.dataset.id;
                    document.querySelectorAll('.node-item').forEach(item => item.classList.remove('selected'));
                    nodeItem.classList.add('selected');
                }
                return;
            }
            const { action, id } = button.dataset;
            if (action === 'start') {
                state.selectedNodeId = id;
                document.querySelectorAll('.node-item').forEach(item => item.classList.remove('selected'));
                e.target.closest('.node-item')?.classList.add('selected');
                await handlers.startProxy();
            } else if (action === 'switch') {
                setControlsLocked(true);
                showToast(i18n.t('alert_switching') || 'Switching node…', 'info');
                const res = await api.post('/switch', { node_id: id });
                if (res.message) {
                    state.selectedNodeId = id;
                    showToast(i18n.t('status_connected'), 'success');
                    await actions.fetchStatus();
                    render.nodes();
                } else {
                    showToast(`${i18n.t('alert_start_failed')}: ${res.error}`, 'error');
                }
                setControlsLocked(false);
            } else if (action === 'ping') {
                button.disabled = true;
                const res = await api.post('/nodes/ping', { node_ids: [id], timeout_ms: 8000 });
                button.disabled = false;
                if (Array.isArray(res.results)) {
                    res.results.forEach(r => { state.pings[r.id] = r; });
                    render.nodes();
                } else if (res.error) {
                    showToast(res.error, 'error');
                }
            } else if (action === 'speedtest') {
                button.disabled = true;
                button.textContent = '…';
                showToast(i18n.t('alert_speedtest_started') || 'Speedtest running…', 'info');
                const res = await api.post(`/nodes/${id}/speedtest`, { timeout_ms: 20000 });
                state.speedtests[id] = res || { error: 'empty' };
                button.disabled = false;
                render.nodes();
                if (res && res.error) showToast(`Speedtest failed: ${res.error}`, 'error');
                else showToast(`Speedtest: ↓${Number(res.downMbps || 0).toFixed(1)} Mbps`, 'success');
            } else if (action === 'duplicate') {
                const res = await api.post(`/nodes/${id}/duplicate`, {});
                if (res.message) {
                    showToast(i18n.t('alert_duplicated') || 'Node duplicated', 'success');
                    await actions.fetchNodes();
                } else {
                    showToast(res.error || 'Duplicate failed', 'error');
                }
            } else if (action === 'edit') {
                modal.open(state.nodes.find(n => n.id === id));
            } else if (action === 'delete') {
                if (await asyncConfirm(i18n.t('alert_confirm_delete'))) {
                    const res = await api.delete(`/nodes/${id}`);
                    if (res.message) {
                        showToast(i18n.t('alert_delete_success'), 'success');
                        if (state.selectedNodeId === id) {
                            state.selectedNodeId = null;
                        }
                        await actions.fetchNodes();
                    } else {
                        showToast(`${i18n.t('alert_delete_failed')}: ${res.error}`, 'error');
                    }
                }
            }
        },
        saveNode: async (e) => {
            e.preventDefault();
            const form = el('node-form');
            const formData = new FormData(form);
            const nodeData = Object.fromEntries(formData.entries());
            form.querySelectorAll('input[type="checkbox"]').forEach(cb => nodeData[cb.name] = cb.checked);
            // 表单不含以下字段，但 PUT /nodes 是全字段覆盖更新：编辑保存时必须从
            // 内存中的节点数据带回原值，否则会被静默清零（disableStatusCheck 置
            // false、KCP FEC 分片归 0）。新建节点无原值，维持缺省行为。
            for (const key of ['disableStatusCheck', 'kcpDataShards', 'kcpParityShards']) {
                if (!(key in nodeData) && state.currentNodeId) {
                    const existing = state.nodes.find(n => n.id === state.currentNodeId);
                    if (existing && existing[key] !== undefined) nodeData[key] = existing[key];
                }
            }
            for (const key of ['tcpBufferKB', 'udpMaxSessions', 'udpIdleTimeoutSec', 'ecmpRaceCount', 'udpCustomPaths', 'udpCustomSockets', 'udpCustomSendWindow', 'udpCustomMaxPkt', 'paddingMinBytes', 'xhttpChunkSizeKB', 'xhttpWindowSizeMB', 'xhttpMaxConns', 'xhttpMaxConcurrentPollRequests', 'heartbeatIntervalMs', 'icmpCustomMaxPayload', 'icmpCustomPaceMS', 'kcpDataShards', 'kcpParityShards', 'kcpSndWnd', 'kcpRcvWnd', 'kcpMtu', 'kcpSmuxVer', 'kcpKeepAlive']) {
                nodeData[key] = Number.parseInt(nodeData[key] || '0', 10) || 0;
            }
            
            // Validation
            const validateAddr = (addr, missingKey, allowRange) => {
                if (!addr) {
                    showToast(i18n.t(missingKey), 'error');
                    return false;
                }
                const portRangePattern = "(\\d+(?:-\\d+)?(?:,\\d+(?:-\\d+)?)*)";
                const singlePortPattern = "(\\d+)";
                const portPattern = allowRange ? portRangePattern : singlePortPattern;
                const regex = new RegExp("^(.+):" + portPattern + "$");
                if (!regex.test(addr)) {
                    showToast(allowRange ? i18n.t('error_invalid_address') : i18n.t('error_invalid_address_single_port'), 'error');
                    return false;
                }
                return true;
            };

            if (!validateAddr(nodeData.sshAddr, 'error_ssh_addr_required', false)) return;
            if (nodeData.tunnelType === 'icmp_custom') {
                // ICMP 无端口概念：目标只是对端主机。
                if (!nodeData.proxyAddr) {
                    showToast(i18n.t('error_proxy_addr_required'), 'error');
                    return;
                }
            } else if (nodeData.tunnelType !== 'base' && nodeData.tunnelType !== 'dns_custom') {
                if (!validateAddr(nodeData.proxyAddr, 'error_proxy_addr_required', nodeData.tunnelType === 'udp_custom')) return;
            }
            if (nodeData.tunnelType === 'udp_custom' && !nodeData.udpCustomPsk) {
                showToast(i18n.t('error_psk_required'), 'error');
                return;
            }
            if (nodeData.tunnelType === 'icmp_custom' && !nodeData.icmpCustomPsk) {
                showToast(i18n.t('error_icmp_psk_required'), 'error');
                return;
            }

            let res;
            if (state.currentNodeId) {
                // 表单不含流量统计字段，编辑保存时从内存中的节点数据带回，避免被清零。
                const existing = state.nodes.find(n => n.id === state.currentNodeId);
                nodeData.totalTx = existing ? (existing.totalTx || 0) : 0;
                nodeData.totalRx = existing ? (existing.totalRx || 0) : 0;
                res = await api.put(`/nodes/${state.currentNodeId}`, nodeData);
            } else {
                res = await api.post('/nodes', nodeData);
            }

            if (res.message) {
                showToast(i18n.t('alert_save_success'), 'success');
                modal.close();
                await actions.fetchNodes();
            } else {
                showToast(`${i18n.t('alert_save_failed')}: ${res.error}`, 'error');
            }
        },
        startProxy: async () => {
            if (!state.selectedNodeId) {
                showToast(i18n.t('alert_select_node_to_start'), 'info');
                return;
            }
            if (state.status.running) {
                showToast(i18n.t('alert_already_running') || 'Proxy is already running', 'info');
                return;
            }
            setControlsLocked(true);
            showToast(i18n.t('alert_starting_proxy'), 'info');
            const res = await api.post('/start', { node_id: state.selectedNodeId });
            if (res.message) {
                showToast(i18n.t('status_connected'), 'success');
                await actions.fetchStatus();
                state.logs.lastFetchFull = true;
                await actions.fetchLogs();
            } else {
                showToast(`${i18n.t('alert_start_failed')}: ${res.error}`, 'error');
            }
            setControlsLocked(false);
        },
        stopProxy: async () => {
            setControlsLocked(true);
            const res = await api.post('/stop', {});
            if (res.message) {
                showToast(i18n.t('alert_stopped'), 'info');
                await actions.fetchStatus();
            } else {
                showToast(`${i18n.t('alert_stop_failed')}: ${res.error}`, 'error');
            }
            setControlsLocked(false);
        },
        clearLogs: async () => {
            if (await asyncConfirm(i18n.t('alert_confirm_clear_log'))) {
                const res = await api.post('/log-clear', {});
                if (res.message) {
                    showToast(i18n.t('alert_log_cleared'), 'info');
                    state.logs.content = '';
                    state.logs.pending = '';
                    render.logs(false);
                } else {
                    showToast(res.error, 'error');
                }
            }
        },
        downloadLogs: async () => {
            try {
                const res = await fetch('/api/v1/log-download', { headers: getHeaders() });
                handleAuthError(res);
                if (!res.ok) {
                    showToast('Failed to download logs', 'error');
                    return;
                }
                const blob = await res.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `myssh_${new Date().toISOString().slice(0, 10)}.log`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
            } catch (err) {
                showToast(err.message, 'error');
            }
        },
        pingAllNodes: async () => {
            const btn = el('ping-all-btn');
            if (state.pingingBatchId) {
                await api.post('/nodes/ping/cancel', { batch_id: state.pingingBatchId });
                state.pingingBatchId = null;
                if (btn) btn.textContent = i18n.t('btn_ping_all') || 'Ping All';
                return;
            }
            const batchId = `web-${Date.now()}`;
            state.pingingBatchId = batchId;
            if (btn) btn.textContent = i18n.t('btn_cancel') || 'Cancel';
            const res = await api.post('/nodes/ping', { batch_id: batchId, timeout_ms: 8000 });
            if (state.pingingBatchId === batchId) {
                state.pingingBatchId = null;
                if (btn) btn.textContent = i18n.t('btn_ping_all') || 'Ping All';
            }
            if (Array.isArray(res.results)) {
                res.results.forEach(r => { state.pings[r.id] = r; });
                render.nodes();
                const okCount = res.results.filter(r => r.ok).length;
                showToast(`Ping finished: ${okCount}/${res.results.length} OK`, okCount > 0 ? 'success' : 'warn');
            } else if (res.error) {
                showToast(res.error, 'error');
            }
        },
        fetchSSHFp: async () => {
            const form = el('node-form');
            const sshAddr = (form?.elements['sshAddr']?.value || '').trim();
            const bindInterface = (form?.elements['bindInterface']?.value || '').trim();
            if (!sshAddr) {
                showToast(i18n.t('error_ssh_addr_required'), 'error');
                return;
            }
            const btn = el('fetch-ssh-fp-btn');
            if (btn) btn.disabled = true;
            const res = await api.post('/probe/ssh-fingerprint', { ssh_addr: sshAddr, bind_interface: bindInterface });
            if (btn) btn.disabled = false;
            if (res.fingerprint) {
                form.elements['serverFingerprint'].value = res.fingerprint;
                showToast('SSH fingerprint fetched', 'success');
            } else {
                showToast(`SSH probe failed: ${res.error || 'empty'}`, 'error');
            }
        },
        fetchCertFp: async () => {
            const form = el('node-form');
            const ttype = form?.elements['tunnelType']?.value || '';
            const target = (form?.elements['proxyAddr']?.value || form?.elements['sshAddr']?.value || '').trim();
            const serverName = (form?.elements['serverName']?.value || '').trim();
            const bindInterface = (form?.elements['bindInterface']?.value || '').trim();
            const useQUIC = ['quic', 'h3', 'webtransport', 'masque'].includes(ttype);
            if (!target) {
                showToast(i18n.t('error_proxy_addr_required'), 'error');
                return;
            }
            const btn = el('fetch-cert-fp-btn');
            if (btn) btn.disabled = true;
            const res = await api.post('/probe/cert-fingerprint', { target, use_quic: useQUIC, server_name: serverName, bind_interface: bindInterface });
            if (btn) btn.disabled = false;
            if (res.fingerprint) {
                form.elements['serverCertFingerprint'].value = res.fingerprint;
                showToast('Certificate fingerprint fetched', 'success');
            } else {
                showToast(`Cert probe failed: ${res.error || 'empty'}`, 'error');
            }
        },
        copyText: async (text) => {
            if (!text) return;
            try {
                await navigator.clipboard.writeText(text);
                showToast('Copied to clipboard', 'success');
            } catch (_) {
                showToast('Copy failed', 'error');
            }
        },
        updateGeoRules: async () => {
            const btn = el('update-rules-btn');
            if (btn) btn.disabled = true;
            showToast('Updating GeoSite / GeoIP rules…', 'info');
            const res = await api.post('/rules/update', {});
            if (btn) btn.disabled = false;
            if (res.message) {
                showToast(res.message, 'success');
                await actions.fetchDiagnostics();
            } else {
                showToast(`Rule update failed: ${res.error}`, 'error');
            }
        },
        exportNodes: async () => {
            // 必须走 /nodes/export：列表端点 /nodes 已脱敏（不含凭据），只有
            // 专用导出端点返回完整数据。
            const res = await api.get('/nodes/export');
            if (Array.isArray(res)) {
                // 导出包含明文密码/私钥/PSK——先让用户明确确认
                if (!(await asyncConfirm(i18n.t('alert_export_credentials') || 'The export contains all credentials in PLAINTEXT. Continue?'))) {
                    return;
                }
                // Blob URL 不受 data URI 的浏览器长度限制，大配置导出更可靠
                const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' });
                const url = URL.createObjectURL(blob);
                const downloadAnchor = document.createElement('a');
                downloadAnchor.href = url;
                downloadAnchor.download = `myssh_nodes_${new Date().toISOString().slice(0, 10)}.json`;
                document.body.appendChild(downloadAnchor);
                downloadAnchor.click();
                downloadAnchor.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
            } else {
                showToast(i18n.t('alert_export_failed') || 'Export failed', 'error');
            }
        },
        handleImport: (e) => {
            const file = e.target.files[0];
            if (!file) return;
            const reader = new FileReader();
            reader.onload = async (event) => {
                try {
                    const importedNodes = JSON.parse(event.target.result);
                    if (!Array.isArray(importedNodes)) {
                        showToast(i18n.t('alert_import_invalid_json'), 'error');
                        return;
                    }
                    // 后端期望 multipart/form-data 的 "file" 字段，先本地校验 JSON 再原样上传文件。
                    const fd = new FormData();
                    fd.append('file', file);
                    const importRes = await fetch('/api/v1/nodes/import', {
                        method: 'POST',
                        headers: getHeaders(true),
                        body: fd
                    });
                    handleAuthError(importRes);
                    const res = await importRes.json();
                    if (res.message) {
                        showToast(i18n.t('alert_import_success'), 'success');
                        await actions.fetchNodes();
                    } else {
                        showToast(`${i18n.t('alert_import_failed')}: ${res.error}`, 'error');
                    }
                } catch (err) {
                    showToast(`${i18n.t('alert_import_error')}: ${err.message}`, 'error');
                }
                e.target.value = '';
            };
            reader.readAsText(file);
        }
    };

    // 每个标签页一个增量日志游标，避免多标签页共享服务端偏移互相丢行。
    const logClientID = (() => {
        let id = sessionStorage.getItem('log_client_id');
        if (!id) {
            id = (window.crypto && crypto.randomUUID) ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`;
            sessionStorage.setItem('log_client_id', id);
        }
        return id;
    })();

    // --- Actions ---
    const actions = {
        fetchNodes: async () => {
            const res = await api.get('/nodes');
            if (Array.isArray(res)) {
                state.nodes = res;
                render.nodes();
            }
        },
        fetchSettings: async () => {
            const res = await api.get('/settings');
            if (res && !res.error) {
                state.settings = res;
                render.settings();
            }
        },
        fetchStatus: async () => {
            // /dashboard-stats 同时携带运行状态与系统/流量指标（/status 只有运行状态）。
            const res = await api.get('/dashboard-stats');
            if (res && !res.error) {
                state.status = {
                    running: !!res.running,
                    running_node: res.running_node || "",
                    engine_state: res.engine_state || (res.running ? 'connected' : 'idle'),
                    last_error: res.last_error || "",
                    tproxy_running: !!res.tproxy_running,
                    tproxy_supported: !!res.tproxy_supported,
                };
                state.trafficHistory.push({ tx: Number(res.tx_rate) || 0, rx: Number(res.rx_rate) || 0 });
                if (state.trafficHistory.length > TRAFFIC_HISTORY_MAX) {
                    state.trafficHistory.shift();
                }
                render.status();
                render.trafficChart();
                if (state.status.running && !state.selectedNodeId) {
                    state.selectedNodeId = state.status.running_node;
                }
                if (el('sysCpu')) el('sysCpu').textContent = res.sys_cpu || '0.0%';
                if (el('sysMem')) el('sysMem').textContent = res.sys_mem || '0/0 MB';
                if (el('sysGoroutine')) el('sysGoroutine').textContent = res.sys_goroutine ?? 0;
                if (el('trafRateTx')) el('trafRateTx').textContent = formatBytesSmart(res.tx_rate || 0, true);
                if (el('trafRateRx')) el('trafRateRx').textContent = formatBytesSmart(res.rx_rate || 0, true);
                if (el('trafTotalTx')) el('trafTotalTx').textContent = formatBytesSmart(res.tx_total || 0);
                if (el('trafTotalRx')) el('trafTotalRx').textContent = formatBytesSmart(res.rx_total || 0);
                if (el('trafConnsActive')) el('trafConnsActive').textContent = `${res.active_conns || 0} / ${res.total_conns || 0}`;

                const domainList = el('domainList');
                if (domainList) {
                    domainList.innerHTML = '';
                    if (res.top_domains && res.top_domains.length > 0) {
                        res.top_domains.forEach(d => {
                            const li = document.createElement('li');
                            li.className = 'domain-item';
                            const dSpan = document.createElement('span');
                            dSpan.textContent = d.domain;
                            const cSpan = document.createElement('span');
                            cSpan.textContent = `↑${formatBytesSmart(d.tx_rate || 0, true)} ↓${formatBytesSmart(d.rx_rate || 0, true)}`;
                            li.appendChild(dSpan);
                            li.appendChild(cSpan);
                            domainList.appendChild(li);
                        });
                    } else {
                        const li = document.createElement('li');
                        li.className = 'domain-item';
                        li.textContent = i18n.t('text_no_domains') || 'No active domains';
                        domainList.appendChild(li);
                    }
                }
            }
        },
        fetchConnections: async () => {
            const list = el('conn-list');
            if (!list) return;
            const res = await api.get('/connections');
            list.innerHTML = '';
            if (!Array.isArray(res) || res.length === 0) {
                const empty = document.createElement('div');
                empty.className = 'text-muted';
                empty.style.padding = '12px 0';
                empty.textContent = i18n.t('text_no_conns') || 'No active connections';
                list.appendChild(empty);
                return;
            }
            res.slice(0, 50).forEach(conn => {
                const row = document.createElement('div');
                row.className = 'conn-item';
                const target = document.createElement('span');
                target.className = 'conn-target';
                target.textContent = conn.target_addr || conn.target_host || '-';
                const meta = document.createElement('span');
                meta.className = 'conn-meta';
                const proto = (conn.protocol || 'tcp').toUpperCase();
                const route = (conn.route || 'proxy').toUpperCase();
                const xfer = (conn.read_bytes || conn.write_bytes) ? ` · ↑${formatBytesSmart(conn.write_bytes || 0)} ↓${formatBytesSmart(conn.read_bytes || 0)}` : '';
                meta.textContent = `${proto} · ${route}${xfer}`;
                row.appendChild(target);
                row.appendChild(meta);
                list.appendChild(row);
            });
        },
        fetchDiagnostics: async () => {
            const [diag, tags] = await Promise.all([api.get('/diagnostics'), api.get('/rules/tags')]);
            if (diag && !diag.error) {
                if (el('diag-state')) el('diag-state').textContent = diag.state || '-';
                if (el('diag-dropped')) el('diag-dropped').textContent = diag.dropped_events ?? 0;
                if (el('diag-err')) el('diag-err').textContent = diag.last_error || '-';
                if (el('diag-ipv6')) {
                    const v6 = diag.ipv6_egress;
                    el('diag-ipv6').textContent = typeof v6 === 'string' ? v6 : (v6 && (v6.state || v6.status)) ? (v6.state || v6.status) : JSON.stringify(v6 || '-');
                }
                const tp = diag.tproxy;
                if (tp) {
                    if (el('tp-os')) el('tp-os').textContent = tp.os || '-';
                    if (el('tp-addr')) el('tp-addr').textContent = tp.listenAddr || '-';
                    if (el('tp-mark-table')) el('tp-mark-table').textContent = `${tp.mark || 0} / ${tp.table || 0}`;
                    if (el('tp-mode')) el('tp-mode').textContent = tp.mode || 'all';
                    if (el('tp-err')) el('tp-err').textContent = tp.lastError || '-';
                    const chips = el('tproxy-status-chips');
                    if (chips) {
                        chips.innerHTML = '';
                        const addChip = (label, ok, warn = false) => {
                            const s = document.createElement('span');
                            s.className = 'badge ' + (ok ? 'ok' : warn ? 'warn' : 'err');
                            s.textContent = label;
                            chips.appendChild(s);
                        };
                        addChip(tp.supported ? 'Linux Supported' : `Unsupported (${tp.os})`, !!tp.supported);
                        addChip(tp.running ? 'Running' : 'Stopped', !!tp.running, !tp.running);
                        addChip(tp.isRoot ? 'Root/Admin' : 'Non-root', !!tp.isRoot, !tp.isRoot);
                        addChip(`ip_forward=${tp.ipForwardV4 ? '1' : '0'}`, !!tp.ipForwardV4, !tp.ipForwardV4);
                        addChip(`nft ${tp.hasNft ? '✓' : '✗'}`, !!tp.hasNft, !tp.hasNft);
                        addChip(`iptables ${tp.hasIptables ? '✓' : '✗'}`, !!tp.hasIptables, !tp.hasIptables);
                        addChip(`ip ${tp.hasIp ? '✓' : '✗'}`, !!tp.hasIp, !tp.hasIp);
                        addChip(tp.ruleDetected ? 'Rule Detected' : 'No Rule Found', !!tp.ruleDetected, !tp.ruleDetected);
                    }
                }
            }
            if (tags && el('diag-geo-tags')) {
                const gs = Array.isArray(tags.geosite) ? tags.geosite.length : 0;
                const gi = Array.isArray(tags.geoip) ? tags.geoip.length : 0;
                el('diag-geo-tags').textContent = `${gs} / ${gi}`;
            }
        },
        fetchTProxyRules: async () => {
            const form = el('tproxy-form');
            const body = form ? {
                tproxy_addr: (form.elements['tproxy_addr']?.value || '').trim(),
                tproxy_mark: Number.parseInt(form.elements['tproxy_mark']?.value || '0', 10) || 0,
                tproxy_table: Number.parseInt(form.elements['tproxy_table']?.value || '0', 10) || 0,
                tproxy_mode: form.elements['tproxy_mode']?.value || '',
            } : {};
            const res = await api.post('/tproxy/rules', body);
            if (res && !res.error) {
                state.tproxyRules = res;
                render.tproxyRules();
            } else if (res && res.error) {
                showToast(res.error, 'error');
            }
        },
        fetchLogs: async () => {
            const mode = state.logs.lastFetchFull ? 'full' : 'incremental';
            const res = await fetch(`/api/v1/log-raw?mode=${mode}&client=${encodeURIComponent(logClientID)}`, { headers: getHeaders() });
            if (!res.ok) return handleAuthError(res);
            const logText = await res.text();
            if (logText) {
                state.logs.pending = logText;
                render.logs(mode === 'incremental');
            }
            state.logs.lastFetchFull = false;
        },
        init: async () => {
            // 初始化主题
            theme.init();

            try {
                const res = await fetch('/static/locales.json');
                translations = await res.json();
                
                // 动态生成语言选择器
                const langSelector = el('lang-selector');
                if (langSelector) {
                    langSelector.innerHTML = '';
                    for (const langCode in translations) {
                        const option = document.createElement('option');
                        option.value = langCode;
                        option.textContent = translations[langCode]['_lang_display_name_'] || langCode;
                        langSelector.appendChild(option);
                    }
                    langSelector.value = currentLang;
                    langSelector.addEventListener('change', (e) => i18n.setLang(e.target.value));
                }
            } catch (e) { console.error("Failed to load translations", e); }

            const bind = (id, event, handler) => el(id)?.addEventListener(event, handler);
            
            bind('login-form', 'submit', handlers.loginSubmit);
            document.querySelector('.nav-buttons')?.addEventListener('click', handlers.navigate);
            bind('add-node-btn', 'click', () => modal.open());
            bind('close-modal-btn', 'click', modal.close);
            el('node-modal')?.addEventListener('click', (e) => { if(e.target === el('node-modal')) modal.close(); });
            
            el('node-form')?.addEventListener('change', (e) => {
                if (e.target.matches('#authType, #tunnelType, #tunnelTLSEnabled, #proxyAuthRequired, #dnsOverride, #routingOverride, #verifyFingerprint, #verifyCertFingerprint')) {
                    modal.updateVisibility();
                }
            });

            bind('node-form', 'submit', handlers.saveNode);
            bind('settings-form', 'submit', handlers.saveSettings);
            bind('tproxy-form', 'submit', handlers.saveTProxySettings);
            bind('preview-rules-btn', 'click', () => actions.fetchTProxyRules());
            bind('refresh-diag-btn', 'click', () => { actions.fetchDiagnostics(); actions.fetchTProxyRules(); });
            bind('update-rules-btn', 'click', handlers.updateGeoRules);
            bind('copy-rules-setup-btn', 'click', () => handlers.copyText(el('tproxy-rules-setup')?.textContent));
            bind('copy-rules-cleanup-btn', 'click', () => handlers.copyText(el('tproxy-rules-cleanup')?.textContent));
            el('rules-engine-switch')?.addEventListener('click', (e) => {
                const btn = e.target.closest('.seg-btn');
                if (!btn) return;
                document.querySelectorAll('#rules-engine-switch .seg-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                state.rulesEngine = btn.dataset.engine || 'nft';
                render.tproxyRules();
            });
            bind('fetch-ssh-fp-btn', 'click', handlers.fetchSSHFp);
            bind('fetch-cert-fp-btn', 'click', handlers.fetchCertFp);
            bind('ping-all-btn', 'click', handlers.pingAllNodes);
            bind('refresh-conns-btn', 'click', () => actions.fetchConnections());
            bind('download-log-btn', 'click', handlers.downloadLogs);
            bind('toggle-log-pause-btn', 'click', () => {
                state.logs.paused = !state.logs.paused;
                const b = el('toggle-log-pause-btn');
                if (b) b.textContent = state.logs.paused ? (i18n.t('btn_resume') || 'Resume') : (i18n.t('btn_pause') || 'Pause');
            });
            bind('log-search-input', 'input', (e) => {
                state.logs.search = e.target.value;
                applyLogFiltersAll();
            });
            bind('log-filter-level', 'change', (e) => {
                state.logs.filterLevel = e.target.value;
                applyLogFiltersAll();
            });
            window.addEventListener('resize', () => render.trafficChart());
            bind('node-list', 'click', handlers.nodeListClick);
            bind('clear-log-btn', 'click', handlers.clearLogs);
            bind('log-level-select', 'change', async (e) => {
                const level = e.target.value;
                try {
                    await api.post('/loglevel', { level });
                    showToast(`Log level updated to ${level.toUpperCase()}`);
                } catch (err) {
                    showToast(`Failed to update log level: ${err.message}`, 'error');
                }
            });
            bind('start-btn', 'click', handlers.startProxy);
            bind('stop-btn', 'click', handlers.stopProxy);
            bind('export-btn', 'click', handlers.exportNodes);
            bind('import-btn', 'click', () => el('import-file-input').click());
            bind('import-file-input', 'change', handlers.handleImport);
            bind('node-filter', 'input', (e) => {
                state.nodeFilter = e.target.value;
                render.nodes();
            });

            // 恢复上次停留的面板（默认仪表盘）
            const savedTab = localStorage.getItem('active_tab');
            if (savedTab && savedTab !== 'dashboard') {
                document.querySelector(`.nav-tab[data-panel="${savedTab}"]`)?.click();
            }

            // 鉴权关闭时不强制登录弹层；开启时才要求本地存在有效 token。
            let authEnabled = true;
            try {
                const authRes = await fetch('/api/v1/auth-status');
                if (authRes.ok) {
                    const authData = await authRes.json();
                    authEnabled = !!authData.enabled;
                }
            } catch (e) { console.error("Failed to query auth status", e); }

            if (!authEnabled || localStorage.getItem('jwt_token')) {
                await actions.start();
                const loginEl = el('login-overlay');
                loginEl.style.display = 'none';
                loginEl.classList.remove('active');
                el('main-ui').style.display = 'block';
            } else {
                const loginEl = el('login-overlay');
                loginEl.style.display = 'flex';
                loginEl.classList.add('active');
                el('main-ui').style.display = 'none';
            }
            i18n.updateUI();
            document.body.classList.add('loaded');
        },
        start: async () => {
            setControlsLocked(true);
            await Promise.all([
                actions.fetchNodes(),
                actions.fetchSettings(),
                actions.fetchStatus(),
                actions.fetchConnections(),
            ]);
            await actions.fetchLogs().catch(() => {});
            setControlsLocked(false);
            
            // 轮询回调必须吞掉异常（如 token 过期时 handleAuthError 抛出），
            // 否则每 2-5 秒产生一条 unhandled rejection。
            setInterval(() => { actions.fetchStatus().catch(() => {}); actions.fetchConnections().catch(() => {}); }, 2500);
            setInterval(() => { actions.fetchLogs().catch(() => {}); }, 2000);
        }
    };

    actions.init();
});
