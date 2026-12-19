/**
 * Sub-One Xray JSON Parser
 *
 * 支持解析：
 * - VLESS / VMess / Trojan / Shadowsocks / SOCKS / HTTP 出站
 * - 单出站（`{ protocol, settings, streamSettings }`）
 * - 出站数组（`[{...}, {...}]`）
 * - 完整配置（`{ outbounds: [...] }`，跳过 direct/block/dns/selector 等）
 * - 经典配置（`{ vnext / servers / clients }`）与旧版 JSON
 *
 * 保留 XHTTP 全部参数（xhttpSettings / splithttpSettings，含 xmux / downloadSettings 等），
 * 并把原始 outbound 对象保存到 `rawConfig`，以便「导出原始 JSON」时无损还原。
 */
import type { ProxyNode } from '../types';
import { isNotEmpty, parsePort, randomId } from '../utils';
import { isXrayStreamConfig } from './format-detector';
import { xhttpSettingsToOpts } from '../xhttp';

const IGNORED_OUTBOUND_TAGS = new Set(['direct', 'block', 'dns']);

/**
 * 解析 Xray JSON 内容为节点列表
 */
export function parseXray(content: string): ProxyNode[] {
    if (!isNotEmpty(content)) return [];
    try {
        const parsed = JSON.parse(content.replace(/^\uFEFF/, '').trim());
        const rawOutbounds = extractOutbounds(parsed);
        const nodes: ProxyNode[] = [];
        for (const raw of rawOutbounds) {
            const node = parseXrayOutbound(raw);
            if (node) nodes.push(node);
        }
        return nodes;
    } catch (e) {
        console.error('[parseXray] Failed to parse Xray JSON:', e);
        return [];
    }
}

/** 从任意 Xray JSON 形态中提取出站候选列表 */
function extractOutbounds(parsed: any): Record<string, any>[] {
    if (!parsed || typeof parsed !== 'object') return [];

    if (Array.isArray(parsed)) {
        return parsed.filter((item) => item && typeof item === 'object');
    }
    if (Array.isArray(parsed.outbounds)) {
        return parsed.outbounds.filter((item: any) => item && typeof item === 'object');
    }
    // 单出站对象
    if (typeof parsed.protocol === 'string' || parsed.settings || parsed.streamSettings) {
        return [parsed];
    }
    return [];
}

/** 判断一个出站是否需要被跳过 */
function shouldSkipOutbound(outbound: Record<string, any>): boolean {
    const protocol = String(outbound.protocol || outbound.type || '').toLowerCase();
    if (!protocol) return true;
    if (IGNORED_OUTBOUND_TAGS.has(protocol)) return true;
    // Xray 的 freedom / blackhole 等
    if (protocol === 'freedom' || protocol === 'blackhole' || protocol === 'loopback' || protocol === 'dns') {
        return true;
    }
    return false;
}

/**
 * 解析单个 Xray 出站
 */
export function parseXrayOutbound(outbound: Record<string, any>): ProxyNode | null {
    if (!outbound || typeof outbound !== 'object') return null;
    if (shouldSkipOutbound(outbound)) return null;

    const protocol = String(outbound.protocol || outbound.type || '').toLowerCase();
    const settings = (outbound.settings || {}) as Record<string, any>;
    const streamSettings = (outbound.streamSettings || {}) as Record<string, any>;
    const tag = outbound.tag ? String(outbound.tag) : '';

    let node: ProxyNode | null = null;

    switch (protocol) {
        case 'vless':
            node = parseVlessOutbound(outbound, settings, streamSettings, tag);
            break;
        case 'vmess':
            node = parseVmessOutbound(outbound, settings, streamSettings, tag);
            break;
        case 'trojan':
            node = parseTrojanOutbound(outbound, settings, streamSettings, tag);
            break;
        case 'shadowsocks':
        case 'ss':
            node = parseShadowsocksOutbound(outbound, settings, streamSettings, tag);
            break;
        case 'socks':
            node = parseSocksOutbound(settings, tag);
            break;
        case 'http':
            node = parseHttpOutbound(outbound, settings, streamSettings, tag);
            break;
        default:
            return null;
    }

    if (!node) return null;
    if (!node.server) return null;

    // 保留原始配置，供“导出原始 JSON”无损还原
    node.rawConfig = outbound;
    return node;
}

// ============================================================================
// 各协议解析
// ============================================================================

function parseVlessOutbound(
    outbound: Record<string, any>,
    settings: Record<string, any>,
    streamSettings: Record<string, any>,
    tag: string
): ProxyNode | null {
    const endpoint = pickEndpoint(settings);
    if (!endpoint) return null;

    const user = (endpoint.user || endpoint.users?.[0] || {}) as Record<string, any>;
    const server = String(endpoint.address || endpoint.server || '');
    const port = parsePort(endpoint.port || 0);

    const node: ProxyNode = {
        id: randomId(),
        type: 'vless',
        name: tag || `VLESS ${server}:${port}`,
        server,
        port,
        uuid: user.id || user.uuid || '',
        encryption: user.encryption || 'none'
    };

    if (user.flow) node.flow = user.flow;
    applyStreamSettings(node, streamSettings, outbound);
    return node;
}

function parseVmessOutbound(
    outbound: Record<string, any>,
    settings: Record<string, any>,
    streamSettings: Record<string, any>,
    tag: string
): ProxyNode | null {
    const endpoint = pickEndpoint(settings);
    if (!endpoint) return null;

    const user = (endpoint.user || endpoint.users?.[0] || {}) as Record<string, any>;
    const server = String(endpoint.address || endpoint.server || '');
    const port = parsePort(endpoint.port || 0);

    const node: ProxyNode = {
        id: randomId(),
        type: 'vmess',
        name: tag || `VMess ${server}:${port}`,
        server,
        port,
        uuid: user.id || user.uuid || '',
        alterId: parseInt(String(user.alterId ?? user.alter_id ?? 0), 10) || 0,
        cipher: user.security || 'auto'
    };

    applyStreamSettings(node, streamSettings, outbound);
    return node;
}

function parseTrojanOutbound(
    outbound: Record<string, any>,
    settings: Record<string, any>,
    streamSettings: Record<string, any>,
    tag: string
): ProxyNode | null {
    const endpoint = pickEndpoint(settings);
    if (!endpoint) return null;

    const user = (endpoint.servers?.[0] || endpoint.user || {}) as Record<string, any>;
    const server = String(endpoint.address || endpoint.server || streamSettings?.server || '');
    const port = parsePort(endpoint.port || 0);

    const node: ProxyNode = {
        id: randomId(),
        type: 'trojan',
        name: tag || `Trojan ${server}:${port}`,
        server,
        port,
        password: user.password || settings.password || ''
    };
    if (user.flow) node.flow = user.flow;

    applyStreamSettings(node, streamSettings, outbound);
    return node;
}

function parseShadowsocksOutbound(
    outbound: Record<string, any>,
    settings: Record<string, any>,
    streamSettings: Record<string, any>,
    tag: string
): ProxyNode | null {
    const endpoint = pickEndpoint(settings);
    if (!endpoint) return null;
    const user = (endpoint.user || endpoint.servers?.[0] || endpoint.users?.[0] || {}) as Record<string, any>;
    const server = String(endpoint.address || endpoint.server || '');
    const port = parsePort(endpoint.port || 0);
    const node: ProxyNode = {
        id: randomId(),
        type: 'ss',
        name: tag || `SS ${server}:${port}`,
        server,
        port,
        cipher: user.method || settings.method || 'none',
        password: user.password || settings.password || ''
    };
    applyStreamSettings(node, streamSettings, outbound);
    return node;
}

function parseSocksOutbound(
    settings: Record<string, any>,
    tag: string
): ProxyNode | null {
    const endpoint = pickEndpoint(settings);
    if (!endpoint) return null;
    const user = (endpoint.user || endpoint.users?.[0] || {}) as Record<string, any>;
    const server = String(endpoint.address || endpoint.server || '');
    const port = parsePort(endpoint.port || 0);
    return {
        id: randomId(),
        type: 'socks5',
        name: tag || `SOCKS5 ${server}:${port}`,
        server,
        port,
        username: user.user || user.username,
        password: user.pass || user.password
    };
}

function parseHttpOutbound(
    outbound: Record<string, any>,
    settings: Record<string, any>,
    streamSettings: Record<string, any>,
    tag: string
): ProxyNode | null {
    const endpoint = pickEndpoint(settings);
    if (!endpoint) return null;
    const user = (endpoint.user || endpoint.users?.[0] || {}) as Record<string, any>;
    const server = String(endpoint.address || endpoint.server || '');
    const port = parsePort(endpoint.port || 0);
    const node: ProxyNode = {
        id: randomId(),
        type: 'http',
        name: tag || `HTTP ${server}:${port}`,
        server,
        port,
        username: user.user || user.username,
        password: user.pass || user.password
    };
    applyStreamSettings(node, streamSettings, outbound);
    return node;
}

// ============================================================================
// 出站端点提取
// ============================================================================

interface EndpointInfo {
    address?: string;
    server?: string;
    port?: number | string;
    user?: Record<string, any>;
    users?: Record<string, any>[];
    servers?: Record<string, any>[];
}

/**
 * 统一提取 vnext / servers / 单 server 结构
 */
function pickEndpoint(settings: Record<string, any>): EndpointInfo | null {
    if (!settings || typeof settings !== 'object') return null;

    // VLESS / VMess: settings.vnext[0]
    if (Array.isArray(settings.vnext) && settings.vnext.length > 0) {
        const v = settings.vnext[0];
        return {
            address: v.address,
            port: v.port,
            users: Array.isArray(v.users) ? v.users : [],
            user: Array.isArray(v.users) ? v.users[0] : undefined
        };
    }

    // Trojan / Shadowsocks / SOCKS / HTTP: settings.servers[0]
    if (Array.isArray(settings.servers) && settings.servers.length > 0) {
        const s = settings.servers[0];
        return {
            address: s.address,
            port: s.port,
            servers: [s],
            user: s.users?.[0] || s.user || undefined,
            users: Array.isArray(s.users) ? s.users : s.users ? [s.users] : []
        };
    }

    // 单 server 结构
    if (settings.address || settings.server) {
        return {
            address: settings.address || settings.server,
            port: settings.port,
            user: settings.user || settings.users?.[0] || undefined,
            users: Array.isArray(settings.users) ? settings.users : []
        };
    }

    return null;
}

// ============================================================================
// streamSettings 解析
// ============================================================================

function applyStreamSettings(
    node: ProxyNode,
    streamSettings: Record<string, any>,
    outbound: Record<string, any>
): void {
    if (!streamSettings || typeof streamSettings !== 'object') {
        // 没写 streamSettings 时默认为 tcp 无 TLS
        if (!node.network) node.network = 'tcp';
        return;
    }

    // 1. 网络类型
    const rawNetwork = String(streamSettings.network || streamSettings.method || '').toLowerCase();
    let network: string = rawNetwork || 'tcp';
    if (network === 'splithttp' || network === 'xhttp') {
        network = 'xhttp';
        node.network = 'xhttp';
    } else if (network === 'websocket' || network === 'ws') {
        node.network = 'ws';
    } else if (network === 'grpc') {
        node.network = 'grpc';
    } else if (network === 'kcp' || network === 'mkcp') {
        node.network = 'kcp';
    } else if (network === 'httpupgrade') {
        node.network = 'httpupgrade';
    } else if (network === 'http' || network === 'h2') {
        node.network = 'h2';
    } else if (network === 'raw' || network === 'tcp') {
        node.network = 'tcp';
    } else if (network === 'quic') {
        node.network = 'quic';
    } else {
        node.network = network as any;
    }

    // 2. 安全层
    const security = String(streamSettings.security || '').toLowerCase();
    if (security === 'tls') {
        node.tls = true;
        applyTlsSettings(node, (streamSettings.tlsSettings || {}) as Record<string, any>);
    } else if (security === 'reality') {
        node.tls = true;
        applyTlsSettings(node, (streamSettings.tlsSettings || {}) as Record<string, any>);
        applyRealitySettings(node, (streamSettings.realitySettings || {}) as Record<string, any>);
    } else if (security === 'none' || !security) {
        // 不开启 TLS
    }

    // 3. XHTTP 设置：xhttpSettings 优先，其次 splithttpSettings
    const xhttpSettings = streamSettings.xhttpSettings || streamSettings.splithttpSettings;
    if (network === 'xhttp' && xhttpSettings && typeof xhttpSettings === 'object') {
        const opts = xhttpSettingsToOpts(xhttpSettings as Record<string, any>);
        // 保留未识别的原始结构在 _extra 中
        node['xhttp-opts'] = opts as any;
        // 把原始 camelCase 结构也保留一份（用于无损导出原始 JSON）
        node['_xhttpSettingsRaw'] = JSON.parse(JSON.stringify(xhttpSettings));
        // 还原 URI 语义的 extra（扩展字段，不含核心字段）
        const core = new Set(['host', 'path', 'mode', 'headers']);
        const extra: Record<string, any> = {};
        for (const [k, v] of Object.entries(xhttpSettings as Record<string, any>)) {
            if (core.has(k)) continue;
            extra[k] = v;
        }
        if (Object.keys(extra).length > 0) {
            node._extra = JSON.stringify(extra);
        }
    }

    // 4. 其它传输特定设置
    if (network === 'ws') {
        const ws = (streamSettings.wsSettings || {}) as Record<string, any>;
        const wsOpts: Record<string, any> = {};
        if (ws.path) wsOpts.path = ws.path;
        if (ws.host) wsOpts.headers = { ...(ws.headers || {}), Host: ws.host };
        else if (ws.headers) wsOpts.headers = ws.headers;
        if (Object.keys(wsOpts).length > 0) node['ws-opts'] = wsOpts;
    } else if (network === 'grpc') {
        const grpc = (streamSettings.grpcSettings || {}) as Record<string, any>;
        if (grpc.serviceName) {
            node['grpc-opts'] = {
                'service-name': grpc.serviceName,
                'grpc-service-name': grpc.serviceName
            } as any;
        }
    } else if (network === 'httpupgrade') {
        const hu = (streamSettings.httpupgradeSettings || {}) as Record<string, any>;
        const huOpts: Record<string, any> = {};
        if (hu.path) huOpts.path = hu.path;
        if (hu.host) huOpts.host = hu.host;
        if (hu.headers) huOpts.headers = hu.headers;
        if (Object.keys(huOpts).length > 0) node['httpupgrade-opts'] = huOpts;
    } else if (network === 'tcp') {
        const tcp = (streamSettings.rawSettings || streamSettings.tcpSettings || {}) as Record<string, any>;
        const header = tcp.header;
        if (header && header.type === 'http') {
            node.network = 'http';
            const req = header.request || {};
            const httpOpts: Record<string, any> = {};
            if (req.path) httpOpts.path = Array.isArray(req.path) ? req.path : [req.path];
            if (req.headers) httpOpts.headers = req.headers;
            if (Object.keys(httpOpts).length > 0) node['http-opts'] = httpOpts as any;
        }
    }

    // 5. sockopt
    const sockopt = (streamSettings.sockopt || {}) as Record<string, any>;
    if (sockopt.interface) node['interface'] = sockopt.interface;
    if (sockopt.mark) node['routing-mark'] = sockopt.mark;
    if (sockopt.tcpFastOpen) node.tfo = true;
    if (sockopt.dialerProxy) node['dialer-proxy'] = sockopt.dialerProxy;

    // 6. 协议级 packetEncoding（vless / vmess）
    if (outbound.settings?.packetEncoding || outbound.settings?.packet_encoding) {
        node['packet-encoding'] = outbound.settings.packetEncoding || outbound.settings.packet_encoding;
    }
}

function applyTlsSettings(node: ProxyNode, tls: Record<string, any>): void {
    if (!tls || typeof tls !== 'object') return;
    if (tls.serverName) node.sni = String(tls.serverName);
    if (tls.allowInsecure !== undefined) node['skip-cert-verify'] = !!tls.allowInsecure;
    if (Array.isArray(tls.alpn) && tls.alpn.length > 0) {
        node.alpn = tls.alpn.map((s: any) => String(s));
    }
    if (tls.fingerprint) node['client-fingerprint'] = String(tls.fingerprint);
    if (tls.echConfigList) node._echConfigList = String(tls.echConfigList);
}

function applyRealitySettings(node: ProxyNode, reality: Record<string, any>): void {
    if (!reality || typeof reality !== 'object') return;
    const opts: Record<string, any> = {};
    if (reality.publicKey) opts['public-key'] = String(reality.publicKey);
    if (reality.shortId !== undefined) opts['short-id'] = String(reality.shortId);
    const spx = reality.spiderX || reality.spider_x;
    if (spx) {
        opts['spider-x'] = String(spx);
        opts['_spider-x'] = String(spx);
    }
    if (reality.serverName) node.sni = String(reality.serverName);
    if (reality.fingerprint) node['client-fingerprint'] = String(reality.fingerprint);
    if (Object.keys(opts).length > 0) node['reality-opts'] = opts;
}

export { isXrayStreamConfig };
