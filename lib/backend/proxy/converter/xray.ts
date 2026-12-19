/**
 * Sub-One Xray JSON Converter
 *
 * 把内部 ProxyNode 转换为 Xray-core 客户端配置（VLESS/VMess/Trojan/SS/SOCKS/HTTP）。
 * - 保留 XHTTP 全部参数（含 xmux / downloadSettings / x-padding-* 等）
 * - 支持 "xray"（结构化 JSON）与 "json"（原始 JSON）两种导出模式
 */
import type { ConvertOptions, ProxyNode } from '../types';
import { optsToXhttpSettings } from '../xhttp';
import { BaseConverter } from './base';

export class XrayConverter extends BaseConverter {
    name = 'Xray';

    async convert(nodes: ProxyNode[], options: ConvertOptions = {}): Promise<string> {
        const list = nodes.filter((n) => this.supported(n));
        if (list.length === 0) return JSON.stringify({ outbounds: [] }, null, 2);

        const outbounds = list.map((node) => this.buildOutbound(node));

        // 单节点 / 显式 single 模式：直接输出出站对象，便于粘贴到既有配置
        if (options.single === true || (list.length === 1 && options.outbounds !== true && options.file !== true)) {
            return JSON.stringify(outbounds[0], null, 2);
        }

        const config = {
            log: { loglevel: 'warning' },
            inbounds: [
                {
                    listen: '127.0.0.1',
                    port: 10808,
                    protocol: 'socks',
                    settings: { auth: 'noauth', udp: true }
                }
            ],
            outbounds
        };
        return JSON.stringify(config, null, 2);
    }

    private supported(node: ProxyNode): boolean {
        return ['vless', 'vmess', 'trojan', 'ss', 'socks5', 'http'].includes(
            String(node.type).toLowerCase()
        );
    }

    /**
     * 生成单个 Xray 出站
     */
    buildOutbound(node: ProxyNode): Record<string, any> {
        const type = String(node.type).toLowerCase();
        const tag = node.name || `${type}-${node.server}:${node.port}`;
        const streamSettings = this.buildStreamSettings(node);

        let outbound: Record<string, any>;

        switch (type) {
            case 'vless': {
                const user: Record<string, any> = {
                    id: node.uuid || '',
                    encryption: node.encryption || 'none'
                };
                if (node.flow) user.flow = node.flow;
                if (node['packet-encoding'] && node['packet-encoding'] !== 'xudp') {
                    user.packetEncoding = node['packet-encoding'];
                } else if (node['packet-encoding'] === 'xudp') {
                    user.packetEncoding = 'xudp';
                }
                outbound = {
                    tag,
                    protocol: 'vless',
                    settings: {
                        vnext: [
                            {
                                address: node.server,
                                port: node.port,
                                users: [user]
                            }
                        ]
                    }
                };
                break;
            }
            case 'vmess': {
                const user: Record<string, any> = {
                    id: node.uuid || '',
                    alterId: node.alterId ?? 0,
                    security: node.cipher || 'auto'
                };
                outbound = {
                    tag,
                    protocol: 'vmess',
                    settings: {
                        vnext: [
                            {
                                address: node.server,
                                port: node.port,
                                users: [user]
                            }
                        ]
                    }
                };
                break;
            }
            case 'trojan': {
                const server: Record<string, any> = {
                    address: node.server,
                    port: node.port,
                    password: node.password || ''
                };
                if (node.flow) server.flow = node.flow;
                outbound = {
                    tag,
                    protocol: 'trojan',
                    settings: { servers: [server] }
                };
                break;
            }
            case 'ss': {
                outbound = {
                    tag,
                    protocol: 'shadowsocks',
                    settings: {
                        servers: [
                            {
                                address: node.server,
                                port: node.port,
                                method: node.cipher || 'none',
                                password: node.password || ''
                            }
                        ]
                    }
                };
                break;
            }
            case 'socks5': {
                const user: Record<string, any> = {};
                if (node.username) user.user = node.username;
                if (node.password) user.pass = node.password;
                outbound = {
                    tag,
                    protocol: 'socks',
                    settings: {
                        servers: [
                            {
                                address: node.server,
                                port: node.port,
                                ...(Object.keys(user).length > 0 ? { users: [user] } : {})
                            }
                        ]
                    }
                };
                break;
            }
            case 'http': {
                const user: Record<string, any> = {};
                if (node.username) user.user = node.username;
                if (node.password) user.pass = node.password;
                outbound = {
                    tag,
                    protocol: 'http',
                    settings: {
                        servers: [
                            {
                                address: node.server,
                                port: node.port,
                                ...(Object.keys(user).length > 0 ? { users: [user] } : {})
                            }
                        ]
                    }
                };
                break;
            }
            default:
                throw new Error(`Unsupported protocol for Xray JSON: ${type}`);
        }

        if (streamSettings) outbound.streamSettings = streamSettings;
        return outbound;
    }

    /**
     * 构建 streamSettings
     */
    private buildStreamSettings(node: ProxyNode): Record<string, any> | undefined {
        const network = String(node.network || 'tcp');
        const hasTls = !!node.tls || !!node['reality-opts'];
        const hasReality = !!node['reality-opts'];

        if (network === 'tcp' && !hasTls) return undefined;

        const stream: Record<string, any> = {};

        // network 映射
        switch (network) {
            case 'xhttp':
            case 'splithttp':
                stream.network = 'xhttp';
                break;
            case 'h2':
                // Xray 已移除独立 HTTP 传输，映射到 xhttp stream-one
                stream.network = 'xhttp';
                break;
            case 'http':
                stream.network = 'raw';
                break;
            default:
                stream.network = network;
        }

        // security
        if (hasReality) {
            stream.security = 'reality';
        } else if (hasTls) {
            stream.security = 'tls';
        } else {
            stream.security = 'none';
        }

        // tlsSettings / realitySettings
        if (stream.security === 'tls' || stream.security === 'reality') {
            const tls: Record<string, any> = {};
            if (node.sni || node.servername) tls.serverName = node.sni || node.servername;
            if (node['skip-cert-verify'] !== undefined) tls.allowInsecure = !!node['skip-cert-verify'];
            if (node.alpn) tls.alpn = Array.isArray(node.alpn) ? node.alpn : [node.alpn];
            if (node['client-fingerprint']) tls.fingerprint = node['client-fingerprint'];
            if (node._echConfigList) tls.echConfigList = String(node._echConfigList);
            if (Object.keys(tls).length > 0) {
                stream.tlsSettings = tls;
            }
        }

        if (hasReality) {
            const r = node['reality-opts'] as Record<string, any>;
            const reality: Record<string, any> = {};
            if (r['public-key']) reality.publicKey = r['public-key'];
            if (r['short-id'] !== undefined) reality.shortId = r['short-id'];
            const spx = r['spider-x'] || r['_spider-x'];
            if (spx) reality.spiderX = spx;
            if (node.sni) reality.serverName = node.sni;
            if (node['client-fingerprint']) reality.fingerprint = node['client-fingerprint'];
            stream.realitySettings = reality;
        }

        // 各传输层设置
        if (stream.network === 'xhttp') {
            const xopts = (node['xhttp-opts'] || {}) as Record<string, any>;
            const fromOpts = optsToXhttpSettings(xopts);
            // 合并原始 xhttpSettings（若节点来自 Xray JSON 导入），保留未知字段
            const rawSettings =
                node['_xhttpSettingsRaw'] && typeof node['_xhttpSettingsRaw'] === 'object'
                    ? (node['_xhttpSettingsRaw'] as Record<string, any>)
                    : {};
            const merged: Record<string, any> = { ...rawSettings, ...fromOpts };
            // 去掉内部字段
            delete merged._v2ray_http_upgrade_ed;
            stream.xhttpSettings = merged;
        } else if (stream.network === 'ws') {
            const wsOpts = (node['ws-opts'] || {}) as Record<string, any>;
            const ws: Record<string, any> = {};
            if (wsOpts.path || node['ws-path']) ws.path = wsOpts.path || node['ws-path'];
            const host = wsOpts.headers?.Host || wsOpts.headers?.host || node['ws-headers']?.Host;
            if (host) ws.host = Array.isArray(host) ? host[0] : host;
            if (wsOpts.headers) {
                const headers = { ...wsOpts.headers };
                delete headers.Host;
                delete headers.host;
                if (Object.keys(headers).length > 0) ws.headers = headers;
            }
            stream.wsSettings = ws;
        } else if (stream.network === 'grpc') {
            const g = (node['grpc-opts'] || {}) as Record<string, any>;
            const serviceName =
                node['grpc-service-name'] || g['service-name'] || g['grpc-service-name'] || '';
            stream.grpcSettings = { serviceName };
        } else if (stream.network === 'httpupgrade') {
            const hu = (node['httpupgrade-opts'] || node['ws-opts'] || {}) as Record<string, any>;
            const settings: Record<string, any> = {};
            if (hu.path) settings.path = hu.path;
            const host = hu.host || hu.headers?.Host || hu.headers?.host;
            if (host) settings.host = Array.isArray(host) ? host[0] : host;
            stream.httpupgradeSettings = settings;
        } else if (stream.network === 'raw') {
            if (node.network === 'http') {
                const opts = (node['http-opts'] || {}) as Record<string, any>;
                const req: Record<string, any> = { path: ['/'] };
                if (opts.path) req.path = Array.isArray(opts.path) ? opts.path : [opts.path];
                if (opts.headers) req.headers = opts.headers;
                stream.rawSettings = { header: { type: 'http', request: req } };
            }
        }

        // sockopt
        const sockopt: Record<string, any> = {};
        if (node['interface']) sockopt.interface = node['interface'];
        if (node['routing-mark']) sockopt.mark = node['routing-mark'];
        if (node.tfo) sockopt.tcpFastOpen = true;
        if (node['dialer-proxy']) sockopt.dialerProxy = node['dialer-proxy'];
        if (Object.keys(sockopt).length > 0) stream.sockopt = sockopt;

        return stream;
    }
}

/**
 * 原始 JSON 导出：
 * - 节点若带有导入时的原始配置（rawConfig），原样输出
 * - 否则退化为标准 Xray 出站
 */
export class RawJsonConverter extends BaseConverter {
    name = 'JSON';

    async convert(nodes: ProxyNode[], options: ConvertOptions = {}): Promise<string> {
        const list = nodes.filter(Boolean);
        if (list.length === 0) return '[]';

        const raws = list.map((node) => {
            if (node.rawConfig && typeof node.rawConfig === 'object') {
                return node.rawConfig;
            }
            return new XrayConverter().buildOutbound(node);
        });

        if (options.single === true || (list.length === 1 && options.outbounds !== true)) {
            return JSON.stringify(raws[0], null, 2);
        }
        return JSON.stringify({ outbounds: raws }, null, 2);
    }
}
