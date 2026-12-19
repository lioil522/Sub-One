/**
 * Sub-One Format Detector
 *
 * 检测内容格式：Clash, SIP008, URI List, Base64 等
 */
import { Base64 } from 'js-base64';

export type ContentFormat =
    | 'clash'
    | 'sip008'
    | 'singbox'
    | 'xray'
    | 'uri-list'
    | 'base64'
    | 'surge'
    | 'loon'
    | 'qx'
    | 'html'
    | 'unknown';

/**
 * 检测输入内容的格式
 */
export function detectFormat(content: string): ContentFormat {
    if (!content) return 'unknown';

    // 移除 UTF-8 BOM 或特殊空格
    const sanitized = content.replace(/^\uFEFF/, '').trim();
    if (sanitized.length === 0) return 'unknown';

    const trimmed = sanitized;

    // 1. HTML 检测 (通常是运营商劫持或 404)
    if (trimmed.startsWith('<!DOCTYPE html>') || trimmed.startsWith('<html')) {
        return 'html';
    }

    // 2. SIP008 / sing-box / Xray JSON 检测
    if (trimmed.startsWith('{') && trimmed.includes('"version"') && trimmed.includes('"servers"')) {
        return 'sip008';
    }

    // JSON 内容：区分 sing-box 与 Xray-core
    const jsonKind = detectJsonKind(trimmed);
    if (jsonKind === 'singbox') return 'singbox';
    if (jsonKind === 'xray') return 'xray';
    if (jsonKind === 'unknown-json') {
        // 未知 JSON：若含 outbounds 等结构已在上方处理；这里回退为未知
        // 不直接返回，继续后续非 JSON 检测（虽然不太可能命中）
    }

    // 3. Clash YAML 检测
    // 特征 1：包含 Clash 特有的顶层关键字
    const clashKeys = ['proxies:', 'proxy-groups:', 'rule-providers:', 'rules:', 'mixed-port:'];
    const hasClashKey = clashKeys.some((key) => trimmed.includes(key));

    // 特征 2：包含节点列表标志 (针对只有 proxies 列表的情况)
    const hasNodeMarkers =
        /^\s*-\s*name:/m.test(trimmed) ||
        /^\s*-\s*type:/m.test(trimmed) ||
        /^\s*-\s*server:/m.test(trimmed) ||
        trimmed.includes('- {');

    if (hasClashKey || hasNodeMarkers) {
        // 如果包含 Clash 关键字，或者既有 proxies 又符合列表特征，则判定为 clash
        // 注意：这里放宽了条件，只要包含关键 key 且不是 JSON/HTML，就优先尝试 clash 解析
        return 'clash';
    }

    // 4. Base64 检测
    // 逻辑：尝试解码，如果解码后包含协议头，则是 Base64 订阅
    if (isLikelyBase64(trimmed)) {
        return 'base64';
    }

    // 5. Surge/Loon/QX 检测
    // 特征：通常每行包含 = 和 , 且不是 Clash (忽略 [Proxy] 等 INI section header)
    const platformLine = getFirstPlatformLine(trimmed);
    if (platformLine) {
        if (
            /^[^=]*=\s*(ss|shadowsocks|ssr|shadowsocksr|vmess|vless|trojan|http|https|socks5|socks5-tls|snell|tuic|tuic-v5|hysteria|hysteria2|hy|hy2|wireguard|wg|anytls|mieru|ssh|naive|external|direct|reject)(\s*,|\s*$)/i.test(
                platformLine
            )
        ) {
            const isSurgeExplicit =
                /^\[WireGuard\s+/im.test(trimmed) ||
                trimmed.includes('section-name=') ||
                trimmed.includes('reality-public-key=') ||
                trimmed.includes('udp-relay=') ||
                trimmed.includes('ip-version=') ||
                trimmed.includes('server-cert-fingerprint-sha256=');
            if (
                !isSurgeExplicit &&
                (/^[^=]*=\s*mieru(\s*,|\s*$)/i.test(platformLine) ||
                    trimmed.includes('peers=') ||
                    trimmed.includes('interface-ip=') ||
                    trimmed.includes('tls-profile=') ||
                    trimmed.includes('over-tls=') ||
                    trimmed.includes('transport=') ||
                    trimmed.includes('tls-name=') ||
                    trimmed.includes('server-ports=') ||
                    trimmed.includes('ip-mode=') ||
                    trimmed.includes('server-dns=') ||
                    trimmed.includes('tls-cert-sha256=') ||
                    trimmed.includes('tls-pubkey-sha256=') ||
                    trimmed.includes('obfs-name=') ||
                    trimmed.includes('fast-open=') ||
                    /(?:^|,\s*)public-key\s*=/.test(platformLine) ||
                    /(?:^|,\s*)short-id\s*=/.test(platformLine) ||
                    /(?:^|,\s*)spider-x\s*=/.test(platformLine))
            ) {
                return 'loon';
            }
            return 'surge';
        }
        if (
            /^(shadowsocks|shadowsocksr|ss|ssr|vmess|vless|trojan|http|https|socks5|socks|anytls|hysteria2|hy2)\s*=/i.test(
                platformLine
            )
        ) {
            return 'qx';
        }
    }

    // 6. URI 列表检测
    // 逻辑：包含常见协议头
    if (
        /^(ss|ssr|vmess|vless|trojan|hysteria2|hysteria|hy|hy2|tuic|wg|wireguard|socks|socks5|http|https|snell|anytls|naive|naive\+https|naive\+http|ssh|mieru|juicity|sudoku|trusttunnel|tt):\/\//im.test(
            trimmed
        )
    ) {
        return 'uri-list';
    }

    return 'unknown';
}

/** Xray / sing-box JSON 判别结果 */
export type JsonConfigKind = 'singbox' | 'xray' | 'unknown-json' | 'not-json';

/**
 * 判断一段 JSON 文本属于 sing-box 还是 Xray-core 配置。
 * 仅做结构判断，不抛出异常。
 */
export function detectJsonKind(content: string): JsonConfigKind {
    const trimmed = content.trim();
    if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return 'not-json';
    let parsed: any;
    try {
        parsed = JSON.parse(trimmed);
    } catch {
        return 'not-json';
    }

    const candidates: any[] = [];
    if (Array.isArray(parsed)) {
        candidates.push(...parsed);
    } else if (parsed && typeof parsed === 'object') {
        if (Array.isArray(parsed.outbounds)) candidates.push(...parsed.outbounds);
        if (Array.isArray(parsed.endpoints)) candidates.push(...parsed.endpoints);
        if (typeof parsed.protocol === 'string' || parsed.settings || parsed.streamSettings) {
            candidates.push(parsed);
        }
    }
    const validCandidates = candidates.filter((c) => c && typeof c === 'object');
    if (validCandidates.length !== candidates.length) {
        candidates.length = 0;
        candidates.push(...validCandidates);
    }

    // 0. sing-box endpoints（如 wireguard endpoint）仅含 type 字段也属于 sing-box
    if (
        parsed &&
        typeof parsed === 'object' &&
        !Array.isArray(parsed) &&
        Array.isArray(parsed.endpoints) &&
        parsed.endpoints.some((e: any) => e && typeof e.type === 'string')
    ) {
        return 'singbox';
    }

    // 1. Xray 特征：protocol + (settings | streamSettings)
    const hasXrayOutbound = candidates.some(
        (o) => typeof o.protocol === 'string' && (o.settings || o.streamSettings || o.protocol === 'freedom')
    );
    // 2. sing-box 特征：type + (server | server_port | peers)
    const hasSingboxOutbound = candidates.some(
        (o) => typeof o.type === 'string' && (o.server || o.server_port || o.peers)
    );

    if (hasXrayOutbound && !hasSingboxOutbound) return 'xray';
    if (hasSingboxOutbound && !hasXrayOutbound) return 'singbox';

    if (hasXrayOutbound && hasSingboxOutbound) {
        // 混合时按 Xray 优先（Xray 的 protocol+settings 判定更严格）
        const xrayCount = candidates.filter(
            (o) => typeof o.protocol === 'string' && (o.settings || o.streamSettings)
        ).length;
        const singboxCount = candidates.filter(
            (o) => typeof o.type === 'string' && (o.server || o.server_port || o.peers)
        ).length;
        return xrayCount >= singboxCount ? 'xray' : 'singbox';
    }

    // 3. 顶层结构判定
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (
            parsed.streamSettings ||
            parsed.xhttpSettings ||
            parsed.splithttpSettings ||
            (Array.isArray(parsed.outbounds) && parsed.outbounds.some((o: any) => o?.protocol !== undefined))
        ) {
            return 'xray';
        }
        if (Array.isArray(parsed.outbounds) && parsed.outbounds.some((o: any) => o?.type !== undefined)) {
            return 'singbox';
        }
        if (parsed.dns && Array.isArray(parsed.dns.servers) && parsed.inbounds && parsed.outbounds) {
            return 'singbox';
        }
        if (parsed.inbounds && parsed.outbounds) {
            // 默认按 outbounds 的元素特征判定
            const first = parsed.outbounds[0];
            if (first?.protocol) return 'xray';
            if (first?.type) return 'singbox';
        }
    }

    return 'unknown-json';
}

/**
 * 判断一个解析后的对象 / 数组是否是 Xray StreamConfig 结构
 */
export function isXrayStreamConfig(streamSettings: any): boolean {
    if (!streamSettings || typeof streamSettings !== 'object') return false;
    const keys = [
        'xhttpSettings',
        'splithttpSettings',
        'wsSettings',
        'grpcSettings',
        'realitySettings',
        'tlsSettings',
        'httpupgradeSettings',
        'rawSettings',
        'tcpSettings'
    ];
    return keys.some((k) => streamSettings[k] !== undefined);
}

/**
 * 获取第一条有效的平台代理配置行（优先定位 [Proxy]/[server_local] section，跳过空行与注释）
 */
function getFirstPlatformLine(str: string): string | null {
    const lines = str.split(/\r?\n/).map((l) => l.trim());
    const proxyLinePattern =
        /^(?:[^=]*=\s*(?:ss|shadowsocks|ssr|shadowsocksr|vmess|vless|trojan|http|https|socks5|socks5-tls|snell|tuic|tuic-v5|hysteria|hysteria2|hy|hy2|wireguard|wg|anytls|mieru|ssh|naive|external|direct|reject)(?:\s*,|\s*$)|(?:shadowsocks|shadowsocksr|ss|ssr|vmess|vless|trojan|http|https|socks5|socks|anytls|hysteria2|hy2)\s*=)/i;

    let hasProxySection = false;
    let inProxySection = false;

    for (const line of lines) {
        if (!line || line.startsWith('#') || line.startsWith('//') || line.startsWith(';')) continue;
        const secMatch = line.match(/^\[(.+)\]$/);
        if (secMatch) {
            const secName = secMatch[1].trim().toLowerCase();
            if (secName === 'proxy' || secName === 'server_local') {
                hasProxySection = true;
                inProxySection = true;
            } else {
                inProxySection = false;
            }
            continue;
        }
        if (hasProxySection && inProxySection && line.includes('=') && proxyLinePattern.test(line)) {
            return line;
        }
    }

    if (hasProxySection) return null;

    for (const line of lines) {
        if (
            !line ||
            line.startsWith('#') ||
            line.startsWith('//') ||
            line.startsWith(';') ||
            /^\[.*\]$/.test(line)
        ) {
            continue;
        }
        if (line.includes('=') && proxyLinePattern.test(line)) {
            return line;
        }
    }

    return null;
}

/**
 * 判断是否可能是 Base64 编码的订阅
 */
function isLikelyBase64(str: string): boolean {
    // 先去除首尾空白字符
    const trimmed = str.trim();
    // 简单的正则判断 Base64 字符集 (支持 URL-Safe Base64 的 - 与 _)
    if (!/^[A-Za-z0-9+/_\-=\s]+$/.test(trimmed)) return false;
    if (trimmed.length < 16) return false;

    try {
        let sanitized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
        while (sanitized.length % 4) sanitized += '=';
        const decoded = Base64.decode(sanitized).trim();
        if (!decoded) return false;
        // 解码后检测是否包含常见订阅协议头、Clash YAML、JSON 或 INI 配置
        if (
            /^(ss|ssr|vmess|vless|trojan|hysteria2|hysteria|hy2|tuic|anytls|snell|wg|wireguard|socks|http|https|naive|naive\+https|naive\+http|ssh|mieru|juicity|sudoku|trusttunnel|tt):\/\//im.test(
                decoded
            )
        ) {
            return true;
        }
        if (/^(proxies:|proxy-groups:|\[Proxy\]|\[server_local\])/im.test(decoded)) {
            return true;
        }
        if (
            (decoded.startsWith('{') && (decoded.includes('"outbounds"') || decoded.includes('"servers"'))) ||
            getFirstPlatformLine(decoded) !== null
        ) {
            return true;
        }
        return false;
    } catch {
        return false;
    }
}
