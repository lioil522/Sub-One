/**
 * Sub-One XHTTP / SplitHTTP Options Helpers
 *
 * 统一处理三种 XHTTP 参数命名风格的互转，确保 URI / ClashMeta / Xray JSON 之间无损：
 * - Xray `xhttpSettings`：camelCase（如 xPaddingObfsMode / sessionIDPlacement / scMaxEachPostBytes）
 * - Mihomo `xhttp-opts`：kebab-case（如 x-padding-obfs-mode / session-placement / sc-max-each-post-bytes）
 * - 内部 IR `ProxyNode['xhttp-opts']`：以 kebab-case 为准，另用 `_extra` 保留 URI 原始 extra JSON
 */
import type { XhttpOptions } from './types';

// ============================================================================
// 字段映射表
// ============================================================================

/**
 * [Xray camelCase, Mihomo kebab-case]
 * 顺序与 Xray SplitHTTPConfig 定义一致
 */
export const XHTTP_FIELD_MAP: ReadonlyArray<readonly [string, string]> = [
    ['host', 'host'],
    ['path', 'path'],
    ['mode', 'mode'],
    ['headers', 'headers'],
    ['xPaddingBytes', 'x-padding-bytes'],
    ['xPaddingObfsMode', 'x-padding-obfs-mode'],
    ['xPaddingKey', 'x-padding-key'],
    ['xPaddingHeader', 'x-padding-header'],
    ['xPaddingPlacement', 'x-padding-placement'],
    ['xPaddingMethod', 'x-padding-method'],
    ['uplinkHTTPMethod', 'uplink-http-method'],
    ['sessionIDPlacement', 'session-placement'],
    ['sessionIDKey', 'session-key'],
    ['sessionIDTable', 'session-table'],
    ['sessionIDLength', 'session-length'],
    ['seqPlacement', 'seq-placement'],
    ['seqKey', 'seq-key'],
    ['uplinkDataPlacement', 'uplink-data-placement'],
    ['uplinkDataKey', 'uplink-data-key'],
    ['uplinkChunkSize', 'uplink-chunk-size'],
    ['noGRPCHeader', 'no-grpc-header'],
    ['noSSEHeader', 'no-sse-header'],
    ['scMaxEachPostBytes', 'sc-max-each-post-bytes'],
    ['scMinPostsIntervalMs', 'sc-min-posts-interval-ms'],
    ['scMaxBufferedPosts', 'sc-max-buffered-posts'],
    ['scStreamUpServerSecs', 'sc-stream-up-server-secs'],
    ['serverMaxHeaderBytes', 'server-max-header-bytes'],
    ['maxReceiveBufferPerStream', 'max-receive-buffer-per-stream'],
    ['xmux', 'reuse-settings'],
    ['downloadSettings', 'download-settings']
];

/** XMUX (reuse-settings) 子字段映射 */
export const XHTTP_XMUX_FIELD_MAP: ReadonlyArray<readonly [string, string]> = [
    ['maxConcurrency', 'max-concurrency'],
    ['maxConnections', 'max-connections'],
    ['cMaxReuseTimes', 'c-max-reuse-times'],
    ['hMaxRequestTimes', 'h-max-request-times'],
    ['hMaxReusableSecs', 'h-max-reusable-secs'],
    ['hKeepAlivePeriod', 'h-keep-alive-period']
];

const CAMEL_TO_KEBAB = new Map<string, string>(XHTTP_FIELD_MAP.map(([c, k]) => [c, k]));
const KEBAB_TO_CAMEL = new Map<string, string>(XHTTP_FIELD_MAP.map(([c, k]) => [k, c]));

const XMUX_CAMEL_TO_KEBAB = new Map<string, string>(XHTTP_XMUX_FIELD_MAP.map(([c, k]) => [c, k]));
const XMUX_KEBAB_TO_CAMEL = new Map<string, string>(XHTTP_XMUX_FIELD_MAP.map(([c, k]) => [k, c]));

/** Mihomo 实际支持的 xhttp-opts 字段（含基础字段） */
export const XHTTP_MIHOMO_KEYS: ReadonlySet<string> = new Set<string>(
    XHTTP_FIELD_MAP.map(([, k]) => k)
);

/**
 * 把任意 key 归一化为内部 kebab-case key。
 * 已支持 camelCase（Xray）与 kebab-case（Mihomo）；无法识别返回 null。
 */
export function normalizeXhttpKey(key: string, kind: 'field' | 'xmux' = 'field'): string | null {
    // 已是内部 kebab-case key
    if (kind === 'xmux') {
        if (XMUX_KEBAB_TO_CAMEL.has(key)) return key;
        return XMUX_CAMEL_TO_KEBAB.get(key) || null;
    }
    if (KEBAB_TO_CAMEL.has(key)) return key;
    return CAMEL_TO_KEBAB.get(key) || null;
}

/**
 * 解析 `extra` 参数：支持 JSON 字符串或对象。
 * 解析失败返回 null。
 */
export function parseXhttpExtra(extra: unknown): Record<string, any> | null {
    if (!extra) return null;
    if (typeof extra === 'object' && !Array.isArray(extra)) {
        return extra as Record<string, any>;
    }
    if (typeof extra !== 'string') return null;
    const raw = extra.trim();
    if (!raw) return null;
    // 兼容未 decode 的 JSON 或已经 decode 的 JSON
    for (const candidate of [raw]) {
        try {
            const parsed = JSON.parse(candidate);
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                return parsed as Record<string, any>;
            }
        } catch {
            /* ignore */
        }
    }
    return null;
}

/**
 * 把 Xray xhttpSettings / extra JSON（camelCase）或 Mihomo xhttp-opts（kebab-case）
 * 归一化为内部 xhttp-opts（kebab-case）。
 *
 * - 未知字段原样保留（放回原始 key），避免丢参数
 * - headers 中的 host 同步到 host（若未显式提供）
 * - downloadSettings 递归转换
 */
export function xhttpSettingsToOpts(settings: Record<string, any>): Record<string, any> {
    const opts: Record<string, any> = {};
    if (!settings || typeof settings !== 'object') return opts;

    for (const [rawKey, value] of Object.entries(settings)) {
        if (value === undefined || value === null) continue;

        if (rawKey === 'xmux' || rawKey === 'reuse-settings') {
            if (value && typeof value === 'object' && !Array.isArray(value)) {
                const reuse: Record<string, any> = {};
                for (const [xk, xv] of Object.entries(value as Record<string, any>)) {
                    if (xv === undefined || xv === null) continue;
                    const nk = XMUX_CAMEL_TO_KEBAB.get(xk) || xk;
                    reuse[nk] = xv;
                }
                opts['reuse-settings'] = reuse;
            }
            continue;
        }

        if (rawKey === 'downloadSettings' || rawKey === 'download-settings') {
            if (value && typeof value === 'object' && !Array.isArray(value)) {
                opts['download-settings'] = convertDownloadSettings(value as Record<string, any>);
            }
            continue;
        }

        if (rawKey === 'h2Params' || rawKey === 'h2-params' || rawKey === 'extra') {
            // 未在 Mihomo 中定义，保留原始结构
            opts[rawKey] = value;
            continue;
        }

        const mapped = CAMEL_TO_KEBAB.get(rawKey) || (KEBAB_TO_CAMEL.has(rawKey) ? rawKey : null);
        if (mapped) {
            opts[mapped] = value;
        } else {
            // 未知扩展字段原样保留
            opts[rawKey] = value;
        }
    }

    if (!opts.host) {
        const headerHost = opts.headers?.Host ?? opts.headers?.host;
        if (headerHost) {
            opts.host = Array.isArray(headerHost) ? headerHost[0] : headerHost;
        }
    }

    return opts;
}

/**
 * 将 download-settings 中的嵌套配置转换为 kebab-case
 */
function convertDownloadSettings(ds: Record<string, any>): Record<string, any> {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(ds)) {
        if (v === undefined || v === null) continue;
        if (k === 'xhttpSettings' || k === 'xhttp-opts') {
            out['xhttp-opts'] = xhttpSettingsToOpts(v as Record<string, any>);
        } else if (k === 'tlsSettings' || k === 'realitySettings') {
            out[k] = v;
        } else {
            out[k] = v;
        }
    }
    // 统一常见字段
    if (ds.server && !out.server) out.server = ds.server;
    return out;
}

/**
 * 将内部 xhttp-opts（kebab-case，含扩展字段）还原为 Xray xhttpSettings（camelCase）。
 * `includeCore=false` 时不包含 host/path/mode/headers（用于生成 URI `extra`）。
 */
export function optsToXhttpSettings(opts: Record<string, any>, includeCore: boolean = true): Record<string, any> {
    const out: Record<string, any> = {};
    if (!opts || typeof opts !== 'object') return out;

    const coreKeys = new Set(['host', 'path', 'mode', 'headers']);

    for (const [rawKey, value] of Object.entries(opts)) {
        if (value === undefined || value === null) continue;
        if (rawKey.startsWith('_')) continue;
        if (rawKey === 'xmux' || rawKey === 'reuse-settings') {
            const reuse = opts['reuse-settings'] ?? opts.xmux;
            if (reuse && typeof reuse === 'object') {
                const xmux: Record<string, any> = {};
                for (const [xk, xv] of Object.entries(reuse as Record<string, any>)) {
                    if (xv === undefined || xv === null) continue;
                    xmux[XMUX_KEBAB_TO_CAMEL.get(xk) || xk] = xv;
                }
                if (Object.keys(xmux).length > 0) out.xmux = xmux;
            }
            continue;
        }
        if (rawKey === 'download-settings') {
            if (value && typeof value === 'object') {
                out.downloadSettings = convertToXrayDownloadSettings(value as Record<string, any>);
            }
            continue;
        }
        if (rawKey === 'h2-params' || rawKey === 'extra') {
            out[rawKey] = value;
            continue;
        }

        const camel = KEBAB_TO_CAMEL.get(rawKey);
        if (camel) {
            if (!includeCore && coreKeys.has(rawKey)) continue;
            out[camel] = value;
        } else {
            // 未知字段：原样输出（可能本身就是 camelCase）
            out[rawKey] = value;
        }
    }

    return out;
}

function convertToXrayDownloadSettings(ds: Record<string, any>): Record<string, any> {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(ds)) {
        if (v === undefined || v === null) continue;
        if (k === 'xhttp-opts' && v && typeof v === 'object') {
            out.xhttpSettings = optsToXhttpSettings(v as Record<string, any>);
        } else if (k === 'reality-opts' && v && typeof v === 'object') {
            const r = v as Record<string, any>;
            out.realitySettings = {
                ...(r['server-name'] || r.serverName ? { serverName: r['server-name'] || r.serverName } : {}),
                ...(r['public-key'] ? { publicKey: r['public-key'] } : {}),
                ...(r['short-id'] ? { shortId: r['short-id'] } : {}),
                ...(r['client-fingerprint'] ? { fingerprint: r['client-fingerprint'] } : {})
            };
        } else if (k === 'tls') {
            out.tls = v;
        } else if (k === 'servername') {
            out.serverName = v;
        } else if (k === 'skip-cert-verify') {
            out.allowInsecure = v;
        } else if (k === 'client-fingerprint') {
            out.fingerprint = v;
        } else {
            out[k] = v;
        }
    }
    return out;
}

/**
 * 从 xhttp-opts 中提取 URI `extra` 需要的扩展字段（camelCase，不含 host/path/mode/headers）。
 * 若没有任何扩展字段返回 undefined。
 */
export function extractExtraFromOpts(opts: Record<string, any> | undefined): Record<string, any> | undefined {
    if (!opts || typeof opts !== 'object') return undefined;
    const extra = optsToXhttpSettings(opts, false);
    // 过滤掉空对象
    const cleaned: Record<string, any> = {};
    for (const [k, v] of Object.entries(extra)) {
        if (v === undefined || v === null) continue;
        if (typeof v === 'object' && !Array.isArray(v) && Object.keys(v as object).length === 0) continue;
        cleaned[k] = v;
    }
    return Object.keys(cleaned).length > 0 ? cleaned : undefined;
}

/**
 * 将 URI `extra` 展开到节点的 `xhttp-opts` 与 `_extra`。
 * 这是 URI 导入路径保证“导入成功且参数不丢”的核心逻辑。
 */
export function applyXhttpExtra(node: Record<string, any>, rawExtra: unknown): boolean {
    const extraObj = parseXhttpExtra(rawExtra);
    if (!extraObj) {
        if (typeof rawExtra === 'string' && rawExtra.trim()) {
            // 不能解析为 JSON：原样保留，避免丢失
            node._extra = rawExtra;
        }
        return false;
    }

    // 保留原始字符串/对象用于 URI 往返
    node._extra = typeof rawExtra === 'string' ? rawExtra : rawExtra;

    const current = (node['xhttp-opts'] && typeof node['xhttp-opts'] === 'object'
        ? { ...(node['xhttp-opts'] as Record<string, any>) }
        : {}) as Record<string, any>;

    const mapped = xhttpSettingsToOpts(extraObj);
    const merged: Record<string, any> = { ...mapped, ...current };

    // current 中已有值的字段优先保留（例如 URI 显式 mode/host/path）
    for (const key of Object.keys(current)) {
        if (current[key] !== undefined && current[key] !== '') {
            merged[key] = current[key];
        }
    }

    node['xhttp-opts'] = merged;
    return true;
}

/**
 * 为节点补全 xhttp-opts 的别名（reuse-settings <-> xmux），
 * 保证 Loon（使用 xmux）与 ClashMeta（使用 reuse-settings）都能读到。
 */
export function syncXhttpAliases(opts: Record<string, any>): void {
    if (!opts || typeof opts !== 'object') return;
    if (opts['reuse-settings'] && !opts.xmux) {
        opts.xmux = opts['reuse-settings'];
    } else if (opts.xmux && !opts['reuse-settings']) {
        opts['reuse-settings'] = opts.xmux;
    }
    // 注意：不在这里补 headers.Host，避免改变既有 IR 结构的期望值；
    // 需要 headers 的转换器（ClashMeta/Xray/Singbox）在输出时按需补全。
}

/**
 * 过滤出 Mihomo 支持的 xhttp-opts 字段（去除内部别名与未知字段）
 */
export function filterMihomoXhttpOpts(opts: Record<string, any>): Record<string, any> {
    const out: Record<string, any> = {};
    if (!opts || typeof opts !== 'object') return out;

    for (const [k, v] of Object.entries(opts)) {
        if (v === undefined || v === null) continue;
        if (k === 'xmux') continue; // Loon 内部别名，Mihomo 用 reuse-settings
        if (k === 'h2-params' || k === 'extra') continue; // Mihomo 未定义
        if (k === 'sc-max-buffered-posts' || k === 'sc-stream-up-server-secs' || k === 'server-max-header-bytes') {
            // Mihomo 未定义，忽略
            continue;
        }
        if (!XHTTP_MIHOMO_KEYS.has(k)) continue;
        out[k] = v;
    }
    return out;
}

/**
 * 将 xhttp-opts 转为 Xray xhttpSettings（用于 Xray JSON 导出）
 */
export function optsToXrayXhttpSettings(opts: Record<string, any>): Record<string, any> {
    const settings = optsToXhttpSettings(opts, true);
    return settings;
}

/** 判断节点是否为 xhttp 传输 */
export function isXhttpNode(node: { network?: string; 'xhttp-opts'?: any }): boolean {
    return (
        node.network === 'xhttp' ||
        node.network === 'splithttp' ||
        (!node.network && !!node['xhttp-opts'])
    );
}

/**
 * 规范化单个 XHTTP 字段值：布尔字符串等转为对应类型（主要用于 URI / 配置文件解析）
 */
export function coerceXhttpOptionValue(key: string, value: any): any {
    if (value === null || value === undefined) return value;
    const boolKeys = new Set([
        'x-padding-obfs-mode',
        'no-grpc-header',
        'no-sse-header'
    ]);
    if (boolKeys.has(key)) {
        if (typeof value === 'boolean') return value;
        if (typeof value === 'string') return /^(?:true|1|yes)$/i.test(value.trim());
        return !!value;
    }
    return value;
}

export type { XhttpOptions };
