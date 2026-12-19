import yaml from 'js-yaml';
import { describe, expect, it } from 'vitest';

import { convert, detectFormat, parse } from '../../index';

/**
 * 已脱敏的 VLESS + TLS + XHTTP(stream-one) + extra(xPadding*) 测试样例
 */
const XHTTP_URI =
    'vless://11111111-2222-3333-4444-555555555555@203.0.113.40:443?encryption=none&security=tls&sni=xhttp.example.com&fp=chrome&type=xhttp&host=xhttp.example.com&path=%2F&mode=stream-one&extra=%7B%22xPaddingObfsMode%22%3Atrue%2C%22xPaddingMethod%22%3A%22tokenish%22%2C%22xPaddingPlacement%22%3A%22queryInHeader%22%2C%22xPaddingHeader%22%3A%22a1b2c3%22%2C%22xPaddingKey%22%3A%22_k3y_000%22%7D#%E4%BC%98%E9%80%89IP';

const EXPECTED_EXTRA = {
    xPaddingObfsMode: true,
    xPaddingMethod: 'tokenish',
    xPaddingPlacement: 'queryInHeader',
    xPaddingHeader: 'a1b2c3',
    xPaddingKey: '_k3y_000'
};

function readExtraFromUri(uri: string): Record<string, any> | null {
    const query = uri.split('?')[1]?.split('#')[0] || '';
    const params = new URLSearchParams(query);
    const extra = params.get('extra');
    return extra ? JSON.parse(extra) : null;
}

describe('XHTTP (VLESS + XHTTP URI / ClashMeta / Xray JSON)', () => {
    it('keeps xhttp parameters from URI extra instead of dropping them', () => {
        const nodes = parse(XHTTP_URI);
        expect(nodes).toHaveLength(1);

        const node = nodes[0];
        expect(node.type).toBe('vless');
        expect(node.network).toBe('xhttp');
        expect(node.tls).toBe(true);
        expect(node.sni).toBe('xhttp.example.com');
        expect(node['client-fingerprint']).toBe('chrome');

        // mode / path / host 来自 URI 查询参数
        const xopts = node['xhttp-opts'] as Record<string, any>;
        expect(xopts).toBeTruthy();
        expect(xopts.mode).toBe('stream-one');
        expect(xopts.path).toBe('/');
        expect(xopts.host).toBe('xhttp.example.com');

        // extra 展开为 kebab-case 字段
        expect(xopts['x-padding-obfs-mode']).toBe(true);
        expect(xopts['x-padding-method']).toBe('tokenish');
        expect(xopts['x-padding-placement']).toBe('queryInHeader');
        expect(xopts['x-padding-header']).toBe('a1b2c3');
        expect(xopts['x-padding-key']).toBe('_k3y_000');

        // 原始 extra 字符串仍保留
        expect(JSON.parse(node._extra as string)).toEqual(EXPECTED_EXTRA);
    });

    it('round-trips URI -> IR -> URI without losing extra', async () => {
        const nodes = parse(XHTTP_URI);
        const uri = (await convert(nodes, 'URI')).trim();

        expect(uri.startsWith('vless://')).toBe(true);
        const query = uri.split('?')[1]?.split('#')[0] || '';
        const params = new URLSearchParams(query);
        expect(params.get('type')).toBe('xhttp');
        expect(params.get('mode')).toBe('stream-one');
        expect(params.get('security')).toBe('tls');

        const extra = readExtraFromUri(uri);
        expect(extra).toEqual(EXPECTED_EXTRA);

        // 再次解析保持稳定
        const again = parse(uri);
        expect((again[0]['xhttp-opts'] as any)['x-padding-key']).toBe('_k3y_000');
    });

    it('round-trips URI -> ClashMeta -> URI without losing extra', async () => {
        const nodes = parse(XHTTP_URI);
        const clashText = await convert(nodes, 'ClashMeta');
        const clash = yaml.load(clashText) as { proxies: any[] };
        const proxy = clash.proxies[0];
        expect(proxy.type).toBe('vless');
        expect(proxy.network).toBe('xhttp');

        const xopts = proxy['xhttp-opts'];
        expect(xopts['x-padding-obfs-mode']).toBe(true);
        expect(xopts['x-padding-method']).toBe('tokenish');
        expect(xopts['x-padding-placement']).toBe('queryInHeader');
        expect(xopts['x-padding-header']).toBe('a1b2c3');
        expect(xopts['x-padding-key']).toBe('_k3y_000');

        // ClashMeta 文本再解析 -> URI
        const reparsed = parse(clashText);
        const uri = (await convert(reparsed, 'URI')).trim();
        expect(readExtraFromUri(uri)).toEqual(EXPECTED_EXTRA);
    });

    it.each(['stream-one', 'stream-up', 'packet-up', 'auto'])(
        'preserves XHTTP mode=%s across URI / ClashMeta / Xray JSON',
        async (mode) => {
            const uri = XHTTP_URI.replace('mode=stream-one', `mode=${mode}`);
            const nodes = parse(uri);
            const xopts = nodes[0]['xhttp-opts'] as Record<string, any>;
            expect(xopts.mode).toBe(mode);

            const clash = yaml.load(await convert(nodes, 'ClashMeta')) as { proxies: any[] };
            expect(clash.proxies[0]['xhttp-opts'].mode).toBe(mode);

            const xray = JSON.parse(await convert(nodes, 'Xray'));
            expect(xray.streamSettings.network).toBe('xhttp');
            expect(xray.streamSettings.xhttpSettings.mode).toBe(mode);

            const backUri = (await convert(parse(await convert(nodes, 'URI')), 'URI')).trim();
            expect(backUri).toContain(`mode=${mode}`);
        }
    );

    it('exports full xhttpSettings (camelCase) in Xray JSON', async () => {
        const nodes = parse(XHTTP_URI);
        const raw = await convert(nodes, 'Xray');
        const outbound = JSON.parse(raw);

        expect(outbound.protocol).toBe('vless');
        expect(outbound.tag).toBeTruthy();

        const stream = outbound.streamSettings;
        expect(stream.network).toBe('xhttp');
        expect(stream.security).toBe('tls');
        expect(stream.tlsSettings.serverName).toBe('xhttp.example.com');
        expect(stream.tlsSettings.fingerprint).toBe('chrome');

        expect(stream.xhttpSettings).toMatchObject({
            mode: 'stream-one',
            path: '/',
            host: 'xhttp.example.com',
            xPaddingObfsMode: true,
            xPaddingMethod: 'tokenish',
            xPaddingPlacement: 'queryInHeader',
            xPaddingHeader: 'a1b2c3',
            xPaddingKey: '_k3y_000'
        });
    });

    it('re-parsing exported Xray JSON keeps xhttp-opts identical', async () => {
        const nodes = parse(XHTTP_URI);
        const original = nodes[0]['xhttp-opts'] as Record<string, any>;

        const exported = await convert(nodes, 'Xray');
        const reparsed = parse(exported);
        expect(reparsed).toHaveLength(1);
        expect(reparsed[0].network).toBe('xhttp');

        const round = reparsed[0]['xhttp-opts'] as Record<string, any>;
        expect(round.mode).toBe(original.mode);
        expect(round.path).toBe(original.path);
        expect(round['x-padding-obfs-mode']).toBe(true);
        expect(round['x-padding-method']).toBe('tokenish');
        expect(round['x-padding-placement']).toBe('queryInHeader');
        expect(round['x-padding-header']).toBe('a1b2c3');
        expect(round['x-padding-key']).toBe('_k3y_000');
    });

    it('keeps xhttp extra for Trojan and VMess URIs too', () => {
        const trojan =
            'trojan://secret@t.example.com:443?security=tls&type=xhttp&mode=packet-up&path=%2Ftp&host=t.example.com&extra=%7B%22xPaddingObfsMode%22%3Atrue%2C%22xPaddingMethod%22%3A%22tokenish%22%7D#Trojan-XHTTP';
        const trojanNode = parse(trojan)[0];
        expect(trojanNode.network).toBe('xhttp');
        expect((trojanNode['xhttp-opts'] as any)['x-padding-obfs-mode']).toBe(true);

        const vmessObj = {
            v: '2',
            ps: 'VMess-XHTTP',
            add: 'v.example.com',
            port: '443',
            id: '11111111-1111-1111-1111-111111111111',
            aid: '0',
            scy: 'auto',
            net: 'xhttp',
            type: 'none',
            host: 'v.example.com',
            path: '/vm',
            tls: 'tls',
            sni: 'v.example.com',
            extra: JSON.stringify({ xPaddingObfsMode: true, xPaddingKey: '_k' })
        };
        const vmessUri = `vmess://${Buffer.from(JSON.stringify(vmessObj)).toString('base64')}`;
        const vmessNode = parse(vmessUri)[0];
        expect(vmessNode.network).toBe('xhttp');
        expect((vmessNode['xhttp-opts'] as any)['x-padding-key']).toBe('_k');
    });
});

describe('Xray JSON import / export', () => {
    const fullConfig = {
        log: { loglevel: 'warning' },
        inbounds: [
            {
                listen: '127.0.0.1',
                port: 10808,
                protocol: 'socks',
                settings: { auth: 'noauth', udp: true }
            }
        ],
        outbounds: [
            {
                tag: 'vless-xhttp',
                protocol: 'vless',
                settings: {
                    vnext: [
                        {
                            address: '203.0.113.40',
                            port: 443,
                            users: [
                                {
                                    id: '11111111-2222-3333-4444-555555555555',
                                    encryption: 'none',
                                    flow: 'xtls-rprx-vision'
                                }
                            ]
                        }
                    ]
                },
                streamSettings: {
                    network: 'xhttp',
                    security: 'tls',
                    tlsSettings: {
                        serverName: 'xhttp.example.com',
                        allowInsecure: false,
                        fingerprint: 'chrome',
                        alpn: ['h2', 'http/1.1']
                    },
                    xhttpSettings: {
                        host: 'xhttp.example.com',
                        path: '/',
                        mode: 'stream-one',
                        xPaddingObfsMode: true,
                        xPaddingMethod: 'tokenish',
                        xPaddingPlacement: 'queryInHeader',
                        xPaddingHeader: 'a1b2c3',
                        xPaddingKey: '_k3y_000',
                        scMaxEachPostBytes: '500000-1000000',
                        xmux: { maxConcurrency: '16-32', hKeepAlivePeriod: 30 }
                    }
                }
            },
            {
                tag: 'vmess-ws',
                protocol: 'vmess',
                settings: {
                    vnext: [
                        {
                            address: 'vm.example.com',
                            port: 443,
                            users: [
                                { id: '22222222-2222-2222-2222-222222222222', alterId: 0, security: 'auto' }
                            ]
                        }
                    ]
                },
                streamSettings: {
                    network: 'ws',
                    security: 'tls',
                    tlsSettings: { serverName: 'vm.example.com' },
                    wsSettings: { path: '/ws', host: 'cdn.example.com' }
                }
            },
            {
                tag: 'trojan-reality',
                protocol: 'trojan',
                settings: {
                    servers: [
                        { address: 'tr.example.com', port: 443, password: 'secret' }
                    ]
                },
                streamSettings: {
                    network: 'xhttp',
                    security: 'reality',
                    realitySettings: {
                        serverName: 'www.microsoft.com',
                        publicKey: 'pub-key',
                        shortId: 'ab12',
                        fingerprint: 'chrome',
                        spiderX: '/'
                    },
                    splithttpSettings: {
                        path: '/tr',
                        mode: 'stream-up',
                        host: 'tr.example.com',
                        xPaddingObfsMode: false
                    }
                }
            },
            {
                tag: 'direct',
                protocol: 'freedom'
            }
        ]
    };

    const xrayJson = JSON.stringify(fullConfig, null, 2);

    it('detects Xray JSON configs', () => {
        expect(detectFormat(xrayJson)).toBe('xray');
        expect(detectFormat(JSON.stringify({ outbounds: [{ protocol: 'vless', settings: {} }] }))).toBe(
            'xray'
        );
        // sing-box 仍被正确识别
        expect(detectFormat(JSON.stringify({ outbounds: [{ type: 'vless' }] }))).toBe('singbox');
        expect(detectFormat(JSON.stringify({ endpoints: [{ type: 'wireguard' }] }))).toBe(
            'singbox'
        );
    });

    it('imports a full Xray config and keeps every xhttp parameter', () => {
        const nodes = parse(xrayJson);
        // freedom 出站被跳过
        expect(nodes).toHaveLength(3);
        expect(nodes.map((n) => n.type)).toEqual(['vless', 'vmess', 'trojan']);

        const vless = nodes[0];
        expect(vless.name).toBe('vless-xhttp');
        expect(vless.server).toBe('203.0.113.40');
        expect(vless.port).toBe(443);
        expect(vless.uuid).toBe('11111111-2222-3333-4444-555555555555');
        expect(vless.flow).toBe('xtls-rprx-vision');
        expect(vless.network).toBe('xhttp');
        expect(vless.tls).toBe(true);
        expect(vless.sni).toBe('xhttp.example.com');
        expect(vless.alpn).toEqual(['h2', 'http/1.1']);
        expect(vless.rawConfig).toBeTruthy();

        const xopts = vless['xhttp-opts'] as Record<string, any>;
        expect(xopts['x-padding-obfs-mode']).toBe(true);
        expect(xopts['x-padding-method']).toBe('tokenish');
        expect(xopts['x-padding-placement']).toBe('queryInHeader');
        expect(xopts['x-padding-header']).toBe('a1b2c3');
        expect(xopts['x-padding-key']).toBe('_k3y_000');
        expect(xopts['sc-max-each-post-bytes']).toBe('500000-1000000');
        expect(xopts['reuse-settings']).toMatchObject({
            'max-concurrency': '16-32',
            'h-keep-alive-period': 30
        });
        expect(xopts.xmux).toBeTruthy();

        // ws + tls
        const vmess = nodes[1];
        expect(vmess.type).toBe('vmess');
        expect(vmess.network).toBe('ws');
        expect(vmess.sni).toBe('vm.example.com');
        expect(vmess.cipher).toBe('auto');

        // reality + splithttpSettings（旧字段名仍兼容）
        const trojan = nodes[2];
        expect(trojan.type).toBe('trojan');
        expect(trojan.password).toBe('secret');
        expect(trojan.network).toBe('xhttp');
        expect(trojan['reality-opts']).toMatchObject({
            'public-key': 'pub-key',
            'short-id': 'ab12'
        });
        expect((trojan['xhttp-opts'] as any).mode).toBe('stream-up');
        expect((trojan['xhttp-opts'] as any)['x-padding-obfs-mode']).toBe(false);
    });

    it('exports standard Xray config and round-trips xhttp parameters', async () => {
        const nodes = parse(xrayJson);
        const out = await convert(nodes, 'Xray');
        const cfg = JSON.parse(out);
        expect(Array.isArray(cfg.outbounds)).toBe(true);
        expect(cfg.inbounds?.[0]?.protocol).toBe('socks');
        expect(cfg.outbounds).toHaveLength(3);

        const vless = cfg.outbounds[0];
        expect(vless.protocol).toBe('vless');
        expect(vless.settings.vnext[0].users[0].id).toBe('11111111-2222-3333-4444-555555555555');
        expect(vless.settings.vnext[0].users[0].flow).toBe('xtls-rprx-vision');
        expect(vless.streamSettings.network).toBe('xhttp');
        expect(vless.streamSettings.security).toBe('tls');
        expect(vless.streamSettings.xhttpSettings).toMatchObject({
            mode: 'stream-one',
            path: '/',
            host: 'xhttp.example.com',
            xPaddingObfsMode: true,
            xPaddingMethod: 'tokenish',
            xPaddingPlacement: 'queryInHeader',
            xPaddingHeader: 'a1b2c3',
            xPaddingKey: '_k3y_000',
            scMaxEachPostBytes: '500000-1000000'
        });
        expect(vless.streamSettings.xhttpSettings.xmux).toMatchObject({
            maxConcurrency: '16-32',
            hKeepAlivePeriod: 30
        });

        // 导出后再导入，关键参数完全一致
        const again = parse(out);
        expect(again).toHaveLength(3);
        const againOpts = again[0]['xhttp-opts'] as Record<string, any>;
        for (const key of [
            'x-padding-obfs-mode',
            'x-padding-method',
            'x-padding-placement',
            'x-padding-header',
            'x-padding-key',
            'sc-max-each-post-bytes',
            'mode',
            'path',
            'host'
        ]) {
            expect(againOpts[key]).toEqual((nodes[0]['xhttp-opts'] as any)[key]);
        }
        expect(againOpts['reuse-settings']).toMatchObject({
            'max-concurrency': '16-32',
            'h-keep-alive-period': 30
        });
        expect(again[2]['reality-opts']).toMatchObject({
            'public-key': 'pub-key',
            'short-id': 'ab12'
        });
    });

    it('exports raw JSON preserving original imported structure', async () => {
        const nodes = parse(xrayJson);
        const raw = await convert(nodes, 'JSON');
        const obj = JSON.parse(raw);
        expect(obj.outbounds).toHaveLength(3);
        // 原始 outbound 被完整还原（包含原始 camelCase 与未知字段）
        expect(obj.outbounds[0]).toEqual(fullConfig.outbounds[0]);
        expect(obj.outbounds[2]).toEqual(fullConfig.outbounds[2]);
    });

    it('falls back to building an outbound when rawConfig is absent', async () => {
        const nodes = parse(XHTTP_URI);
        const raw = await convert(nodes, 'JSON');
        const obj = JSON.parse(raw);
        expect(obj.protocol).toBe('vless');
        expect(obj.streamSettings.xhttpSettings.xPaddingKey).toBe('_k3y_000');
    });

    it('supports single-node array / bare outbound Xray JSON inputs', () => {
        const arr = JSON.stringify([fullConfig.outbounds[0], fullConfig.outbounds[1]]);
        expect(detectFormat(arr)).toBe('xray');
        expect(parse(arr)).toHaveLength(2);

        const bare = JSON.stringify(fullConfig.outbounds[0]);
        expect(detectFormat(bare)).toBe('xray');
        expect(parse(bare)).toHaveLength(1);
    });
});
