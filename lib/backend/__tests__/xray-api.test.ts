import { describe, expect, it } from 'vitest';

import { handleApiRequest } from '../api/handlers';
import { KV_KEY_PROFILES, KV_KEY_SETTINGS, KV_KEY_SUBS } from '../config/constants';
import { handleSubRequest } from '../subscription/handler';
import { createUser } from '../services/users';
import { generateSecureToken, COOKIE_NAME } from '../api/auth';

const XHTTP_URI =
    'vless://11111111-2222-3333-4444-555555555555@203.0.113.40:443?encryption=none&security=tls&sni=xhttp.example.com&fp=chrome&type=xhttp&host=xhttp.example.com&path=%2F&mode=stream-one&extra=%7B%22xPaddingObfsMode%22%3Atrue%2C%22xPaddingMethod%22%3A%22tokenish%22%2C%22xPaddingPlacement%22%3A%22queryInHeader%22%2C%22xPaddingHeader%22%3A%22a1b2c3%22%2C%22xPaddingKey%22%3A%22_k3y_000%22%7D#%E4%BC%98%E9%80%89IP';

function createMockEnv(store: Map<string, any>): any {
    return {
        SUB_ONE_KV: {
            get: async (k: string, type?: string) => {
                const val = store.get(k);
                if (val === undefined) return null;
                return type === 'json' ? JSON.parse(val) : val;
            },
            put: async (k: string, v: string) => {
                store.set(k, v);
            },
            delete: async (k: string) => {
                store.delete(k);
            }
        }
    };
}

describe('Xray JSON API & subscription endpoints', () => {
    it('POST /api/convert converts nodes into Xray JSON / raw JSON / URI', async () => {
        const store = new Map<string, any>();
        const env = createMockEnv(store);
        const admin = await createUser(env, 'admin', 'adminPassword123', 'admin');
        const token = await generateSecureToken(env, admin.id, admin.username);

        const call = async (body: any) => {
            const res = await handleApiRequest(
                new Request('http://localhost/api/convert', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        Cookie: `${COOKIE_NAME}=${token}`
                    },
                    body: JSON.stringify(body)
                }),
                env
            );
            return { res, text: await res.text() };
        };

        // content -> Xray 单节点出站
        const fromContent = await call({ content: XHTTP_URI, target: 'xray' });
        expect(fromContent.res.status).toBe(200);
        const outbound = JSON.parse(fromContent.text);
        expect(outbound.protocol).toBe('vless');
        expect(outbound.streamSettings.network).toBe('xhttp');
        expect(outbound.streamSettings.xhttpSettings.xPaddingKey).toBe('_k3y_000');

        // nodes -> Xray 多节点完整配置
        const nodes = [
            {
                id: 'n1',
                type: 'vless',
                name: 'node-1',
                server: '1.2.3.4',
                port: 443,
                uuid: '11111111-2222-3333-4444-555555555555',
                tls: true,
                sni: 'a.example.com',
                network: 'xhttp',
                'xhttp-opts': {
                    mode: 'stream-up',
                    path: '/x',
                    host: 'a.example.com',
                    'x-padding-key': '_k'
                }
            },
            {
                id: 'n2',
                type: 'trojan',
                name: 'node-2',
                server: '5.6.7.8',
                port: 443,
                password: 'secret',
                tls: true,
                sni: 'b.example.com'
            }
        ];

        const multi = await call({ nodes, target: 'Xray', outbounds: true });
        expect(multi.res.status).toBe(200);
        const cfg = JSON.parse(multi.text);
        expect(cfg.outbounds).toHaveLength(2);
        expect(cfg.outbounds[0].streamSettings.xhttpSettings).toMatchObject({
            mode: 'stream-up',
            xPaddingKey: '_k'
        });

        // 原始 JSON
        const raw = await call({ nodes: [nodes[0]], target: 'json' });
        const rawObj = JSON.parse(raw.text);
        expect(rawObj.protocol).toBe('vless');
        expect(rawObj.streamSettings.xhttpSettings.mode).toBe('stream-up');

        // URI
        const uri = await call({ nodes: [nodes[0]], target: 'uri' });
        expect(uri.text).toContain('type=xhttp');
        expect(decodeURIComponent(uri.text)).toContain('xPaddingKey');

        // 缺少内容时返回 400
        const missing = await call({ target: 'xray' });
        expect(missing.res.status).toBe(400);
    });

    it('subscription endpoint serves ?target=xray as full client config and ?target=json', async () => {
        const store = new Map<string, any>();
        const env = createMockEnv(store);
        const profileToken = 'tok-xray-1';

        store.set(KV_KEY_SETTINGS, JSON.stringify({ profileToken, mytoken: 'tok-xray-1' }));
        store.set(KV_KEY_SUBS, JSON.stringify([{ id: 'node-1', url: XHTTP_URI, enabled: true }]));
        store.set(KV_KEY_PROFILES, JSON.stringify([]));

        const reqXray = new Request(`http://localhost/sub/${profileToken}?target=xray`);
        const resXray = await handleSubRequest({ request: reqXray, env } as any);
        expect(resXray.status).toBe(200);
        expect(resXray.headers.get('Content-Type')).toContain('application/json');

        const cfg = JSON.parse(await resXray.text());
        expect(Array.isArray(cfg.outbounds)).toBe(true);
        expect(cfg.outbounds).toHaveLength(1);
        const outbound = cfg.outbounds[0];
        expect(outbound.protocol).toBe('vless');
        expect(outbound.streamSettings.network).toBe('xhttp');
        expect(outbound.streamSettings.xhttpSettings).toMatchObject({
            mode: 'stream-one',
            path: '/',
            host: 'xhttp.example.com',
            xPaddingObfsMode: true,
            xPaddingMethod: 'tokenish',
            xPaddingPlacement: 'queryInHeader',
            xPaddingHeader: 'a1b2c3',
            xPaddingKey: '_k3y_000'
        });

        const reqJson = new Request(`http://localhost/sub/${profileToken}?target=json`);
        const resJson = await handleSubRequest({ request: reqJson, env } as any);
        expect(resJson.status).toBe(200);
        expect(resJson.headers.get('Content-Type')).toContain('application/json');
        const rawOutbounds = JSON.parse(await resJson.text());
        expect(Array.isArray(rawOutbounds.outbounds)).toBe(true);
    });

    it('POST /api/node_count imports Xray JSON content into nodes with xhttp-opts intact', async () => {
        const store = new Map<string, any>();
        const env = createMockEnv(store);
        const admin = await createUser(env, 'admin', 'adminPassword123', 'admin');
        const token = await generateSecureToken(env, admin.id, admin.username);

        const xrayConfig = JSON.stringify({
            outbounds: [
                {
                    tag: 'vless-xhttp',
                    protocol: 'vless',
                    settings: {
                        vnext: [
                            {
                                address: '203.0.113.40',
                                port: 443,
                                users: [{ id: '11111111-2222-3333-4444-555555555555', encryption: 'none' }]
                            }
                        ]
                    },
                    streamSettings: {
                        network: 'xhttp',
                        security: 'tls',
                        tlsSettings: { serverName: 'xhttp.example.com', fingerprint: 'chrome' },
                        xhttpSettings: {
                            path: '/',
                            mode: 'stream-one',
                            xPaddingObfsMode: true,
                            xPaddingMethod: 'tokenish',
                            xPaddingPlacement: 'queryInHeader',
                            xPaddingHeader: 'a1b2c3',
                            xPaddingKey: '_k3y_000'
                        }
                    }
                }
            ]
        });

        const res = await handleApiRequest(
            new Request('http://localhost/api/node_count', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    Cookie: `${COOKIE_NAME}=${token}`
                },
                body: JSON.stringify({ content: xrayConfig, returnNodes: true })
            }),
            env
        );

        expect(res.status).toBe(200);
        const data = (await res.json()) as any;
        expect(data.count).toBe(1);
        expect(data.nodes).toHaveLength(1);
        const node = data.nodes[0];
        expect(node.type).toBe('vless');
        expect(node.network).toBe('xhttp');
        expect(node['xhttp-opts']['x-padding-key']).toBe('_k3y_000');
        // ensureNodeUrls 生成的 URI 仍带 extra
        expect(node.url).toContain('type=xhttp');
        expect(decodeURIComponent(node.url)).toContain('xPaddingObfsMode');
    });
});
