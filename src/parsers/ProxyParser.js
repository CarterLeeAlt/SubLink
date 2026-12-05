import { parseShadowsocks } from './protocols/shadowsocksParser.js';
import { parseVmess } from './protocols/vmessParser.js';
import { parseVless } from './protocols/vlessParser.js';
import { parseHysteria2 } from './protocols/hysteria2Parser.js';
import { parseTrojan } from './protocols/trojanParser.js';
import { parseTuic } from './protocols/tuicParser.js';
import { parseAnytls } from './protocols/anytlsParser.js';
import { fetchSubscription } from './subscription/httpSubscriptionFetcher.js';
import { InvalidConfigError } from '../services/errors.js';

const protocolParsers = {
    ss: parseShadowsocks,
    vmess: parseVmess,
    vless: parseVless,
    hysteria2: parseHysteria2,
    hy2: parseHysteria2,
    http: fetchSubscription,
    https: fetchSubscription,
    trojan: parseTrojan,
    tuic: parseTuic,
    anytls: parseAnytls
};

const identityFields = {
    ss: ['method'],
    vmess: ['uuid'],
    vless: ['uuid'],
    hysteria2: ['password'],
    hy2: ['password'],
    trojan: ['password'],
    tuic: ['uuid', 'password'],
    anytls: ['password'],
};

export class ProxyParser {
    static async parse(url, userAgent, { strict = false } = {}) {
        if (!url || typeof url !== 'string') {
            return undefined;
        }
        const trimmed = url.trim();
        const separator = trimmed.indexOf('://');
        if (separator < 0) return undefined;
        const type = trimmed.slice(0, separator).toLowerCase();
        if (type === 'hysteria') {
            if (strict) {
                throw new InvalidConfigError('Hysteria 1 URI conversion is not supported; supply native Mihomo YAML instead of converting it to Hysteria 2');
            }
            console.warn('Skipping unsupported Hysteria 1 link');
            return undefined;
        }
        if (!Object.hasOwn(protocolParsers, type)) return undefined;

        const link = `${type}${trimmed.slice(separator)}`;
        const parser = protocolParsers[type];
        if (parser === fetchSubscription) return await parser(link, userAgent);

        try {
            const proxy = await parser(link, userAgent);
            if (!proxy?.server || !Number.isInteger(proxy.server_port) || proxy.server_port < 1 || proxy.server_port > 65535) {
                throw new InvalidConfigError(`Invalid ${type} server or port`);
            }
            const fields = identityFields[type] ?? [];
            if (fields.some(field => typeof proxy[field] !== 'string' || !proxy[field]) ||
                (type === 'ss' && proxy.method !== 'none' && !proxy.password)) {
                throw new InvalidConfigError(`Missing or invalid ${type} credentials`);
            }
            return proxy;
        } catch (error) {
            if (strict) {
                if (error instanceof InvalidConfigError) throw error;
                throw new InvalidConfigError(`Invalid ${type} link`);
            }
            // One malformed link must not fail the whole request; do not log credentials.
            console.warn(`Skipping malformed ${type} link`);
            return undefined;
        }
    }
}
