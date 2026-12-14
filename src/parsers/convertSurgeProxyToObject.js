/**
 * Parse Surge proxy line format and convert to internal (Sing-Box) format
 * 
 * Surge formats:
 * - SS: ProxyName = ss, server, port, encrypt-method=cipher, password=xxx
 * - VMess: ProxyName = vmess, server, port, username=uuid, ...
 * - Trojan: ProxyName = trojan, server, port, password=xxx, ...
 * - TUIC: ProxyName = tuic, server, port, uuid=xxx, password=xxx, ...
 * - Hysteria2: ProxyName = hysteria2, server, port, password=xxx, ...
 */
import { createUtlsConfig, normalizeHysteria2PortRanges, parseArray, parseBandwidthMbps, parseBool, parseMaybeNumber } from '../utils.js';
import { splitSurgeParts, stripSurgeComment } from '../utils/surgeConfigParser.js';

/**
 * Parse key=value parameters from a Surge proxy line
 * @param {string[]} parts - Array of parameter strings
 * @returns {object} - Parsed parameters
 */
function parseParams(parts) {
    const params = {};
    for (const part of parts) {
        const trimmed = part.trim();
        const eqIndex = trimmed.indexOf('=');
        if (eqIndex > 0) {
            const key = trimmed.slice(0, eqIndex).trim();
            const value = trimmed.slice(eqIndex + 1).trim().replace(/^"(.*)"$/, '$1');
            params[key] = value;
        }
    }
    return params;
}

function parseSurgeBool(value) {
    const normalized = value?.toLowerCase();
    if (normalized === 'yes') return true;
    if (normalized === 'no') return false;
    return parseBool(normalized);
}

function parseSurgeHeaders(value) {
    if (!value) return undefined;
    const headers = [];
    for (const entry of value.split('|')) {
        const separator = entry.indexOf(':');
        const name = entry.slice(0, separator).trim();
        if (separator > 0 && name) headers.push([name, entry.slice(separator + 1).trim()]);
    }
    return headers.length > 0 ? Object.fromEntries(headers) : undefined;
}

/**
 * Convert a Surge proxy line to internal (Sing-Box) format
 * @param {string} line - The Surge proxy line
 * @returns {object|null} - Parsed proxy object or null if invalid
 */
export function convertSurgeProxyToObject(line) {
    if (!line || typeof line !== 'string') return null;

    const trimmed = stripSurgeComment(line);
    if (!trimmed || trimmed.startsWith('#')) {
        return null;
    }

    // Split by first '=' to get name and rest
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex === -1) return null;

    const tag = trimmed.slice(0, eqIndex).trim();
    const rest = trimmed.slice(eqIndex + 1).trim();

    const parts = splitSurgeParts(rest).map(p => p.trim());
    if (parts.length < 3) return null;

    const type = parts[0].toLowerCase();
    const server = parts[1];
    const port = parseInt(parts[2]);

    if (!server || isNaN(port)) return null;

    // Parse remaining parameters
    const params = parseParams(parts.slice(3));
    const detour = params['underlying-proxy']?.trim();
    const common = { tag, server, server_port: port, ...(detour ? { detour } : {}) };
    const tfo = parseSurgeBool(params.tfo ?? params['tcp-fast-open'] ?? params['fast-open']);

    const buildTls = (implicitTls = false) => {
        const reality = params['reality-public-key'];
        if (!implicitTls && !reality && !parseSurgeBool(params.tls)) return undefined;
        const fingerprint = params['server-cert-fingerprint-sha256'];
        const utls = createUtlsConfig(params['client-fingerprint'] || (reality ? 'chrome' : undefined));
        return {
            enabled: true,
            server_name: params.sni || params['server-name'] || server,
            insecure: parseSurgeBool(params['skip-cert-verify']),
            alpn: parseArray(params.alpn),
            ...(fingerprint ? { cert_fingerprint: fingerprint.replace(/[:-]/g, '') } : {}),
            ...(utls ? { utls } : {}),
            ...(reality ? {
                reality: { enabled: true, public_key: reality, short_id: params['reality-short-id'] }
            } : {})
        };
    };

    const buildTransport = () => {
        if (parseSurgeBool(params.grpc)) {
            return { type: 'grpc', service_name: params['grpc-service-name'] };
        }
        if (parseSurgeBool(params.xhttp)) {
            return { type: 'xhttp', path: params['xhttp-path'] || '/', host: params['xhttp-host'], mode: params['xhttp-mode'] || 'auto' };
        }
        const wsPath = params['ws-path'] || params.path;
        if (parseSurgeBool(params.ws) || wsPath) {
            return {
                type: parseSurgeBool(params['ws-http-upgrade']) ? 'httpupgrade' : 'ws',
                path: wsPath,
                headers: parseSurgeHeaders(params['ws-headers'])
            };
        }
        return undefined;
    };

    switch (type) {
        case 'ss':
        case 'shadowsocks': {
            const mode = params.obfs;
            return {
                ...common,
                type: 'shadowsocks',
                method: params['encrypt-method'] || params.method || params.cipher,
                password: params.password,
                network: 'tcp',
                tcp_fast_open: tfo,
                ...(mode && mode !== 'none' ? {
                    plugin: 'obfs',
                    plugin_opts: { mode, host: params['obfs-host'], path: params['obfs-uri'] }
                } : {})
            };
        }

        case 'vmess': {
            const alterId = [params.alterId, params['alter-id'], params.alter_id]
                .map(value => /^\d+$/.test(value?.trim() ?? '') ? Number(value) : NaN)
                .find(Number.isSafeInteger);
            return {
                ...common,
                type,
                uuid: params.username || params.uuid,
                alter_id: alterId ?? (parseSurgeBool(params['vmess-aead']) === false ? 1 : 0),
                security: params['encrypt-method'] || params.cipher || params.security || 'auto',
                network: 'tcp',
                tcp_fast_open: tfo,
                tls: buildTls(),
                transport: buildTransport()
            };
        }

        case 'vless': {
            const transport = buildTransport();
            return {
                ...common,
                type,
                uuid: params.username || params.uuid,
                flow: params.flow,
                ...(params.encryption && params.encryption !== 'none' ? { encryption: params.encryption } : {}),
                network: transport?.type || 'tcp',
                tcp_fast_open: tfo,
                tls: buildTls(),
                transport
            };
        }

        case 'trojan':
            return {
                ...common,
                type,
                password: params.password,
                network: 'tcp',
                tcp_fast_open: tfo,
                tls: buildTls(true),
                transport: buildTransport()
            };

        case 'tuic':
        case 'tuic-v5':
            return {
                ...common,
                type: 'tuic',
                uuid: params.uuid,
                password: params.password,
                ...(params.token ? { token: params.token } : {}),
                congestion_control: params['congestion-controller'] || params.congestion_control,
                udp_relay_mode: params['udp-relay-mode'],
                fast_open: tfo,
                tls: buildTls(true)
            };

        case 'hysteria2':
        case 'hy2': {
            const obfsPassword = params['salamander-password'] || params['obfs-password'];
            return {
                ...common,
                type: 'hysteria2',
                password: params.password,
                tls: buildTls(true),
                obfs: obfsPassword ? {
                    type: params['salamander-password'] ? 'salamander' : params.obfs || 'salamander',
                    password: obfsPassword
                } : undefined,
                down: parseBandwidthMbps(params['download-bandwidth']),
                ports: normalizeHysteria2PortRanges(params['port-hopping']),
                hop_interval: parseMaybeNumber(params['port-hopping-interval']),
                fast_open: tfo
            };
        }

        case 'anytls':
            return {
                ...common,
                type,
                password: params.password,
                tcp_fast_open: tfo,
                tls: buildTls(true)
            };

        case 'http':
        case 'https':
            // Skip HTTP/HTTPS proxy types
            return null;

        case 'direct':
        case 'reject':
        case 'reject-tinygif':
            // Skip special proxy types
            return null;

        default:
            console.warn(`Unsupported Surge proxy type: ${type}`);
            return null;
    }
}
