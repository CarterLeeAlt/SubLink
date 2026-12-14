import { createUtlsConfig, normalizeHysteria2PortRanges, parseArray, parseBandwidthMbps, parseBool } from '../utils.js';

function buildYamlTlsConfig(p, { implicitTls = false } = {}) {
    if (!(parseBool(p.tls) ?? implicitTls)) return { enabled: false };
    const reality = p['reality-opts'];
    const supportX25519Mlkem768 = parseBool(reality?.['support-x25519mlkem768']);
    const utls = createUtlsConfig(p['client-fingerprint'] || (reality ? 'chrome' : undefined));
    return {
        enabled: true,
        server_name: p.servername || p.sni,
        insecure: parseBool(p['skip-cert-verify']),
        alpn: parseArray(p.alpn),
        ...(reality
            ? {
                reality: {
                    enabled: true,
                    public_key: reality['public-key'],
                    short_id: reality['short-id'],
                    ...(supportX25519Mlkem768 !== undefined ? { support_x25519mlkem768: supportX25519Mlkem768 } : {})
                }
            }
            : {}),
        ...(utls ? { utls } : {})
    };
}

function buildYamlTransport(p, network = p.network) {
    switch (network) {
        case 'ws': {
            const options = p['ws-opts'] || {};
            return {
                type: 'ws',
                path: options.path,
                headers: options.headers,
                max_early_data: options['max-early-data'],
                early_data_header_name: options['early-data-header-name']
            };
        }
        case 'grpc':
            return { type: 'grpc', service_name: p['grpc-opts']?.['grpc-service-name'] };
        case 'http': {
            const options = p['http-opts'] || {};
            return { type: 'http', method: options.method || 'GET', path: options.path, headers: options.headers };
        }
        case 'h2':
            return { type: 'h2', path: p['h2-opts']?.path, host: p['h2-opts']?.host };
        default:
            return undefined;
    }
}

export function convertYamlProxyToObject(p) {
    if (!p || typeof p !== 'object' || !p.type) return null;
    const type = String(p.type).toLowerCase();
    const dialerProxy = p['dialer-proxy'];
    const detour = typeof dialerProxy === 'string' && dialerProxy.trim() ? dialerProxy : undefined;
    const tfo = parseBool(p.tfo ?? p['fast-open']);
    const common = {
        tag: p.name || p.tag || 'proxy',
        server: p.server,
        server_port: parseInt(p.port),
        ...(detour ? { detour } : {})
    };
    switch (type) {
        case 'ss':
        case 'shadowsocks':
            return {
                ...common,
                type: 'shadowsocks',
                method: p.cipher || p.method,
                password: p.password,
                network: 'tcp',
                tcp_fast_open: tfo,
                udp: parseBool(p.udp),
                plugin: p.plugin,
                plugin_opts: p['plugin-opts']
            };
        case 'vmess': {
            const transport = buildYamlTransport(p, p.network || p['network-type']);
            return {
                ...common,
                type,
                uuid: p.uuid,
                alter_id: typeof p.alterId !== 'undefined' ? parseInt(p.alterId) : 0,
                security: p.cipher || p.security || 'auto',
                network: transport?.type || p.network || 'tcp',
                tcp_fast_open: tfo,
                transport,
                tls: buildYamlTlsConfig(p),
                udp: parseBool(p.udp),
                packet_encoding: p['packet-encoding'],
                alpn: parseArray(p.alpn)
            };
        }
        case 'vless': {
            const transport = p.network === 'xhttp' ? { ...p['xhttp-opts'], type: 'xhttp' } : buildYamlTransport(p);
            return {
                ...common,
                type,
                uuid: p.uuid,
                tcp_fast_open: tfo,
                tls: buildYamlTlsConfig(p),
                transport,
                network: transport?.type || 'tcp',
                flow: p.flow ?? undefined,
                ...(p.encryption && p.encryption !== 'none' ? { encryption: p.encryption } : {}),
                udp: parseBool(p.udp),
                packet_encoding: p['packet-encoding'],
                alpn: parseArray(p.alpn)
            };
        }
        case 'trojan': {
            const transport = buildYamlTransport(p);
            return {
                ...common,
                type,
                password: p.password,
                network: transport?.type || p.network || 'tcp',
                tcp_fast_open: tfo,
                tls: buildYamlTlsConfig(p, { implicitTls: true }),
                transport,
                flow: p.flow ?? undefined,
                alpn: parseArray(p.alpn)
            };
        }
        case 'hysteria2':
        case 'hy2': {
            const tls = buildYamlTlsConfig(p, { implicitTls: true });
            if (typeof p.fingerprint === 'string' && p.fingerprint) {
                tls.cert_fingerprint = p.fingerprint.replace(/[:-]/g, '');
            }
            const hopIntervalRaw = p['hop-interval'];
            const hopInterval = Number(hopIntervalRaw);
            return {
                ...common,
                type: 'hysteria2',
                password: p.password,
                tls,
                obfs: p.obfs ? { type: p.obfs, password: p['obfs-password'] } : undefined,
                auth: p.auth,
                recv_window_conn: p['recv-window-conn'],
                up: parseBandwidthMbps(p.up),
                down: parseBandwidthMbps(p.down),
                ports: normalizeHysteria2PortRanges(p.mport || p.ports),
                hop_interval: Number.isNaN(hopInterval) ? hopIntervalRaw : hopInterval,
                alpn: parseArray(p.alpn),
                fast_open: tfo
            };
        }
        case 'hysteria':
            return {
                ...common,
                type,
                auth: p.auth,
                auth_str: p['auth-str'] ?? p.auth_str,
                protocol: p.protocol,
                obfs: p.obfs,
                ports: p.ports,
                up: p.up,
                down: p.down,
                recv_window_conn: p['recv-window-conn'],
                recv_window: p['recv-window'],
                disable_mtu_discovery: parseBool(p['disable-mtu-discovery']),
                tcp_fast_open: tfo,
                tls: buildYamlTlsConfig(p, { implicitTls: true })
            };
        case 'tuic':
            return {
                ...common,
                type,
                uuid: p.uuid,
                password: p.password,
                congestion_control: p['congestion-controller'] || p.congestion_control,
                tls: buildYamlTlsConfig(p, { implicitTls: true }),
                flow: p.flow ?? undefined,
                udp_relay_mode: p['udp-relay-mode'],
                zero_rtt: parseBool(p['zero-rtt']),
                reduce_rtt: parseBool(p['reduce-rtt']),
                fast_open: tfo,
                disable_sni: parseBool(p['disable-sni'])
            };
        case 'anytls':
            return {
                ...common,
                type,
                password: p.password,
                udp: parseBool(p.udp),
                tcp_fast_open: tfo,
                'idle-session-check-interval': p['idle-session-check-interval'],
                'idle-session-timeout': p['idle-session-timeout'],
                'min-idle-session': p['min-idle-session'],
                tls: buildYamlTlsConfig(p, { implicitTls: true })
            };
        default:
            return null;
    }
}
