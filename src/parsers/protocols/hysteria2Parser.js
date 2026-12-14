import { createTlsConfig, normalizeHysteria2PortRanges, parseBandwidthMbps, parseBool, parseHysteria2ServerInfo, parseMaybeNumber, parseUrlParams } from '../../utils.js';
import { InvalidConfigError } from '../../services/errors.js';

export function parseHysteria2(url) {
    const { addressPart, params, name } = parseUrlParams(url);
    const separator = addressPart.lastIndexOf('@');
    const { host, port, ports: authorityPorts } = parseHysteria2ServerInfo(addressPart.slice(separator + 1));
    if (!host || !port) throw new InvalidConfigError('Invalid Hysteria 2 server or port');
    const password = separator < 0 ? params.auth : decodeURIComponent(addressPart.slice(0, separator));
    const queryPorts = params.mport || params.ports;
    const ports = normalizeHysteria2PortRanges([authorityPorts, queryPorts].filter(Boolean).join(','));
    if (queryPorts && ports === undefined) throw new InvalidConfigError('Invalid Hysteria 2 port hopping range');

    // Hysteria2 requires TLS by protocol design
    if (!params.security) params.security = 'tls';
    const tls = createTlsConfig(params);
    const fingerprint = params.pinSHA256 || params.pinsha256;
    if (fingerprint) tls.cert_fingerprint = fingerprint.replace(/[:-]/g, '');
    const obfs = {};
    if (params['obfs-password']) {
        obfs.type = params.obfs;
        obfs.password = params['obfs-password'];
    }

    const hopInterval = parseMaybeNumber(params['hop-interval'] ?? params['hop_interval']);

    return {
        tag: name || `${host}:${port}`,
        type: 'hysteria2',
        server: host,
        server_port: port,
        password: password,
        tls,
        obfs: Object.keys(obfs).length > 0 ? obfs : undefined,
        auth: params.auth,
        recv_window_conn: params.recv_window_conn,
        up: parseBandwidthMbps(params.up ?? params.upmbps),
        down: parseBandwidthMbps(params.down ?? params.downmbps),
        ports,
        hop_interval: hopInterval,
        fast_open: parseBool(params['fast-open'])
    };
}
