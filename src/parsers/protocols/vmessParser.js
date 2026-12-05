import { decodeBase64, parseArray, parseInsecureParam, createUtlsConfig, createTransportConfig } from '../../utils.js';
import { InvalidConfigError } from '../../services/errors.js';

function normalizeArray(value) {
    if (!value) return undefined;
    return Array.isArray(value) ? value : [value];
}

function buildHttpHeaders(headers) {
    if (!headers || typeof headers !== 'object') return undefined;
    const entries = Object.entries(headers)
        .map(([key, value]) => [key, normalizeArray(value)?.map(String)])
        .filter(([, value]) => value && value.length > 0);
    return entries.length ? Object.fromEntries(entries) : undefined;
}

export function parseVmess(url) {
    let base64WithFragment = url.replace('vmess://', '');
    let tagOverride;
    const hashPos = base64WithFragment.indexOf('#');
    if (hashPos >= 0) {
        tagOverride = decodeURIComponent(base64WithFragment.slice(hashPos + 1));
        base64WithFragment = base64WithFragment.slice(0, hashPos);
    }

    const vmessConfig = JSON.parse(decodeBase64(base64WithFragment));
    if (!vmessConfig || typeof vmessConfig !== 'object' || Array.isArray(vmessConfig)) {
        throw new InvalidConfigError('VMess link must contain a JSON object');
    }
    let tls = { enabled: false };
    const networkType = vmessConfig.net || 'tcp';
    const transportType = vmessConfig.type || networkType;

    const tlsEnabled = vmessConfig.tls && vmessConfig.tls !== '' && vmessConfig.tls !== 'none';
    if (tlsEnabled) {
        tls = {
            enabled: true,
            server_name: vmessConfig.sni,
            insecure: parseInsecureParam(vmessConfig),
            ...(vmessConfig.fp ? { utls: createUtlsConfig(vmessConfig.fp) } : {}),
        };
    }

    const type = networkType === 'tcp' && transportType === 'http' ? 'http' : networkType;
    const transport = createTransportConfig({
        ...vmessConfig,
        type,
        host: vmessConfig.host || vmessConfig.sni,
        serviceName: vmessConfig.path || vmessConfig.serviceName,
    });
    if (type === 'http') {
        const headers = buildHttpHeaders(vmessConfig.headers);
        if (headers) {
            transport.headers = headers;
            if (Object.keys(headers).some(key => key.toLowerCase() === 'host')) {
                delete transport.host;
            }
        }
    }

    return {
        tag: tagOverride || vmessConfig.ps,
        type: 'vmess',
        server: vmessConfig.add,
        server_port: parseInt(vmessConfig.port),
        uuid: vmessConfig.id,
        alter_id: parseInt(vmessConfig.aid) || 0,
        security: vmessConfig.scy || 'auto',
        tcp_fast_open: false,
        alpn: parseArray(vmessConfig.alpn),
        transport,
        tls: tls.enabled ? tls : undefined
    };
}
