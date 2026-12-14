import { parseServerInfo, parseUrlParams, createTlsConfig, createTransportConfig, createUtlsConfig } from '../../utils.js';

export function parseTrojan(url) {
    const { addressPart, params, name } = parseUrlParams(url);
    const [password, serverInfo] = addressPart.split('@');
    const { host, port } = parseServerInfo(serverInfo);

    // Trojan requires TLS by protocol design
    if (!params.security) params.security = 'tls';
    const tls = createTlsConfig(params);
    if (tls.reality && !tls.utls) tls.utls = createUtlsConfig('chrome');
    const transport = createTransportConfig(params);
    return {
        type: 'trojan',
        tag: name,
        server: host,
        server_port: port,
        password: decodeURIComponent(password),
        tcp_fast_open: false,
        tls,
        transport,
        flow: params.flow ?? undefined
    };
}
