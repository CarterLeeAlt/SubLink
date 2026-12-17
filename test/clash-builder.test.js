import { describe, it, expect } from 'vitest';
import yaml from 'js-yaml';
import { createTranslator } from '../src/i18n/index.js';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';

// Create translator for tests
const t = createTranslator('zh-CN');

describe('Clash Builder Tests', () => {
  it('should clean up proxy-groups and remove non-existent proxies', async () => {
    const input = `
proxies:
  - name: Valid-SS
    type: ss
    server: example.com
    port: 443
    cipher: aes-128-gcm
    password: test
proxy-groups:
  - name: 自定义选择
    type: select
    proxies:
      - DIRECT
      - REJECT
      - Valid-SS
      - NotExist
    `;

    const builder = new ClashConfigBuilder(input, 'minimal', [], null, 'zh-CN', 'test-agent');
    const yamlText = await builder.build();
    const built = yaml.load(yamlText);

    const grp = (built['proxy-groups'] || []).find(g => g && g.name === '自定义选择');
    expect(grp).toBeDefined();

    const expected = ['DIRECT', 'REJECT', 'Valid-SS'];
    const actual = grp.proxies || [];

    expect(actual).toEqual(expected);
  });

  it('should reference user-defined proxy-providers in generated proxy-groups', async () => {
    const input = `
proxy-providers:
  my-provider:
    type: http
    url: https://example.com/sub
    path: ./my.yaml
    interval: 3600

proxies:
  - name: local
    type: ss
    server: 127.0.0.1
    port: 1080
    cipher: aes-256-gcm
    password: test
`;

    const builder = new ClashConfigBuilder(input, 'minimal', [], null, 'zh-CN', 'test-agent');
    const yamlText = await builder.build();
    const built = yaml.load(yamlText);

    const nodeSelect = (built['proxy-groups'] || []).find(g => g && g.name === '🚀 节点选择');
    expect(nodeSelect).toBeDefined();
    expect(nodeSelect.use).toContain('my-provider');
  });

  it('cleans final groups while keeping exact static and provider names', async () => {
    const input = yaml.dump({ proxies: [
      { name: 'Local', type: 'ss', server: 'plain.example', port: 443, cipher: 'aes-128-gcm', password: 'fixture' },
      { name: 'Local ', type: 'ss', server: 'space.example', port: 443, cipher: 'aes-128-gcm', password: 'fixture' }
    ] });
    const baseConfig = {
      'proxy-providers': { remote: { type: 'http', url: 'https://example.com/list.yaml', path: './remote.yaml' } },
      'proxy-groups': [
        { name: 'Manual', type: 'select', proxies: ['Local ', 'Local', 'Local ', ' Local', 'Missing', ' '] },
        { name: 'Remote', type: 'select', use: ['remote'], proxies: ['Provider Node ', 'Provider Node', 'Provider Node ', '', null] }
      ]
    };
    const built = yaml.load(await new ClashConfigBuilder(input, 'minimal', [], baseConfig, 'zh-CN').build());
    const groups = built['proxy-groups'];
    expect(groups.find(group => group.name === 'Manual').proxies).toEqual(['Local ', 'Local']);
    expect(groups.find(group => group.name === 'Remote')).toEqual({
      name: 'Remote', type: 'select', use: ['remote'], proxies: ['Provider Node ', 'Provider Node']
    });
  });

  it('defaults the Education and Location:CN groups to DIRECT', async () => {
    const input = `
ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#HK-Node-1
ss://YWVzLTEyOC1nY206dGVzdA@example.com:444#US-Node-1
    `;

    const builder = new ClashConfigBuilder(input, ['Education', 'Location:CN'], [], null, 'zh-CN', 'test-agent');
    const yamlText = await builder.build();
    const built = yaml.load(yamlText);

    const educationName = t('outboundNames.Education');
    const cnName = t('outboundNames.Location:CN');

    const educationGroup = (built['proxy-groups'] || []).find(g => g && g.name === educationName);
    const cnGroup = (built['proxy-groups'] || []).find(g => g && g.name === cnName);

    expect(educationGroup).toBeDefined();
    expect(cnGroup).toBeDefined();

    // DIRECT should be the first option (default selected)
    expect(educationGroup.proxies[0]).toBe('DIRECT');
    expect(cnGroup.proxies[0]).toBe('DIRECT');

    // Other groups should NOT default to DIRECT
    const fallbackName = t('outboundNames.Fall Back');
    const fallbackGroup = (built['proxy-groups'] || []).find(g => g && g.name === fallbackName);
    expect(fallbackGroup).toBeDefined();
    expect(fallbackGroup.proxies[0]).not.toBe('DIRECT');
  });
});
