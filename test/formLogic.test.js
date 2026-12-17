import { afterEach, describe, it, expect, vi } from 'vitest';
import { readFile } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';
import yaml from 'js-yaml';
import { formLogicFn } from '../src/components/formLogic.js';
import { PREDEFINED_RULE_SETS } from '../src/config/rules.js';

function createFormData(savedSettings = {}) {
  const fakeWindow = Object.assign(new EventTarget(), {
    location: new URL('https://sublink.example/'), APP_TRANSLATIONS: {}, PREDEFINED_RULE_SETS, jsyaml: yaml,
    history: { replaceState() {} }
  });
  vi.stubGlobal('window', fakeWindow);
  vi.stubGlobal('localStorage', { getItem: key => savedSettings[key] ?? null });
  formLogicFn();
  const data = window.formData();
  data.$watch = () => {};
  return data;
}

afterEach(() => vi.unstubAllGlobals());

describe('browser form data', () => {
  it('loads the production bundle and validates Surge INI without injected helpers', async () => {
    const window = { APP_TRANSLATIONS: {} };
    runInNewContext(await readFile('public/assets/form.min.js', 'utf8'), { window });
    const data = window.formData();
    data.configType = 'surge';
    data.configEditor = '[General] ; settings\nloglevel = notify // comments';
    data.validateBaseConfig();
    expect(data.configValidationState).toBe('success');
    expect(window.customRulesData().rules).toEqual([]);
  });

  it('formData() returns a valid Alpine data object', () => {
    const data = createFormData();
    expect(typeof data.submitForm).toBe('function');
    expect(typeof data.toggleAccordion).toBe('function');
    expect(data.showAdvanced).toBe(false);
  });
});

describe('general settings', () => {
  const flags = [
    ['groupByCountry', 'group_by_country'],
    ['includeAutoSelect', 'include_auto_select'],
    ['enableClashUI', 'enable_clash_ui']
  ];
  const settingsState = data => flags.map(([field]) => data[field]);

  it('starts with all settings off and keeps them off with empty storage', () => {
    const data = createFormData();
    expect(settingsState(data)).toEqual([false, false, false]);

    data.init();
    expect(settingsState(data)).toEqual([false, false, false]);
  });

  it('restores only settings saved as true', () => {
    const data = createFormData({ groupByCountry: 'true', includeAutoSelect: 'true', enableClashUI: 'false' });
    data.init();
    expect(settingsState(data)).toEqual([true, true, false]);
  });

  it('adds include_auto_select=true to generated links only while Auto Select is enabled', async () => {
    const data = createFormData();
    data.init();
    data.input = 'ss://test@example.com:443';

    for (const enabled of [false, true, false]) {
      data.includeAutoSelect = enabled;
      await data.submitForm();

      const links = [...Object.values(data.generatedLinks), data.getSubconverterUrl()];
      expect(links).toHaveLength(5);
      for (const link of links) {
        expect(new URL(link).searchParams.getAll('include_auto_select')).toEqual(enabled ? ['true'] : []);
      }
    }
  });

  it.each(flags)('restores %s and independently expands advanced options', (field, param) => {
    const data = createFormData();
    data.init();
    expect(data.showAdvanced).toBe(false);
    data.populateFormFromUrl(new URL(`https://sublink.example/clash?${param}=true`));

    expect(settingsState(data)).toEqual(flags.map(([name]) => name === field));
    expect(data.showAdvanced).toBe(true);
  });

  it('resets existing settings when a link omits them or uses a value other than true', () => {
    const data = createFormData({ groupByCountry: 'true', includeAutoSelect: 'true', enableClashUI: 'true' });
    data.init();
    data.populateFormFromUrl(new URL('https://sublink.example/clash?group_by_country=false&include_auto_select=1'));

    expect(settingsState(data)).toEqual([false, false, false]);
    expect(data.selectedPredefinedRule).toBe('balanced');
    expect(data.selectedRules).toEqual(PREDEFINED_RULE_SETS.balanced);
    expect(data.showAdvanced).toBe(false);

    data.populateFormFromUrl(new URL('https://sublink.example/clash?selectedRules=minimal'));
    expect(data.selectedPredefinedRule).toBe('minimal');
    expect(data.showAdvanced).toBe(true);
  });

  it('switches Subconverter target between Clash (default) and Surge and strips legacy removed rules on restore', () => {
    const data = createFormData();
    data.init();
    expect(data.subconverterTarget).toBe('clash');
    expect(new URL(data.getSubconverterUrl()).searchParams.has('target')).toBe(false);

    data.subconverterTarget = 'surge';
    expect(new URL(data.getSubconverterUrl()).searchParams.get('target')).toBe('surge');

    const restoredSurge = createFormData({ subconverterTarget: 'surge' });
    restoredSurge.init();
    expect(restoredSurge.subconverterTarget).toBe('surge');

    const restoredInvalid = createFormData({ subconverterTarget: 'other' });
    restoredInvalid.init();
    expect(restoredInvalid.subconverterTarget).toBe('clash');

    data.populateFormFromUrl(new URL('https://sublink.example/clash?selectedRules=%5B%22Private%22%2C%22Bilibili%22%2C%22Location%3ACN%22%2C%22Location%3ACN%22%5D'));
    expect(data.selectedPredefinedRule).toBe('custom');
    expect(data.selectedRules).toEqual(['Location:CN']);
    expect(data.showAdvanced).toBe(true);
  });

  it.each([
    ['external_controller', 'externalController', 'example.com:9090'],
    ['external_ui_download_url', 'externalUiDownloadUrl', 'https://example.com/ui.zip']
  ])('restores %s and clears its value when the next link omits it', async (param, field, value) => {
    const data = createFormData();
    data.init();
    const params = new URLSearchParams({ config: 'ss://test@example.com:443', [param]: value });
    data.populateFormFromUrl(new URL(`https://sublink.example/clash?${params}`));
    expect(data.enableClashUI).toBe(true);
    expect(data[field]).toBe(value);
    await data.submitForm();
    expect(new URL(data.generatedLinks.clash).searchParams.get(param)).toBe(value);

    data.populateFormFromUrl(new URL('https://sublink.example/clash?enable_clash_ui=false'));
    expect(data.enableClashUI).toBe(false);
    expect(data[field]).toBe('');
  });

  it('honors an explicit false Clash API setting even when a controller is present', async () => {
    const data = createFormData();
    data.init();
    const params = new URLSearchParams({
      config: 'ss://test@example.com:443', enable_clash_ui: 'false', external_controller: '127.0.0.1:9090'
    });
    data.populateFormFromUrl(new URL(`https://sublink.example/clash?${params}`));
    expect(data.enableClashUI).toBe(false);
    expect(data.externalController).toBe('127.0.0.1:9090');
    await data.submitForm();
    for (const url of Object.values(data.generatedLinks)) {
      const query = new URL(url).searchParams;
      expect(query.has('enable_clash_ui')).toBe(false);
      expect(query.has('external_controller')).toBe(false);
    }
  });
});

describe('base config validation', () => {
  it.each(['clash', 'singbox', 'surge'])('requires an object for %s', (type) => {
    const data = createFormData();
    data.configType = type;
    for (const content of ['[]', '42', 'null', '"config"', '{broken']) {
      data.configEditor = content;
      data.validateBaseConfig();
      expect(data.configValidationState).toBe('error');
    }
    data.configEditor = { clash: 'mode: rule', singbox: '{}', surge: '[General]\nloglevel = notify' }[type];
    data.validateBaseConfig();
    expect(data.configValidationState).toBe('success');
  });
});
