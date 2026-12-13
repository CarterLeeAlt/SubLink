import { describe, it, expect } from 'vitest';
import { formLogicFn } from '../src/components/formLogic.js';

function createFormData(savedSettings = {}) {
  const fakeWindow = { location: new URL('https://sublink.example/'), APP_TRANSLATIONS: {}, PREDEFINED_RULE_SETS: {} };
  const storage = { getItem: key => savedSettings[key] ?? null };
  const document = { querySelector: () => null };
  const load = new Function('window', 'localStorage', 'document', 'setTimeout',
    '(' + formLogicFn.toString() + ')(); return window.formData();');
  const data = load(fakeWindow, storage, document, () => {});
  data.$watch = () => {};
  return data;
}

describe('formLogic toString fix', () => {
  it('includes parseSurgeConfigInput definition in toString output', () => {
    const fnString = formLogicFn.toString();

    // Verify the function references parseSurgeConfigInput
    expect(fnString).toContain('parseSurgeConfigInput');

    // Verify the arrow function definitions ARE included
    expect(fnString).toMatch(/(?:const|var|let)\s+parseSurgeConfigInput\s*=/);
    expect(fnString).toMatch(/(?:const|var|let)\s+parseSurgeValue\s*=/);
    expect(fnString).toMatch(/(?:const|var|let)\s+convertSurgeIniToJson\s*=/);
  });

  it('does not contain __name calls that break in browser runtime', () => {
    const fnString = formLogicFn.toString();
    // Ensure no function declarations that esbuild would inject __name() for
    expect(fnString).not.toMatch(/^\s*function\s+parseSurgeValue\b/m);
    expect(fnString).not.toMatch(/^\s*function\s+convertSurgeIniToJson\b/m);
    expect(fnString).not.toMatch(/^\s*function\s+parseSurgeConfigInput\b/m);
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
    expect(data.showAdvanced).toBe(false);
  });
});
