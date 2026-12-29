// REQ: API-002, API-011, OBS-008, OBS-035 — a change made in the browser doesn't overwrite one made elsewhere meanwhile, Apply sends what
// was previewed, the Add forms don't replace what exists, and the live streams come back after the server answered with an error. In the
// browser against the real server (the admin 1-ui.spec.ts leaves; run alone, the first `beforeAll` makes it).
import { expect, request, test, type APIRequestContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const UI = resolve(import.meta.dirname, '../..');
const ADMIN = { user: 'admin', pass: 'correct horse battery' };
let other: APIRequestContext;
let headers: Record<string, string>;

async function signIn(page: Page) {
  await page.goto('/');
  const welcome = page.getByRole('heading', { name: 'Welcome to TelltaleDNS' });
  await expect(welcome.or(page.getByRole('heading', { name: 'Sign in', exact: true }))).toBeVisible();
  if (await welcome.isVisible()) {
    await page.getByLabel('Setup token').fill(readFileSync(join(UI, '.e2e/data/setup-token'), 'utf8').trim());
    await page.getByLabel('Admin username').fill(ADMIN.user);
    await page.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
    await page.getByLabel('Repeat password').fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Create admin and sign in' }).click();
  } else {
    await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
    await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Sign in' }).click();
  }
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

test.beforeAll(async ({ browser }) => {
  const context = await browser.newContext({ baseURL: test.info().project.use.baseURL });
  await signIn(await context.newPage());
  await context.close();
  // Another administrator, in a session of their own.
  other = await request.newContext({ baseURL: test.info().project.use.baseURL });
  const login = await other.post('/api/v1/auth/login', { data: { username: ADMIN.user, password: ADMIN.pass } });
  headers = { 'x-csrf-token': (await login.json()).csrfToken as string };
});
test.afterAll(async () => {
  for (const p of ['upstreams/e2e-shared', 'upstreams/e2e-else', 'records/e2e-nas.home.arpa']) await other.delete(`/api/v1/${p}`, { headers });
  await other.dispose();
});

const put = async (path: string, body: unknown) => {
  const r = await other.put(`/api/v1/${path}`, { data: body, headers });
  expect(r.ok(), `${path}: ${r.status()} ${await r.text()}`).toBe(true);
};
const urlOf = async (name: string) => {
  const items = (await (await other.get('/api/v1/config/entries?kind=upstream')).json()).items as { name: string; definition: { url: string } }[];
  return items.find((e) => e.name === name)?.definition.url;
};

test('api_002 a save over a change made elsewhere is stopped, one beside it is not', async ({ page }) => {
  await put('upstreams/e2e-shared', { url: 'udp://192.0.2.1' });
  await signIn(page);
  await page.goto('/#/upstreams');
  const row = page.getByTestId('editor-upstream').locator('[data-entry="e2e-shared"]');
  await row.getByRole('button', { name: 'Edit', exact: true }).click();
  const drawer = page.getByRole('dialog');
  const address = drawer.locator('input.mono').nth(1);
  await expect(address).toHaveValue('udp://192.0.2.1');
  await address.fill('udp://192.0.2.2');
  await drawer.getByRole('button', { name: 'Check' }).click();
  await put('upstreams/e2e-shared', { url: 'udp://192.0.2.3' });
  await drawer.getByRole('button', { name: 'Apply' }).click();
  await expect(drawer.getByText('e2e-shared was changed by someone else while this was open.')).toBeVisible();
  expect(await urlOf('e2e-shared')).toBe('udp://192.0.2.3');
  await expect(address).toHaveValue('udp://192.0.2.2');
  // Said once: checked and applied again, it is a decision. A change to another entry in between is no conflict.
  await drawer.getByRole('button', { name: 'Check' }).click();
  await expect(drawer.getByTestId('entry-preview')).toBeVisible();
  await put('upstreams/e2e-else', { url: 'udp://192.0.2.9' });
  await drawer.getByRole('button', { name: 'Apply' }).click();
  await expect(drawer).toBeHidden();
  expect(await urlOf('e2e-shared')).toBe('udp://192.0.2.2');
});

test('api_002 a draft changed after its preview is checked again before Apply', async ({ page }) => {
  await put('upstreams/e2e-shared', { url: 'udp://192.0.2.1' });
  await signIn(page);
  await page.goto('/#/upstreams');
  await page.getByTestId('editor-upstream').locator('[data-entry="e2e-shared"]').getByRole('button', { name: 'Edit', exact: true }).click();
  const drawer = page.getByRole('dialog');
  const address = drawer.locator('input.mono').nth(1);
  await address.fill('udp://192.0.2.4');
  await drawer.getByRole('button', { name: 'Check' }).click();
  await expect(drawer.getByRole('button', { name: 'Apply' })).toBeVisible();
  await address.fill('udp://192.0.2.5');
  await expect(drawer.getByRole('button', { name: 'Apply' })).toBeHidden();
  await expect(drawer.getByTestId('entry-preview')).toBeHidden();
  await expect(drawer.getByRole('button', { name: 'Check' })).toBeVisible();
});

test('api_002 api_011 the Add forms do not replace what exists', async ({ page }) => {
  await put('upstreams/e2e-shared', { url: 'udp://192.0.2.1' });
  await signIn(page);
  await page.goto('/#/upstreams');
  const card = page.getByTestId('editor-upstream');
  await expect(card.locator('[data-entry="e2e-shared"]')).toBeVisible();
  await card.locator('.head').getByRole('button', { name: /^Add/ }).click();
  const drawer = page.getByRole('dialog');
  await drawer.getByLabel('Name', { exact: true }).fill('e2e-shared');
  await drawer.locator('input.mono').nth(1).fill('udp://192.0.2.6');
  await drawer.getByRole('button', { name: 'Check' }).click();
  await expect(drawer.getByText('e2e-shared already exists.')).toBeVisible();
  await expect(drawer.getByRole('button', { name: 'Apply' })).toBeHidden();

  // A name added elsewhere after the page was read.
  await page.goto('/#/local-dns');
  await page.getByRole('button', { name: 'Add a name', exact: true }).click();
  await put('records/e2e-nas.home.arpa', { records: [{ type: 'A', value: '192.0.2.10' }] });
  await page.getByLabel('Name', { exact: true }).fill('E2E-nas.home.arpa');
  await page.locator('input[name="value"]').fill('192.0.2.11');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByText('e2e-nas.home.arpa already has records.')).toBeVisible();
  const names = (await (await other.get('/api/v1/records')).json()).items as { name: string; records: { value: string }[] }[];
  expect(names.find((n) => n.name === 'e2e-nas.home.arpa')?.records.map((r) => r.value)).toEqual(['192.0.2.10']);
});

test('obs_008 obs_035 a live stream that got an error comes back', async ({ page }) => {
  await signIn(page);
  let asked = 0;
  let down = true;
  await page.route('**/api/v1/queries/stream*', (r) => {
    asked++;
    return down
      ? r.fulfill({ status: 502, body: 'bad gateway' })
      : r.fulfill({ status: 200, headers: { 'content-type': 'text/event-stream' }, body: 'retry: 60000\n\n' });
  });
  await page.goto('/#/wall');
  await expect(page.getByTestId('wall-offline')).toBeVisible();
  // The browser itself never asks again after an answer that isn't a stream.
  await expect.poll(() => asked, { timeout: 15_000 }).toBeGreaterThan(1);
  const before = asked;
  down = false;
  await expect.poll(() => asked, { timeout: 20_000 }).toBeGreaterThan(before);
});

test('api_005 a drawer keeps the keyboard, and Escape asks before it throws changes away', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/local-dns');
  const add = page.getByRole('button', { name: 'Add a name', exact: true });
  const drawer = page.getByRole('dialog', { name: 'Add a name' });
  await add.focus();
  await page.keyboard.press('Enter');
  await expect(drawer).toBeVisible();
  const inside = () => drawer.evaluate((d) => d.contains(document.activeElement));
  for (const k of ['Tab', 'Shift+Tab', 'Shift+Tab', 'Tab', 'Tab']) {
    await page.keyboard.press(k);
    expect(await inside(), k).toBe(true);
  }
  for (let i = 0; i < 15; i++) await page.keyboard.press('Tab');
  expect(await inside()).toBe(true);
  // Nothing entered: it closes at once, and the keyboard is back on the button.
  await page.keyboard.press('Escape');
  await expect(drawer).toBeHidden();
  await expect(add).toBeFocused();

  await page.keyboard.press('Enter');
  await drawer.locator('input[name="name"]').fill('unsaved.home.arpa');
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('drawer-unsaved')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('drawer-unsaved')).toBeHidden();
  await expect(drawer.locator('input[name="name"]')).toHaveValue('unsaved.home.arpa');
  await page.keyboard.press('Escape');
  await page.getByTestId('drawer-unsaved').getByRole('button', { name: 'Discard' }).click();
  await expect(drawer).toBeHidden();
});

test('api_006 a second click on Older adds no entry twice', async ({ page }) => {
  await signIn(page);
  const entry = (seq: number) => ({ seq, at: '2026-12-01T10:00:00Z', actor: `who-${seq}`, actorKind: 'user', action: 'auth.login', target: 'x', remote: null, reason: null, detail: null, hash: `${seq}` });
  let older = 0;
  let go = () => {};
  const held = new Promise<void>((r) => (go = r));
  await page.route('**/api/v1/audit?*', async (r) => {
    if (!new URL(r.request().url()).searchParams.get('cursor')) return r.fulfill({ json: { items: [entry(2)], nextCursor: 'c1' } });
    older++;
    await held;
    return r.fulfill({ json: { items: [entry(1)] } });
  });
  await page.goto('/#/settings?tab=audit');
  await expect(page.getByText('who-2')).toBeVisible();
  await page.getByRole('button', { name: 'Older' }).evaluate((b: HTMLButtonElement) => {
    b.click();
    b.click();
  });
  go();
  await expect(page.getByText('who-1')).toHaveCount(1);
  expect(older).toBe(1);
});

test('api_003 a sign-out that failed says so on the sign-in page', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/v1/auth/logout', (r) => r.fulfill({ status: 503, body: '' }));
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByTestId('sign-out-failed')).toBeVisible();
  await page.unroute('**/api/v1/auth/logout');
  // The session was never ended: it is there after a reload, and a sign-out that works says nothing.
  await page.reload();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
  await expect(page.getByTestId('sign-out-failed')).toHaveCount(0);
});

test('agt_007 the header with a change to review fits a phone', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await page.route('**/api/v1/plans', (r) => r.fulfill({ json: { items: [{ id: 'p', state: 'pending' }, { id: 'q', state: 'pending' }] } }));
  await signIn(page);
  await expect(page.getByTestId('agent-inbox')).toHaveText('2 agent changes to review');
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
});
