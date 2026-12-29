<script lang="ts" module>
  /** The drawers that are open, the top one last. */
  const open: HTMLElement[] = [];
</script>

<script lang="ts">
  import type { Snippet } from 'svelte';
  import { tr } from '../i18n';
  const { t } = tr('drawer');

  // `titleLang`: the language of the title when it is not the page's (the in-app help's English on a translated page).
  // `unsaved`: the form in it has changes that closing throws away. Escape and a click beside the drawer then ask first; ✕ closes.
  let {
    title,
    titleLang,
    onclose,
    unsaved = false,
    children,
  }: { title: string; titleLang?: string; onclose: () => void; unsaved?: boolean; children: Snippet } = $props();
  let panel = $state<HTMLElement | undefined>();
  let asking = $state(false);
  let keep = $state<HTMLButtonElement | undefined>();

  // REQ: API-005 — the keyboard stays in the dialog, and goes back to what opened it. A drawer opened from another one is on top:
  // it alone hears the keys.
  $effect(() => {
    const el = panel;
    if (!el) return;
    const from = document.activeElement;
    open.push(el);
    el.focus();
    return () => {
      open.splice(open.indexOf(el), 1);
      if (from instanceof HTMLElement && from.isConnected) from.focus();
    };
  });
  $effect(() => {
    if (asking) keep?.focus();
  });
  $effect(() => {
    if (!unsaved) asking = false;
  });

  function leave() {
    if (unsaved) asking = true;
    else onclose();
  }
  function key(e: KeyboardEvent) {
    if (!panel || open.at(-1) !== panel || e.defaultPrevented) return;
    if (e.key === 'Escape') {
      if (asking) asking = false;
      else leave();
    } else if (e.key === 'Tab') {
      const stops = [...panel.querySelectorAll<HTMLElement>('a[href], button, input, select, textarea, summary, [tabindex]')].filter(
        (x) => x.tabIndex >= 0 && !x.matches(':disabled') && x.getClientRects().length > 0,
      );
      const at = document.activeElement;
      const inside = at instanceof HTMLElement && panel.contains(at) && at !== panel;
      const to = e.shiftKey ? (!inside || at === stops[0] ? stops.at(-1) : undefined) : !inside || at === stops.at(-1) ? stops[0] : undefined;
      if (!to) return;
      e.preventDefault();
      to.focus();
    }
  }
</script>

<svelte:window onkeydown={key} />

<div class="backdrop" role="presentation" onclick={leave}></div>
<div class="drawer" role="dialog" aria-modal="true" aria-label={title} tabindex="-1" bind:this={panel}>
  <header>
    <h2 lang={titleLang}>{title}</h2>
    <button class="link" onclick={onclose} aria-label={t('Close')}>✕</button>
  </header>
  {#if asking}
    <div class="notice warn ask" role="alertdialog" aria-label={t('Discard your changes?')} data-testid="drawer-unsaved">
      <span>{t('Discard your changes?')}</span>
      <button type="button" bind:this={keep} onclick={() => (asking = false)}>{t('Keep editing')}</button>
      <button type="button" onclick={onclose}>{t('Discard')}</button>
    </div>
  {/if}
  <div class="body">{@render children()}</div>
</div>

<style>
  /* REQ: API-013 — below a test language pack's banner, when there is one. */
  .backdrop {
    position: fixed;
    inset: 0;
    top: var(--devpack-h, 0px);
    background: rgb(0 0 0 / 35%);
    z-index: 20;
  }
  .drawer {
    position: fixed;
    top: var(--devpack-h, 0px);
    right: 0;
    bottom: 0;
    width: min(640px, 100vw);
    background: var(--bg);
    border-left: 1px solid var(--border);
    z-index: 21;
    display: flex;
    flex-direction: column;
    outline: none;
    /* Opened from a "?" inside a page heading, it would otherwise take the heading's size and
       weight: the body text's own type, whatever it sits in. */
    font: 14px/1.45 system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
    font-weight: 400;
    letter-spacing: normal;
    text-transform: none;
    text-align: left;
    white-space: normal;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--surface);
  }
  header h2 {
    margin: 0;
    word-break: break-all;
  }
  .ask {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin: 12px 16px 0;
  }
  .body {
    overflow-y: auto;
    padding: 16px;
    display: grid;
    gap: 14px;
    align-content: start;
  }
</style>
