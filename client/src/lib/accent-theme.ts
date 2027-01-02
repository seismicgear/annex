import { useEffect, useState } from 'react';

export const DEFAULT_ACCENT = '#e63946';
const STORAGE_KEY = 'annex.user_accent_color';
const HEX_RE = /^#[0-9a-fA-F]{6}$/;

const listeners = new Set<(hex: string) => void>();

export function normalizeAccentHex(raw?: string | null): string {
  if (typeof raw === 'string' && HEX_RE.test(raw.trim())) {
    return raw.trim().toLowerCase();
  }
  return DEFAULT_ACCENT;
}

export function hexToRgb255(hex: string): [number, number, number] {
  const clean = normalizeAccentHex(hex);
  return [
    parseInt(clean.slice(1, 3), 16),
    parseInt(clean.slice(3, 5), 16),
    parseInt(clean.slice(5, 7), 16),
  ];
}

export function hexToRgb01(hex: string): [number, number, number] {
  const clean = normalizeAccentHex(hex);
  if (clean === DEFAULT_ACCENT) {
    return [1.0, 0.255, 0.392];
  }
  const [r, g, b] = hexToRgb255(clean);
  return [r / 255, g / 255, b / 255];
}

function mixChannel(a: number, b: number, t: number): number {
  return Math.round(Math.max(0, Math.min(255, a + (b - a) * t)));
}

function rgbToHex(r: number, g: number, b: number): string {
  return '#' + [r, g, b].map(v => v.toString(16).padStart(2, '0')).join('');
}

function relativeLuminance(r: number, g: number, b: number): number {
  const s = [r, g, b].map(v => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * s[0] + 0.7152 * s[1] + 0.0722 * s[2];
}

export function computeAccentTokens(hex: string) {
  const clean = normalizeAccentHex(hex);
  const [r, g, b] = hexToRgb255(clean);
  let strongR = Math.round(r * 0.78);
  let strongG = Math.round(g * 0.78);
  let strongB = Math.round(b * 0.78);
  if (relativeLuminance(strongR, strongG, strongB) > 0.24) {
    strongR = Math.round(r * 0.56);
    strongG = Math.round(g * 0.56);
    strongB = Math.round(b * 0.56);
  }
  let tr = r, tg = g, tb = b;
  if (clean === DEFAULT_ACCENT) {
    tr = 0xff; tg = 0x8a; tb = 0x92;
  } else {
    let blend = 0.25;
    while (relativeLuminance(tr, tg, tb) < 0.32 && blend <= 0.85) {
      tr = mixChannel(r, 255, blend);
      tg = mixChannel(g, 255, blend);
      tb = mixChannel(b, 255, blend);
      blend += 0.12;
    }
  }
  return {
    accent: clean,
    accentStrong: rgbToHex(strongR, strongG, strongB),
    accentText: rgbToHex(tr, tg, tb),
    accentRgb: `${r}, ${g}, ${b}`,
    tint15: `rgba(${r}, ${g}, ${b}, 0.15)`,
    tint30: `rgba(${r}, ${g}, ${b}, 0.30)`,
    bgTint: `rgba(${r}, ${g}, ${b}, 0.04)`,
    borderTint: `rgba(${r}, ${g}, ${b}, 0.25)`,
  };
}

let currentAccent: string = (() => {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return normalizeAccentHex(window.localStorage.getItem(STORAGE_KEY));
    }
  } catch { /* ignore */ }
  return DEFAULT_ACCENT;
})();

export function applyAccentToDocument(hex: string): void {
  if (typeof document === 'undefined' || !document.documentElement) return;
  const tokens = computeAccentTokens(hex);
  const style = document.documentElement.style;
  style.setProperty('--accent', tokens.accent);
  style.setProperty('--accent-strong', tokens.accentStrong);
  style.setProperty('--accent-text', tokens.accentText);
  style.setProperty('--accent-rgb', tokens.accentRgb);
  style.setProperty('--accent-tint-15', tokens.tint15);
  style.setProperty('--accent-tint-30', tokens.tint30);
  style.setProperty('--persona-accent', tokens.accent);
  style.setProperty('--persona-bg-tint', tokens.bgTint);
  style.setProperty('--persona-border-tint', tokens.borderTint);
  document.documentElement.dataset.annexAccent = tokens.accent;
}

export function getActiveAccentHex(): string { return currentAccent; }
export function getActiveAccentRgb255(): [number, number, number] { return hexToRgb255(currentAccent); }
export function getActiveAccentRgb01(): [number, number, number] { return hexToRgb01(currentAccent); }

export function setActiveAccentHex(hex: string, persist = true): string {
  const clean = normalizeAccentHex(hex);
  currentAccent = clean;
  if (persist) {
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        window.localStorage.setItem(STORAGE_KEY, clean);
      }
    } catch { /* ignore */ }
  }
  applyAccentToDocument(clean);
  for (const fn of listeners) { try { fn(clean); } catch { /* ignore */ } }
  return clean;
}

export function subscribeAccent(fn: (hex: string) => void): () => void {
  listeners.add(fn);
  return () => { listeners.delete(fn); };
}

export function useAccentColor(): string {
  const [hex, setHex] = useState<string>(currentAccent);
  useEffect(() => { setHex(currentAccent); return subscribeAccent(setHex); }, []);
  return hex;
}

applyAccentToDocument(currentAccent);
