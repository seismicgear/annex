/**
 * Monolith stage for Annex onboarding.
 *
 * Uses the real KI Store membership monolith renderer vendored from Array's
 * Memberships tab (ui/monolith/*), which renders the fractured, bevelled
 * mineral monoliths on the local GPU with WebGL2 and falls back to the store's
 * Canvas2D projection. The field geometry is the store's "unlimited" fractured
 * array (five monoliths), and the hero material is used for the centrepiece.
 */
import { useEffect, useRef } from 'react';
import { createMonolithRenderer, type MonolithRenderer } from './monolith/monolith-renderer.mjs';
import { createMembershipCanvas } from './monolith/membership-canvas.js';
import { getActiveAccentRgb01 } from '@/lib/accent-theme';

const QUIET = Object.freeze({ x: 0.5, width: 0.64 });

// Store composition (membership-monolith.js createMembershipMonolithField),
// copied so the outlines, fractures, chips and suspension match exactly.
export function createAnnexMonolithField(width: number, height: number, count = 5) {
  const centers = count === 1 ? [0.5] : count === 2 ? [0.33, 0.67] : [0.15, 0.325, 0.5, 0.675, 0.85];
  const outlines = [
    [[-0.5, -0.39], [-0.08, -0.49], [0.17, -0.37], [0.5, -0.44], [0.5, 0.38], [0.31, 0.49], [-0.3, 0.54], [-0.5, 0.41]],
    [[-0.5, -0.47], [-0.19, -0.35], [0.12, -0.5], [0.5, -0.38], [0.5, 0.43], [0.17, 0.5], [-0.08, 0.36], [-0.5, 0.47]],
    [[-0.5, -0.43], [-0.36, -0.5], [0.43, -0.5], [0.5, -0.4], [0.5, 0.43], [0.12, 0.33], [-0.19, 0.48], [-0.5, 0.36]],
  ];
  const field: Array<Record<string, unknown>> = [];
  for (let slot = 0; slot < count; slot++) {
    const depthScale = count === 5 ? [0.82, 0.94, 1, 0.94, 0.82][slot] : 1;
    const bodyHeight = height * 0.83 * depthScale;
    const bodyWidth = Math.min(bodyHeight * 0.29, width / (count + 1) * 0.74);
    const top = height * (count === 5 ? 0.1 + (1 - depthScale) * 0.32 : 0.055);
    for (let part = 0; part < 3; part++) field.push({
      index: field.length, group: slot, kind: 'slab', side: slot % 2 ? 1 : -1,
      seed: 320 + slot * 31 + part * 117, depth: 0.96, distance: 6,
      x: centers[slot] + [0, -0.012, 0.008][part] * depthScale,
      y: (top + bodyHeight * [0.17, 0.49, 0.815][part]) / height,
      width: bodyWidth * [1, 0.98, 1.02][part], height: bodyHeight * [0.32, 0.28, 0.32][part],
      thickness: 0.34, tilt: [-0.045, 0.035, -0.025][part], yaw: -0.37,
      speed: 0.42 + slot * 0.045, phase: slot * 0.72 + part * 0.65,
      direction: 1, drift: 0.22, suspension: 0.2, outline: outlines[part],
    });
    for (let chip = 0; chip < 2; chip++) field.push({
      index: field.length, group: slot, kind: 'fragment', side: chip % 2 ? 1 : -1,
      seed: 940 + slot * 37 + chip * 13, depth: 0.96, distance: 6,
      x: centers[slot] + (chip % 2 ? 1 : -1) * bodyWidth / width * (0.58 + chip * 0.035),
      y: (top + bodyHeight * (0.29 + chip * 0.12)) / height,
      width: bodyWidth * (0.08 + chip * 0.014), height: bodyWidth * (0.16 + chip * 0.018),
      thickness: 0.5, tilt: (chip % 2 ? -0.3 : 0.3), yaw: -0.5,
      speed: 0.55, phase: chip * 0.9 + slot, direction: 1, drift: 0.5, suspension: 0.25,
    });
  }
  return field;
}

export interface MonolithStageProps {
  count?: number;
  /** How many monoliths (1..count) are currently revealed & assembling. Defaults to count. */
  visibleCount?: number;
  tierPulse: number;
  charge: number;
  excitement: number;
  failed?: boolean;
  /** Subtle background use: slower cadence. */
  subtle?: boolean;
  className?: string;
}

export function MonolithStage({ count = 5, visibleCount, tierPulse, charge, excitement, failed = false, subtle = false, className }: MonolithStageProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const effectiveVisible = visibleCount === undefined ? count : Math.max(0, Math.min(count, Math.round(visibleCount)));
  const drive = useRef({ tierPulse, charge, excitement, failed, visibleCount: effectiveVisible });
  drive.current = { tierPulse, charge, excitement, failed, visibleCount: effectiveVisible };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const win = canvas.ownerDocument.defaultView ?? window;
    const doc = canvas.ownerDocument;
    const motionQuery = typeof win.matchMedia === 'function' ? win.matchMedia('(prefers-reduced-motion: reduce)') : null;
    let renderer: MonolithRenderer | null = null;
    let kind = 'none';
    try {
      renderer = createMonolithRenderer(canvas, { heroDetail: false });
      kind = 'webgl';
    } catch {
      renderer = null;
    }
    if (!renderer) {
      try { renderer = createMembershipCanvas(canvas, { heroDetail: false }); kind = renderer ? 'canvas2d' : 'none'; } catch { renderer = null; }
    }
    const host = canvas.parentElement;
    if (host) host.dataset.monolithRenderer = kind;
    if (!renderer) return;
    const active = renderer;

    let width = 0, height = 0, dpr = 1;
    let raf = 0;
    let last = 0;
    let time = 12;
    let disposed = false;
    let shownPulse = drive.current.tierPulse;
    let shownCharge = 0; // rises from dark on mount: the monoliths "power on"
    const revealOrder = count === 5 ? [2, 1, 3, 0, 4] : Array.from({ length: count }, (_, idx) => idx);
    const assembly = Array.from({ length: count }, () => (subtle ? 1 : 0));
    const pointer = { x: 0, y: 0 };
    const aim = { x: 0, y: 0 };
    const fps = subtle ? 20 : 30;

    const measure = () => {
      const w = canvas.clientWidth, h = canvas.clientHeight;
      if (!w || !h) return false;
      const ratio = Math.min(Math.max(win.devicePixelRatio || 1, 1.5), 2.5, Math.sqrt(2_000_000 / (w * h)));
      if (w === width && h === height && ratio === dpr) return true;
      width = w; height = h; dpr = ratio;
      active.resize(width, height, dpr, QUIET, createAnnexMonolithField(width, height, count), 0.85);
      return true;
    };

    const reduced = () => motionQuery?.matches === true;

    const draw = (dt: number) => {
      if (!measure()) return;
      const target = drive.current;
      // Ease toward the REAL target only; never past it.
      const blend = reduced() ? 1 : 1 - Math.exp(-dt * 2.4);
      shownPulse += (target.tierPulse - shownPulse) * blend;
      const chargeTarget = target.failed ? target.charge : target.charge;
      shownCharge += (chargeTarget - shownCharge) * (reduced() ? 1 : 1 - Math.exp(-dt * 1.6));
      time += dt;
      const liveRgb = getActiveAccentRgb01();
      const accent = target.failed ? [liveRgb[0] * 0.55, liveRgb[1] * 0.48, liveRgb[2] * 0.48] : liveRgb;
      const isReduced = reduced();
      for (let rank = 0; rank < count; rank++) {
        const slot = revealOrder[rank];
        const want = rank < target.visibleCount ? 1 : 0;
        if (isReduced) {
          assembly[slot] = want;
        } else if (want > assembly[slot]) {
          assembly[slot] = Math.min(1, assembly[slot] + dt * 0.42);
        } else if (want < assembly[slot]) {
          assembly[slot] = Math.max(0, assembly[slot] - dt * 0.7);
        }
      }
      try {
        active.render({
          time, dt, pointer, mix: 1,
          energy: 0.28 + shownCharge * 0.2,
          impulse: 0, phase: 1,
          excitement: isReduced ? 0.05 : target.excitement,
          accent, signalColor: accent, signalStrength: 0,
          spectrum: 0, atmosphere: false,
          tierCharge: [shownCharge, shownCharge, shownCharge],
          tierPulse: shownPulse,
          groupAssembly: assembly.slice(),
        });
        if (host) host.classList.add('is-painted');
      } catch {
        if (host) host.dataset.monolithRenderer = 'failed';
      }
    };

    const tick = (now: number) => {
      raf = 0;
      if (disposed || doc.hidden) return;
      if (reduced()) { draw(0); return; }
      if (last && now - last < 1000 / fps - 1) { raf = win.requestAnimationFrame(tick); return; }
      const dt = last ? Math.min((now - last) / 1000, 0.08) : 1 / fps;
      last = now;
      pointer.x += (aim.x - pointer.x) * 0.1;
      pointer.y += (aim.y - pointer.y) * 0.1;
      draw(dt);
      raf = win.requestAnimationFrame(tick);
    };
    const sync = () => {
      if (raf) win.cancelAnimationFrame(raf);
      raf = 0;
      last = 0;
      if (disposed || doc.hidden) return;
      if (reduced()) { draw(0); return; }
      raf = win.requestAnimationFrame(tick);
    };
    const onPointer = (e: PointerEvent) => {
      const r = canvas.getBoundingClientRect();
      aim.x = ((e.clientX - r.left) / Math.max(1, r.width) - 0.5) * 2;
      aim.y = ((e.clientY - r.top) / Math.max(1, r.height) - 0.5) * 2;
    };
    const onResize = () => { width = 0; sync(); };
    win.addEventListener('pointermove', onPointer, { passive: true });
    win.addEventListener('resize', onResize);
    doc.addEventListener('visibilitychange', sync);
    motionQuery?.addEventListener?.('change', sync);
    const ro = typeof win.ResizeObserver === 'function' ? new win.ResizeObserver(onResize) : null;
    ro?.observe(canvas);
    // Repaint when the real state changes under reduced motion (no loop runs).
    const poll = win.setInterval(() => { if (reduced() && !doc.hidden) draw(0); }, 500);
    sync();

    return () => {
      disposed = true;
      if (raf) win.cancelAnimationFrame(raf);
      win.clearInterval(poll);
      win.removeEventListener('pointermove', onPointer);
      win.removeEventListener('resize', onResize);
      doc.removeEventListener('visibilitychange', sync);
      motionQuery?.removeEventListener?.('change', sync);
      ro?.disconnect();
      try { active.destroy(); } catch { /* already gone */ }
    };
  }, [count, subtle]);

  return <canvas ref={canvasRef} className={className ?? 'annex-monolith-canvas'} aria-hidden="true" />;
}
