import { getActiveAccentRgb255 } from '@/lib/accent-theme';
/**
 * Annex matrix rain.
 *
 * Ported from the live monolithannex.com background,
 * seismicgear/monolith-annex public/assets/js/canvas.js (glyph set, ZKP words,
 * trail lengths, speeds, red palette, head glow, cursor brighten). The drawing
 * rules are kept; the lifecycle is adapted to the desktop app:
 *   - mounted into a caller-owned canvas instead of prepending to <body>
 *   - device-pixel-ratio backing store so glyphs stay crisp on HiDPI displays
 *   - frame-rate cap (foreground / unfocused / hidden), paused while hidden
 *   - prefers-reduced-motion draws one static frame and never animates
 *   - intensity scales the whole field for subtle sign-in / empty states
 */

export interface MatrixRainOptions {
  /** 0..1 multiplier on glyph opacity. 1 = the site's full background. */
  intensity?: number;
  /** Frames per second while the window is focused and visible. */
  fps?: number;
  /** Frames per second while the window is visible but not focused. */
  unfocusedFps?: number;
  /** React to the pointer the way the site does. */
  cursorReveal?: boolean;
  /** Force a static frame regardless of the OS preference. */
  staticFrame?: boolean;
}

export interface MatrixRainHandle {
  destroy(): void;
  setIntensity(intensity: number): void;
  /** Number of frames actually painted (for tests and perf checks). */
  frames(): number;
  reducedMotion(): boolean;
}

// ZKP / cryptography / Annex themed glyphs.
const GLYPHS = [
  '0', '1', 'x', 'y', 'z', 'p', 'q', 'g', 'h', 'k', 'n', 'r', 's',
  '\u03C0', '\u03A3', '\u0394', '\u03BB', '\u03B1', '\u03B2', '\u03B3',
  '\u03B4', '\u03B5', '\u03B6', '\u03B8', '\u03C3', '\u03C6', '\u03C8',
  '\u2297', '\u2295', '\u2208', '\u2209', '\u2261', '\u2260',
  '\u221E', '\u2203', '\u2200', '\u22C5', '\u2227', '\u2228',
  'f', 'a', 'b', 'c', 'd', 'e',
  '{', '}', '(', ')', '=', '<', '>', '!', '#', '*', '&', '|', '^', '~',
];

// ZKP words that occasionally spell out vertically in streams.
const ZKP_WORDS = [
  'PROOF', 'VERIFY', 'WITNESS', 'COMMIT', 'SNARK', 'STARK',
  'GROTH', 'PLONK', 'NULLIFIER', 'MERKLE', 'HASH', 'PROVER',
  'ORACLE', 'CIRCUIT', 'SIGMA', 'PEDERSEN', 'BULLETPROOF',
  'RECURSIVE', 'ZKROLLUP', 'FIAT-SHAMIR',
];

const FONT_SIZE = 16;
const COLUMN_SPACING = 1.22;
const TRAIL_MIN = 12;
const TRAIL_MAX = 22;
const SWAP_CHANCE = 0.002;
const CURSOR_RADIUS = 120;

interface Cell { glyph: string }
interface Stream {
  gridY: number;
  speed: number;
  baseOpacity: number;
  isForeground: boolean;
  cells: Cell[];
  trailLen: number;
  word: string | null;
  wordOffset: number;
  distSinceSpawn: number;
}

export function mountMatrixRain(canvas: HTMLCanvasElement, options: MatrixRainOptions = {}): MatrixRainHandle {
  const win = canvas.ownerDocument.defaultView ?? window;
  const doc = canvas.ownerDocument;
  const ctx = canvas.getContext('2d');
  let intensity = options.intensity ?? 1;
  const fps = options.fps ?? 30;
  const unfocusedFps = options.unfocusedFps ?? 12;
  const cursorReveal = options.cursorReveal ?? true;
  const motionQuery = typeof win.matchMedia === 'function' ? win.matchMedia('(prefers-reduced-motion: reduce)') : null;
  const reduced = () => options.staticFrame === true || motionQuery?.matches === true;

  let frames = 0;
  let destroyed = false;
  let raf = 0;
  let lastPaint = 0;
  let lastTick = 0;
  let cssWidth = 1;
  let cssHeight = 1;
  let dpr = 1;
  let streams: Stream[] = [];
  let columns = 0;
  let mouseX = -1000;
  let mouseY = -1000;
  let focused = typeof doc.hasFocus === 'function' ? doc.hasFocus() : true;

  const pickGlyph = () => GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
  const pickGlyphForStream = (stream: Stream) => {
    if (stream.word) {
      const cellIndex = stream.cells.length;
      const wordStart = stream.wordOffset;
      const wordEnd = wordStart + stream.word.length;
      if (cellIndex >= wordStart && cellIndex < wordEnd) {
        return stream.word[cellIndex - wordStart];
      }
    }
    return pickGlyph();
  };

  function createStream(randomStart: boolean): Stream {
    // Start the first frame with visible trails (site behaviour).
    const start = randomStart
      ? Math.min(cssHeight, FONT_SIZE * 2) + Math.random() * Math.max(0, cssHeight - FONT_SIZE * 2)
      : 0;
    const isForeground = Math.random() < 0.3;
    const trailLen = TRAIL_MIN + Math.floor(Math.random() * (TRAIL_MAX - TRAIL_MIN));
    let word: string | null = null;
    let wordOffset = 0;
    if (Math.random() < 0.12) {
      word = ZKP_WORDS[Math.floor(Math.random() * ZKP_WORDS.length)];
      wordOffset = Math.floor(Math.random() * Math.max(1, trailLen - word.length));
    }
    const stream: Stream = {
      gridY: start,
      speed: isForeground ? (0.04 + Math.random() * 0.03) : (0.015 + Math.random() * 0.02),
      baseOpacity: isForeground ? 0.85 : (0.2 + Math.random() * 0.25),
      isForeground,
      cells: [],
      trailLen,
      word,
      wordOffset,
      distSinceSpawn: 0,
    };
    if (randomStart) {
      for (let cell = 0; cell < trailLen; cell++) stream.cells.push({ glyph: pickGlyphForStream(stream) });
    }
    return stream;
  }

  function resize() {
    const rect = canvas.getBoundingClientRect();
    cssWidth = Math.max(1, Math.round(rect.width || win.innerWidth));
    cssHeight = Math.max(1, Math.round(rect.height || win.innerHeight));
    dpr = Math.min(win.devicePixelRatio || 1, 3);
    canvas.width = Math.round(cssWidth * dpr);
    canvas.height = Math.round(cssHeight * dpr);
    const newCols = Math.floor(cssWidth / (FONT_SIZE * COLUMN_SPACING));
    const oldStreams = streams;
    streams = [];
    for (let i = 0; i < newCols; i++) streams[i] = oldStreams[i] || createStream(true);
    columns = newCols;
  }

  /** steps scales the site's per-frame advance to the elapsed time (site ran at display rate). */
  function paint(steps: number, flicker: boolean) {
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    // Full clear each frame, then the site's #0a0a0a ground.
    ctx.clearRect(0, 0, cssWidth, cssHeight);
    ctx.fillStyle = '#0a0a0a';
    ctx.fillRect(0, 0, cssWidth, cssHeight);
    ctx.font = FONT_SIZE + 'px monospace';
    ctx.textBaseline = 'alphabetic';

    for (let i = 0; i < columns; i++) {
      const s = streams[i];
      const x = i * FONT_SIZE * COLUMN_SPACING;

      s.distSinceSpawn += s.speed * FONT_SIZE * steps;
      while (s.distSinceSpawn >= FONT_SIZE) {
        s.distSinceSpawn -= FONT_SIZE;
        s.gridY += FONT_SIZE;
        const newGlyph = pickGlyphForStream(s);
        s.cells.push({ glyph: newGlyph });
        if (s.cells.length > s.trailLen) s.cells.shift();
      }

      const headY = s.gridY + s.distSinceSpawn;

      for (let t = 0; t < s.cells.length; t++) {
        const cell = s.cells[t];
        const cellY = headY - (s.cells.length - 1 - t) * FONT_SIZE;
        if (cellY < -FONT_SIZE || cellY > cssHeight + FONT_SIZE) continue;

        if (flicker && t < s.cells.length - 1 && Math.random() < SWAP_CHANCE) cell.glyph = pickGlyph();

        const age = (t + 1) / s.cells.length;
        let alpha = s.baseOpacity * Math.pow(age, 2.2);
        let r: number, g: number, b: number;
        const isHead = t === s.cells.length - 1;

        const dx = x - mouseX;
        const dy = cellY - mouseY;
        const proximity = cursorReveal ? Math.max(0, 1 - Math.sqrt(dx * dx + dy * dy) / CURSOR_RADIUS) : 0;

        const [ar, ag, ab] = getActiveAccentRgb255();
        if (isHead) {
          r = Math.min(255, Math.round(ar + (255 - ar) * 0.62));
          g = Math.min(255, Math.round(ag + (255 - ag) * 0.62));
          b = Math.min(255, Math.round(ab + (255 - ab) * 0.62));
          alpha = Math.min(1.0, s.baseOpacity * 1.4);
          ctx.font = 'bold ' + FONT_SIZE + 'px monospace';
          ctx.shadowColor = 'rgba(' + ar + ',' + ag + ',' + ab + ',0.72)';
          ctx.shadowBlur = s.isForeground ? 15 : 8;
        } else if (age > 0.8) {
          r = Math.round(ar * 0.96);
          g = Math.round(ag * 0.92);
          b = Math.round(ab * 0.92);
        } else if (age > 0.4) {
          r = Math.round(ar * 0.68);
          g = Math.round(ag * 0.58);
          b = Math.round(ab * 0.58);
        } else {
          const tailScale = 0.34 + age * 0.34;
          r = Math.round(ar * tailScale);
          g = Math.round(ag * tailScale * 0.82);
          b = Math.round(ab * tailScale * 0.82);
        }

        if (proximity > 0) {
          alpha = Math.min(1.0, alpha + proximity * 0.6);
          r = Math.min(255, r + Math.floor(proximity * (255 - r) * 0.65));
          g = Math.min(255, g + Math.floor(proximity * (255 - g) * 0.55));
          b = Math.min(255, b + Math.floor(proximity * (255 - b) * 0.55));
          if (!isHead) {
            ctx.shadowColor = 'rgba(' + ar + ',' + ag + ',' + ab + ',' + (proximity * 0.55) + ')';
            ctx.shadowBlur = proximity * 10;
          }
        }

        ctx.fillStyle = 'rgba(' + r + ',' + g + ',' + b + ',' + alpha * intensity + ')';
        ctx.fillText(cell.glyph, x, cellY);

        if (isHead || proximity > 0) {
          ctx.shadowColor = 'transparent';
          ctx.shadowBlur = 0;
        }
        if (isHead) ctx.font = FONT_SIZE + 'px monospace';
      }

      if (headY > cssHeight + s.trailLen * FONT_SIZE) {
        streams[i] = createStream(false);
        streams[i].gridY = -(100 + Math.random() * 800);
      }
    }
    frames++;
  }

  const running = () => !destroyed && !doc.hidden && !reduced();

  function tick(now: number) {
    raf = 0;
    if (!running()) return;
    const interval = 1000 / (focused ? fps : unfocusedFps);
    if (!lastPaint || now - lastPaint >= interval - 1) {
      // The site advanced once per animation frame (~60 Hz). Scale by elapsed
      // time so a 30 fps cap keeps the same fall speed.
      const steps = lastTick ? Math.min(4, (now - lastTick) / (1000 / 60)) : 1;
      lastTick = now;
      lastPaint = now;
      paint(steps, true);
    }
    raf = win.requestAnimationFrame(tick);
  }

  function sync() {
    if (raf) { win.cancelAnimationFrame(raf); raf = 0; }
    if (destroyed) return;
    if (running()) {
      lastTick = 0;
      raf = win.requestAnimationFrame(tick);
    } else if (!doc.hidden) {
      // Reduced motion or paused: one settled still frame, no loop.
      paint(0, false);
    }
  }

  const onResize = () => { resize(); if (!running()) paint(0, false); };
  const onVisibility = () => sync();
  const onFocus = () => { focused = true; };
  const onBlur = () => { focused = false; };
  const onMove = (e: PointerEvent) => {
    const rect = canvas.getBoundingClientRect();
    mouseX = e.clientX - rect.left;
    mouseY = e.clientY - rect.top;
  };
  const onLeave = () => { mouseX = -1000; mouseY = -1000; };
  const onMotion = () => sync();

  resize();
  win.addEventListener('resize', onResize);
  doc.addEventListener('visibilitychange', onVisibility);
  win.addEventListener('focus', onFocus);
  win.addEventListener('blur', onBlur);
  if (cursorReveal) {
    win.addEventListener('pointermove', onMove, { passive: true });
    doc.addEventListener('pointerleave', onLeave);
  }
  motionQuery?.addEventListener?.('change', onMotion);
  const observer = typeof win.ResizeObserver === 'function' ? new win.ResizeObserver(onResize) : null;
  observer?.observe(canvas);
  sync();

  return {
    destroy() {
      destroyed = true;
      if (raf) win.cancelAnimationFrame(raf);
      raf = 0;
      win.removeEventListener('resize', onResize);
      doc.removeEventListener('visibilitychange', onVisibility);
      win.removeEventListener('focus', onFocus);
      win.removeEventListener('blur', onBlur);
      win.removeEventListener('pointermove', onMove);
      doc.removeEventListener('pointerleave', onLeave);
      motionQuery?.removeEventListener?.('change', onMotion);
      observer?.disconnect();
    },
    setIntensity(next: number) {
      intensity = next;
      if (!running()) paint(0, false);
    },
    frames: () => frames,
    reducedMotion: reduced,
  };
}
