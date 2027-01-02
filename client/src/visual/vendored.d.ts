declare module '*/monolith-renderer.mjs' {
  export interface MonolithRenderer {
    resize(w: number, h: number, ratio: number, quiet: { x: number; width: number }, items: unknown[], level?: number): void;
    render(state: Record<string, unknown>): boolean;
    frameState(): { status: string; revision: number };
    destroy(): void;
  }
  export function createMonolithRenderer(canvas: HTMLCanvasElement, options?: { heroDetail?: boolean; onFrameComplete?: (info: { painted: boolean }) => void }): MonolithRenderer;
}
declare module '*/membership-canvas.js' {
  import type { MonolithRenderer } from '*/monolith-renderer.mjs';
  export function createMembershipCanvas(canvas: HTMLCanvasElement, options?: { heroDetail?: boolean }): MonolithRenderer | null;
}
