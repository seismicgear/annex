/**
 * Onboarding ceremony: matrix rain backdrop, the store's monoliths, and a step
 * rail whose state comes only from Annex's real startup state.
 */
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { mountMatrixRain, type MatrixRainHandle } from '@/visual/matrix-rain';
import { MonolithStage } from '@/visual/MonolithStage';
import { ACCENT_COLORS } from '@/lib/accent-colors';
import { setActiveAccentHex, useAccentColor } from '@/lib/accent-theme';
import { deriveCeremony, monolithDrive, type CeremonyInput } from '@/visual/onboarding-progress';
import type { IdentityPhase } from '@/stores/identity';
import '@/visual/annex-visual.css';

export function MatrixRainBackdrop({ intensity = 1, className }: { intensity?: number; className?: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const handle = useRef<MatrixRainHandle | null>(null);
  useEffect(() => {
    if (!ref.current) return;
    let mounted: MatrixRainHandle | null = null;
    try { mounted = mountMatrixRain(ref.current, { intensity }); } catch { mounted = null; }
    handle.current = mounted;
    return () => { mounted?.destroy(); handle.current = null; };
    // intensity changes are applied through the handle below
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => { handle.current?.setIntensity(intensity); }, [intensity]);
  return <canvas ref={ref} className={className ?? 'annex-matrix-rain'} aria-hidden="true" data-annex-rain="" />;
}

export function OnboardingCeremony({ input, children }: { input: CeremonyInput; children: ReactNode }) {
  const lastPhase = useRef<IdentityPhase | null>(null);
  const [phaseBeforeError, setPhaseBeforeError] = useState<IdentityPhase | null>(null);
  useEffect(() => {
    if (input.phase !== 'error') {
      lastPhase.current = input.phase;
      setPhaseBeforeError(input.phase);
    }
  }, [input.phase]);

  const activeAccent = useAccentColor();
  const state = deriveCeremony({ ...input, phaseBeforeError: input.phase === 'error' ? (lastPhase.current ?? phaseBeforeError) : null });
  const drive = monolithDrive(state);
  const ceremony = state.current >= 2 || input.phase === 'generating';
  const visibleMonoliths = Math.min(5, Math.max(1, state.current + 1));

  return (
    <div
      className={`annex-onboarding${ceremony ? ' annex-onboarding--ceremony' : ''}${state.failed ? ' annex-onboarding--failed' : ''}`}
      data-ceremony-step={state.current}
      data-ceremony-progress={state.progress.toFixed(3)}
      data-ceremony-failed={state.failed ? 'true' : 'false'}
      data-monolith-count={visibleMonoliths}
    >
      <MatrixRainBackdrop intensity={state.failed ? 0.45 : ceremony ? 1 : 0.8} />
      <div className="annex-onboarding__stage" aria-hidden="true">
        <MonolithStage visibleCount={visibleMonoliths} tierPulse={drive.tierPulse} charge={drive.charge} excitement={drive.excitement} failed={state.failed} />
      </div>
      <div className="annex-onboarding__content">{children}</div>
      <ol className="annex-step-rail" aria-label="Setup progress">
        {state.steps.map((step, index) => (
          <li key={step.id} className={`annex-step annex-step--${step.state}`} aria-current={step.state === 'active' || step.state === 'error' ? 'step' : undefined}>
            <span className="annex-step__marker" aria-hidden="true">{step.state === 'done' ? '\u2713' : step.state === 'error' ? '!' : index + 1}</span>
            <span className="annex-step__label">{step.label}</span>
          </li>
        ))}
      </ol>
      <p className="annex-ceremony-caption" aria-live="polite">{state.caption}</p>
      <div className="annex-accent-bar" role="group" aria-label="Accent color">
        <span className="annex-accent-bar__label">Accent</span>
        {ACCENT_COLORS.map((color) => (
          <button
            key={color}
            type="button"
            aria-label={`Set accent color ${color}`}
            aria-pressed={activeAccent === color.toLowerCase()}
            className={`annex-accent-swatch${activeAccent === color.toLowerCase() ? ' annex-accent-swatch--active' : ''}`}
            style={{ background: color }}
            onClick={() => setActiveAccentHex(color, true)}
          />
        ))}
      </div>
    </div>
  );
}
