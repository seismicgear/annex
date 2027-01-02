/** Subtle matrix rain + monolith treatment for reconnect and empty states. */
import type { ReactNode } from 'react';
import { MatrixRainBackdrop } from './OnboardingCeremony';
import { MonolithStage } from './MonolithStage';

export function AmbientVisual({ monolith = true, intensity = 0.38, count = 3 }: { monolith?: boolean; intensity?: number; count?: number }) {
  return (
    <div className="annex-empty-visual" aria-hidden="true">
      <MatrixRainBackdrop intensity={intensity} />
      {monolith && (
        <div className="annex-ambient__monolith">
          <MonolithStage count={count} tierPulse={1.1} charge={0.7} excitement={0.08} subtle />
        </div>
      )}
    </div>
  );
}

export function AmbientScreen({ children }: { children: ReactNode }) {
  return (
    <main className="startup-mode-selector annex-ambient">
      <MatrixRainBackdrop intensity={0.55} />
      <div className="annex-ambient__monolith">
        <MonolithStage count={1} tierPulse={0.8} charge={0.8} excitement={0.1} subtle />
      </div>
      {children}
    </main>
  );
}
