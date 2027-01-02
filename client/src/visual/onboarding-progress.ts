/**
 * Maps Annex's REAL startup state onto the onboarding ceremony.
 *
 * Nothing here advances on a timer. Every stage is derived from the identity
 * store's phase and proving status, so the monolith light, the step rail and
 * the labels can only move when the app itself moves, and an error freezes the
 * ceremony at the step that failed instead of being animated over.
 */
import type { IdentityPhase, ProvingStatus } from '@/stores/identity';

export type CeremonyStepId = 'identity' | 'server' | 'register' | 'proof' | 'verify';
export type StepState = 'pending' | 'active' | 'done' | 'error';

export interface CeremonyStep {
  id: CeremonyStepId;
  label: string;
}

export const CEREMONY_STEPS: readonly CeremonyStep[] = [
  { id: 'identity', label: 'Identity keys' },
  { id: 'server', label: 'Choose server' },
  { id: 'register', label: 'Device enrollment' },
  { id: 'proof', label: 'Zero-knowledge proof' },
  { id: 'verify', label: 'Membership verified' },
];

export interface CeremonyInput {
  identityChecked: boolean;
  hasIdentity: boolean;
  serverReady: boolean;
  phase: IdentityPhase;
  provingStatus: ProvingStatus;
  passwordRequired: boolean;
  startupInitError: string | null;
  /** Last non-error phase observed, so an error marks the step that failed. */
  phaseBeforeError?: IdentityPhase | null;
}

export interface CeremonyState {
  steps: Array<CeremonyStep & { state: StepState }>;
  /** Index of the step the flow is on (0..4), 5 when complete. */
  current: number;
  /** 0..1 progress derived only from completed / active real steps. */
  progress: number;
  failed: boolean;
  /** Short description of the real state, for the ceremony caption. */
  caption: string;
}

const PROVING_CAPTION: Record<ProvingStatus, string> = {
  idle: 'Generating zero-knowledge proof',
  loading_assets: 'Loading proof assets',
  computing_witness: 'Computing witness',
  generating_proof: 'Generating proof',
};

export function deriveCeremony(input: CeremonyInput): CeremonyState {
  const { identityChecked, hasIdentity, serverReady, provingStatus, passwordRequired, startupInitError } = input;
  const phase: IdentityPhase = input.phase === 'error' && hasIdentity && input.phaseBeforeError && input.phaseBeforeError !== 'error'
    ? input.phaseBeforeError
    : input.phase;
  const errored = input.phase === 'error';
  let current = 0;
  let failed = false;
  let caption = 'Preparing Annex';
  // Fraction of the active step that real sub-states have completed.
  let within = 0;

  if (!identityChecked) {
    current = hasIdentity ? 1 : 0;
    caption = 'Checking this device for an identity';
  } else if (!hasIdentity) {
    current = 0;
    if (phase === 'generating') { within = 0.5; caption = 'Generating cryptographic keys on this device'; }
    else if (phase === 'error') { failed = true; caption = startupInitError ? 'Startup failed' : 'Identity setup failed'; }
    else caption = 'Create or restore your identity';
  } else if (!serverReady) {
    current = 1;
    caption = 'Choose where this device connects';
  } else if (phase === 'ready') {
    current = 5;
    caption = 'Membership verified';
  } else {
    switch (phase) {
      case 'keys_ready':
      case 'uninitialized':
      case 'generating':
        current = 2;
        caption = passwordRequired && phase === 'keys_ready' ? 'This server requires a password to join' : 'Preparing to register this device';
        break;
      case 'registering':
        current = 2;
        within = 0.5;
        caption = 'Registering with server';
        break;
      case 'proving':
        current = 3;
        within = provingStatus === 'loading_assets' ? 0.2 : provingStatus === 'computing_witness' ? 0.45 : provingStatus === 'generating_proof' ? 0.7 : 0.1;
        caption = PROVING_CAPTION[provingStatus];
        break;
      case 'verifying':
        current = 4;
        within = 0.5;
        caption = 'Verifying membership';
        break;
      default:
        current = 2;
    }
  }

  if (errored && hasIdentity && serverReady && current < 5) { failed = true; caption = 'Setup stopped'; }

  const steps = CEREMONY_STEPS.map((step, index) => {
    let state: StepState;
    if (index < current) state = 'done';
    else if (index === current) state = failed ? 'error' : 'active';
    else state = 'pending';
    return { ...step, state };
  });
  const progress = current >= CEREMONY_STEPS.length ? 1 : Math.min(0.98, (current + within) / CEREMONY_STEPS.length);
  return { steps, current, progress, failed, caption };
}

/**
 * Renderer inputs for the store monolith. tierPulse sweeps the channel light
 * bottom-to-top (see monolith-renderer.mjs), so it is driven by real progress.
 * The pulse range that is visible on the stone is about 0.26..1.06.
 */
export function monolithDrive(state: CeremonyState): { tierPulse: number; charge: number; excitement: number } {
  const tierPulse = 0.26 + state.progress * 0.8;
  if (state.failed) return { tierPulse, charge: 0.35, excitement: 0.04 };
  return { tierPulse, charge: 0.55 + state.progress * 0.95, excitement: 0.12 + state.progress * 0.5 };
}
