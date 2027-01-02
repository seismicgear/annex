import { describe, expect, it } from 'vitest';
import { deriveCeremony, monolithDrive, type CeremonyInput } from './onboarding-progress';

const base: CeremonyInput = {
  identityChecked: true,
  hasIdentity: true,
  serverReady: true,
  phase: 'keys_ready',
  provingStatus: 'idle',
  passwordRequired: false,
  startupInitError: null,
};

describe('deriveCeremony', () => {
  it('starts on identity keys before an identity exists', () => {
    const s = deriveCeremony({ ...base, hasIdentity: false, serverReady: false, phase: 'uninitialized' });
    expect(s.current).toBe(0);
    expect(s.steps[0].state).toBe('active');
    expect(s.progress).toBe(0);
  });

  it('advances within identity only while keys are really generating', () => {
    const idle = deriveCeremony({ ...base, hasIdentity: false, phase: 'uninitialized' });
    const gen = deriveCeremony({ ...base, hasIdentity: false, phase: 'generating' });
    expect(gen.progress).toBeGreaterThan(idle.progress);
    expect(gen.caption).toMatch(/Generating/);
  });

  it('moves to server choice once keys exist but no server is ready', () => {
    const s = deriveCeremony({ ...base, serverReady: false });
    expect(s.current).toBe(1);
    expect(s.steps[0].state).toBe('done');
  });

  it('tracks registration, proof sub-steps and verification from real phases', () => {
    const reg = deriveCeremony({ ...base, phase: 'registering' });
    const load = deriveCeremony({ ...base, phase: 'proving', provingStatus: 'loading_assets' });
    const witness = deriveCeremony({ ...base, phase: 'proving', provingStatus: 'computing_witness' });
    const proof = deriveCeremony({ ...base, phase: 'proving', provingStatus: 'generating_proof' });
    const verify = deriveCeremony({ ...base, phase: 'verifying' });
    const ready = deriveCeremony({ ...base, phase: 'ready' });
    const seq = [reg, load, witness, proof, verify, ready].map((s) => s.progress);
    for (let i = 1; i < seq.length; i++) expect(seq[i]).toBeGreaterThan(seq[i - 1]);
    expect(load.current).toBe(3);
    expect(verify.current).toBe(4);
    expect(ready.progress).toBe(1);
    expect(ready.steps.every((s) => s.state === 'done')).toBe(true);
  });

  it('freezes on the step that failed instead of advancing', () => {
    const s = deriveCeremony({ ...base, phase: 'error', phaseBeforeError: 'proving', startupInitError: 'proof failed' });
    expect(s.failed).toBe(true);
    expect(s.current).toBe(3);
    expect(s.steps[3].state).toBe('error');
    expect(s.steps[4].state).toBe('pending');
    expect(s.caption).toBe('Setup stopped');
  });

  it('marks identity setup failed when there is no identity', () => {
    const s = deriveCeremony({ ...base, hasIdentity: false, phase: 'error' });
    expect(s.failed).toBe(true);
    expect(s.steps[0].state).toBe('error');
  });
});

describe('monolithDrive', () => {
  it('raises the channel light with real progress and dims it on failure', () => {
    const early = monolithDrive(deriveCeremony({ ...base, phase: 'registering' }));
    const late = monolithDrive(deriveCeremony({ ...base, phase: 'verifying' }));
    const failed = monolithDrive(deriveCeremony({ ...base, phase: 'error', phaseBeforeError: 'verifying' }));
    expect(late.tierPulse).toBeGreaterThan(early.tierPulse);
    expect(failed.charge).toBeLessThan(late.charge);
  });
});
