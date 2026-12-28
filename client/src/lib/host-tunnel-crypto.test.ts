import { describe, expect, it } from 'vitest';
import { beginHostHandshake, fromBase64, toBase64 } from './host-tunnel-core';
import { HELLO_BYTES } from './host-checkpoint';

const trust = {
  hostId: '11'.repeat(32),
  rootSha256: '22'.repeat(32),
  epoch: 1n,
  checkpointSha256: '33'.repeat(32),
};

describe('content-blind host tunnel v3 core', () => {
  it('emits a canonical v3 PQ ClientHello and refuses invalid trust parameters', () => {
    const handshake = beginHostHandshake(trust);
    const helloBytes = fromBase64(handshake.hello, HELLO_BYTES);
    expect(helloBytes.length).toBe(HELLO_BYTES);
    expect(toBase64(helloBytes)).toBe(handshake.hello);
    handshake.destroy();
    expect(() => beginHostHandshake({ ...trust, epoch: 0n })).toThrow('epoch');
    expect(() => beginHostHandshake({ ...trust, hostId: 'zz'.repeat(32) })).toThrow();
  });

  it('rejects malformed or tampered welcome frames and prevents handshake reuse', () => {
    const handshake = beginHostHandshake(trust);
    expect(() => handshake.finish('AAAA')).toThrow();
    expect(() => handshake.finish('AAAA')).toThrow('consumed');
  });

  it('rejects noncanonical base64 tunnel encodings', () => {
    expect(() => fromBase64('Zg')).toThrow('Invalid tunnel encoding');
    expect(() => fromBase64('Zh==')).toThrow('Invalid tunnel encoding');
    expect(fromBase64('Zg==')).toEqual(new Uint8Array([102]));
  });
});
