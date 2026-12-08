import { constants } from 'node:crypto';
import { isIP, type Socket } from 'node:net';
import { checkServerIdentity, connect, createSecureContext, type TLSSocket } from 'node:tls';

export type HybridTlsGroup = 'X25519MLKEM768' | 'SecP384r1MLKEM1024';
export const HYBRID_TLS_GROUPS: readonly HybridTlsGroup[] = Object.freeze(['X25519MLKEM768', 'SecP384r1MLKEM1024']);

export class HybridTlsError extends Error {
  readonly name = 'HybridTlsError';
  readonly retryable = false;
  constructor(readonly code: string, message: string) { super(message); }
}

export interface HybridTlsEvidence {
  readonly schema: 'ki.constellation.tls.v1';
  readonly origin: string;
  readonly protocol: 'TLSv1.3';
  readonly group: HybridTlsGroup;
  readonly authenticated: true;
  readonly resumed: false;
  readonly cipher: string;
  readonly peerCertificateSha256: string;
  readonly nodeVersion: string;
  readonly opensslVersion: string;
  readonly source: 'node.getEphemeralKeyInfo/openssl-negotiated-group';
}

export interface HybridTlsOptions {
  group?: HybridTlsGroup;
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Separately provisioned CA roots. Omission preserves Node's configured roots. */
  ca?: string | Buffer | Array<string | Buffer>;
  /** An already checked destination address; hostname identity remains the URL's. */
  address?: string;
  family?: 4 | 6;
  /** An owned CONNECT tunnel; no application bytes may have been sent in it. */
  socket?: Socket;
}

export interface AdmittedHybridTls {
  readonly socket: TLSSocket;
  readonly evidence: HybridTlsEvidence;
  /** Retains Stop custody until the HTTP response has been consumed or discarded. */
  dispose(): void;
}

function version(value: string): [number, number, number] | null {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:\+[^\s]+)?$/.exec(value);
  return match ? [Number(match[1]), Number(match[2]), Number(match[3])] : null;
}

/** This inspects the provider compiled into this process, never an openssl executable on PATH. */
export function requireHybridTlsRuntime(): void {
  const node = version(process.versions.node), openssl = version(process.versions.openssl ?? '');
  const maintainedNode = node && ((node[0] === 24 && node[1] >= 23) || (node[0] === 26 && node[1] >= 14));
  const maintainedProvider = openssl && openssl[0] === 3 && ((openssl[1] === 5 && openssl[2] >= 10) || openssl[1] > 5);
  if (!maintainedNode || !maintainedProvider)
    throw new HybridTlsError('CRYPTO_RUNTIME_UNSUPPORTED', 'Hybrid transport requires Node 24.23+ or 26.14+ with compiled OpenSSL 3.5.10+; local portable operations remain available.');
}

export function hybridTlsTarget(value: string | URL): URL {
  let url: URL;
  try { url = new URL(String(value)); } catch { throw new HybridTlsError('TLS_TARGET_INVALID', 'The transport target is invalid.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash)
    throw new HybridTlsError('TLS_TARGET_INVALID', 'Hybrid transport requires an HTTPS target without URL credentials or a fragment.');
  return url;
}

/** A new authenticated full handshake. No HTTP object, token callback or payload is admitted here. */
export function connectHybridTls(value: string | URL, options: HybridTlsOptions = {}): Promise<AdmittedHybridTls> {
  options.signal?.throwIfAborted();
  requireHybridTlsRuntime();
  const url = hybridTlsTarget(value), group = options.group ?? 'X25519MLKEM768';
  if (!HYBRID_TLS_GROUPS.includes(group)) throw new HybridTlsError('HYBRID_SUITE_UNSUPPORTED', 'The requested hybrid TLS group is not admitted.');
  const timeoutMs = options.timeoutMs ?? 30_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2_147_483_647)
    throw new TypeError('timeoutMs must be a positive bounded integer.');
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  let context: ReturnType<typeof createSecureContext>;
  try {
    context = createSecureContext({
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: group,
      ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
      secureOptions: constants.SSL_OP_NO_TICKET, ...(options.ca ? { ca: options.ca } : {}),
    });
  } catch {
    throw new HybridTlsError('HYBRID_SUITE_UNSUPPORTED', 'The compiled TLS provider cannot instantiate the required hybrid group.');
  }
  return new Promise((resolve, reject) => {
    let socket: TLSSocket | undefined, settled = false, disposed = false;
    const cleanup = () => { clearTimeout(timer); options.signal?.removeEventListener('abort', onAbort); };
    const dispose = () => { if (disposed) return; disposed = true; cleanup(); socket?.destroy(); };
    const refuse = (error: unknown) => { if (!settled) { settled = true; dispose(); reject(error); } else dispose(); };
    const onAbort = () => refuse(options.signal!.reason);
    const timer = setTimeout(() => refuse(Object.assign(new Error('The TLS handshake timed out.'), { code: 'ETIMEDOUT' })), timeoutMs);
    options.signal?.addEventListener('abort', onAbort, { once: true });
    if (options.signal?.aborted) { onAbort(); return; }
    try {
      socket = connect({
        host: options.address ?? hostname, port: Number(url.port || 443),
        ...(options.family ? { family: options.family } : {}),
        ...(options.socket ? { socket: options.socket } : {}),
        servername: isIP(hostname) ? undefined : hostname,
        checkServerIdentity: (_name, certificate) => checkServerIdentity(hostname, certificate),
        secureContext: context, rejectUnauthorized: true, ALPNProtocols: ['http/1.1'],
        minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: group,
        // No session is supplied, no ticket is retained, and no early data API is used.
      });
      socket.on('error', error => {
        const code = (error as NodeJS.ErrnoException).code ?? '';
        refuse(/^(ERR_(SSL|TLS|CRYPTO)_|CERT_|DEPTH_ZERO_|UNABLE_TO_|SELF_SIGNED_)/.test(code)
          ? new HybridTlsError('TLS_AUTHENTICATION_FAILED', 'The required authenticated hybrid handshake was refused.') : error);
      });
      socket.once('close', () => { if (!settled) refuse(Object.assign(new Error('The TLS connection closed before admission.'), { code: 'ECONNRESET' })); else cleanup(); });
      socket.once('secureConnect', () => {
        if (settled) { dispose(); return; }
        try {
          options.signal?.throwIfAborted();
          if (!socket!.authorized) throw new HybridTlsError('TLS_AUTHENTICATION_FAILED', 'The TLS peer was not authenticated.');
          if (socket!.getProtocol() !== 'TLSv1.3') throw new HybridTlsError('TLS_DOWNGRADE', 'The peer did not negotiate TLS 1.3.');
          if (socket!.isSessionReused()) throw new HybridTlsError('TLS_RESUMPTION_REFUSED', 'A fresh authenticated hybrid handshake is required.');
          // Node 24.23's maintained binding returns SSL_get0_group_name for hybrid
          // groups. A configured group, certificate, header or marketing claim is
          // never substituted for this connection's negotiated value.
          const negotiated = socket!.getEphemeralKeyInfo() as { name?: string } | null;
          if (negotiated?.name !== group) throw new HybridTlsError('TLS_DOWNGRADE', 'The peer did not negotiate the required hybrid key establishment group.');
          if (socket!.alpnProtocol && socket!.alpnProtocol !== 'http/1.1')
            throw new HybridTlsError('TLS_ALPN_UNSUPPORTED', 'The peer selected an unsupported application protocol.');
          const certificate = socket!.getPeerCertificate();
          const fingerprint = certificate?.fingerprint256?.replace(/:/g, '').toLowerCase();
          if (!fingerprint || !/^[a-f0-9]{64}$/.test(fingerprint))
            throw new HybridTlsError('TLS_AUTHENTICATION_FAILED', 'The authenticated peer certificate is unavailable.');
          const evidence: HybridTlsEvidence = Object.freeze({ schema: 'ki.constellation.tls.v1', origin: url.origin,
            protocol: 'TLSv1.3', group, authenticated: true, resumed: false,
            cipher: socket!.getCipher().standardName ?? socket!.getCipher().name,
            peerCertificateSha256: fingerprint, nodeVersion: process.versions.node,
            opensslVersion: process.versions.openssl, source: 'node.getEphemeralKeyInfo/openssl-negotiated-group' });
          clearTimeout(timer); settled = true;
          resolve(Object.freeze({ socket: socket!, evidence, dispose }));
        } catch (error) { refuse(error); }
      });
    } catch (error) { refuse(error); }
  });
}
