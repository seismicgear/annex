/** Existing prebuild entry: independently admitted source, then compiled providers. */
import { buildMembershipProof } from './build-membership-proof.mjs';

await buildMembershipProof();
const { buildBrowserDtls } = await import('./build-browser-dtls.mjs');
await buildBrowserDtls();
const { buildBrowserMedia } = await import('./build-browser-media.mjs');
await buildBrowserMedia();
