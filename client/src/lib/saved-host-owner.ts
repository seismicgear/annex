/** Validate a saved host address before any owner-floor or saved-record effect. */
import { parseHostOwnerLink, type HostOwnerLink } from './host-authority';

/** This compares independent owner pins. Cryptographic checkpoint/transition
 * admission remains in the existing explicit host-authority import operations. */
export function validateSavedHostOwnerLink(previousUrl:string,nextUrl:string):HostOwnerLink {
  const bounded=(value:string):URL=>{
    if(typeof value!=='string'||new TextEncoder().encode(value).length>4096||/[\s?#]/u.test(value))
      throw new Error('A saved host owner link must be a bounded URL without a query or fragment');
    const url=new URL(value);
    const raw=/^https:\/\/[^/]+(\/.*)?$/i.exec(value);
    if(!raw||url.protocol!=='https:'||url.port||url.username||url.password||url.search||url.hash
      ||(raw[1]||'/')!==url.pathname)
      throw new Error('A saved host owner link must preserve its exact HTTPS gateway and path');
    return url;
  };
  const previous=bounded(previousUrl),nextUrlValue=bounded(nextUrl);
  const next=parseHostOwnerLink(nextUrl);
  const route=/^\/host\/([0-9a-f]{64})(?:\/|$)/.exec(previous.pathname);
  if(!route||route[1]!==next.hostId||previous.origin!==next.origin||nextUrlValue.origin!==next.origin)
    throw new Error('The new owner link must belong to this saved host and gateway');

  if(previous.pathname.startsWith('/host/'+route[1]+'/pq')) {
    // A malformed saved /pq/ suffix is never treated as an unpinned legacy URL.
    const prior=parseHostOwnerLink(previousUrl);
    if(prior.deviceRootSha256!==next.deviceRootSha256||next.deviceMinimumEpoch<prior.deviceMinimumEpoch
      ||next.trust.epoch<prior.trust.epoch
      ||next.trust.epoch===prior.trust.epoch&&(next.trust.rootSha256!==prior.trust.rootSha256
        ||next.trust.checkpointSha256!==prior.trust.checkpointSha256))
      throw new Error('The owner link would replace or roll back a retained authority');
  } else {
    const legacy=/^\/host\/([0-9a-f]{64})(?:\/authority\/([0-9a-f]{64})\/([0-9a-f]{16}))?\/?$/.exec(previous.pathname);
    if(!legacy)throw new Error('The saved host address has an invalid authority suffix');
    if(legacy[2]){
      const epoch=BigInt('0x'+legacy[3]);
      if(epoch===0n||legacy[2]!==next.deviceRootSha256||next.deviceMinimumEpoch<epoch)
        throw new Error('The owner link would replace or roll back the saved device authority');
    }
  }
  return next;
}
